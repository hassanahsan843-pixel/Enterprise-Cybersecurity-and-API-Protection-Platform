"""Write the Helm chart's service values from compose.yaml, so the two never drift.

compose.yaml stays the one description of what runs, with which settings, on which
networks. This turns it into deploy/helm/aegis/values-services.yaml and a copy of
Envoy's configuration for Kubernetes. Run by `dev.py kube-values`; `dev.py lint`
fails when the committed files are out of date.

Secrets never appear in the output: every ${NAME} that Compose would fill with
a secret becomes a reference to the key NAME of the Kubernetes Secret.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "deploy" / "helm" / "aegis"

# What runs in the cluster. Postgres and the identity database come from the
# CloudNativePG operator instead; ZAP, the lab's "internet" and test runners stay
# with Compose (see docs/deployment.md).
PLATFORM = [
    "control-plane", "migrate", "envoy", "gateway", "routes", "processor", "detector", "featurizer",
    "indexer", "topics", "ml-worker", "scanner", "kafka", "opensearch", "redis", "keycloak",
]  # fmt: skip
LAB = ["issuer", "bank-a-customer", "bank-a-admin", "bank-b-customer", "bank-b-admin"]
# The attack simulator runs as `helm test`: seed the banks, then attack them.
TESTS = ["simulator"]
# Envoy, the gateway and the route server talk over Unix sockets: one pod.
EDGE = ["envoy", "gateway", "routes"]
JOBS = {"migrate", "topics"}
STATEFUL = {"kafka", "opensearch"}
# Backends are found by their pod addresses, which the route server checks.
BACKENDS = {"bank-a-customer", "bank-a-admin", "bank-b-customer", "bank-b-admin"}

PORTS = {
    "control-plane": {"https": 8000}, "keycloak": {"https": 8443, "management": 9000}, "kafka": {"client": 9092},
    "opensearch": {"http": 9200}, "redis": {"redis": 6379}, "issuer": {"http": 8000}, "scanner": {"callback": 8099},
    "processor": {"metrics": 9003}, "detector": {"metrics": 9003}, "featurizer": {"metrics": 9003}, "indexer": {"metrics": 9003},
    **{b: {"http": 8000} for b in BACKENDS},
    "envoy": {"https": 8080, "proxy": 3128}, "gateway": {"grpc": 9000, "admin": 9002},
}  # fmt: skip
# Health checks that live in the images (Compose's config does not show those),
# or that Kubernetes can ask more cheaply than by running a program. The kubelet's
# own gRPC and HTTP probes cannot check the lab authority's certificates, so the
# gateway and the control plane are asked by their own TLS health checks.
PROBES = {
    "gateway": {"exec": ["/gateway", "healthcheck"]}, "envoy": {"tcp": 8080},
    "control-plane": {"exec": ["python", "-m", "app.serve", "healthcheck"]},
    "scanner": {"exec": ["python", "-m", "scanner.healthcheck"]},
}  # fmt: skip
# Services the edge pod answers as, under the names Compose gives them.
EDGE_SERVICES = {
    "envoy": {"https": 8080},
    "gateway": {"grpc": 9000, "admin": 9002},
    "egress": {"proxy": 3128},
}

USERS = {
    "aegis-gateway": 65532, "aegis-control-plane": 65532, "aegis-lab": 65532, "aegis-ml-worker": 65532,
    "aegis-scanner": 65532, "aegis-keycloak": 1000, "aegis-opensearch": 1000, "kafka": 1000, "redis": 999, "envoy": 101,
}  # fmt: skip
# Read-only root file systems as in Compose, and for these too, which work with one.
READ_ONLY_TOO = {"envoy"}
RESOURCES = {
    "opensearch": ("500m", "1536Mi"), "keycloak": ("250m", "1Gi"), "kafka": ("250m", "768Mi"),
    "ml-worker": ("100m", "512Mi"), "control-plane": ("100m", "384Mi"),
}  # fmt: skip
DEFAULT_RESOURCES = ("50m", "256Mi")
STORAGE = {"kafka": "2Gi", "opensearch": "2Gi", "gateway": "1Gi"}

# Addresses that only mean something on Compose's networks.
REWRITES = {
    "http://10.213.0.250:3128": "http://egress:3128",
    # The operator's database services: -rw is always the primary.
    "@postgres/": "@postgres-rw/",
    "//identity-db/": "//identity-db-rw/",
    "10.213.0.0/24": "$(AEGIS_BACKEND_NETWORK)",
    # The scanner's forwarder for ZAP listens on the ZAP network only. ZAP stays with
    # Compose, so in the cluster nothing may reach it: loopback.
    "10.213.2.2": "127.0.0.1",
}
ENVOY_REWRITES = {
    "address: { socket_address: { address: 10.213.0.250, port_value: 3128 } }": (
        "address: { socket_address: { address: 0.0.0.0, port_value: 3128 } }"
    ),
    "address: { socket_address: { address: gateway, port_value: 9000 } }": (
        "address: { socket_address: { address: 127.0.0.1, port_value: 9000 } }"
    ),
}
VARIABLE = re.compile(r"\$\{([A-Z0-9_]+)(?::?([-?])([^}]*))?\}")


def compose() -> dict:
    printed = subprocess.run(
        ["docker", "compose", "config", "--no-interpolate", "--format", "json"],
        cwd=ROOT, check=True, capture_output=True, text=True,
    ).stdout  # fmt: skip
    return json.loads(printed)


def value(text: str, secrets: set[str]) -> tuple[str, str | None]:
    """A Compose value as Kubernetes sees it: literal, or (when it is exactly one secret) a secret key."""
    whole = VARIABLE.fullmatch(text)
    if whole and whole[2] == "?":
        return "", whole[1]

    def replace(m: re.Match) -> str:
        name, kind, default = m[1], m[2], m[3] or ""
        if kind == "?":
            secrets.add(name)
            return f"$({name})"
        return default  # ${NAME:-default}: the lab's default

    text = VARIABLE.sub(replace, text)
    for old, new in REWRITES.items():
        text = text.replace(old, new)
    return text, None


def environment(raw: dict) -> list[dict]:
    secrets: set[str] = set()
    plain, direct = [], []
    for name, raw_value in sorted((raw or {}).items()):
        text, secret = value(str(raw_value), secrets)
        if secret:
            direct.append({"name": name, "secret": secret})
        else:
            plain.append({"name": name, "value": text})
    # Secrets used inside other values come first, so $(NAME) can refer to them.
    used = [{"name": s, "secret": s} for s in sorted(secrets - {d["name"] for d in direct})]
    return used + direct + plain


def probe(name: str, check: dict | None, ports: dict) -> dict | None:
    if check and not check.get("disable"):
        # A Service only routes to pods that are ready: a probe asks the pod itself.
        test = [t.replace(f"/dev/tcp/{name}/", "/dev/tcp/127.0.0.1/").replace(f"//{name}:", "//127.0.0.1:")
                for t in check["test"]]  # fmt: skip
        if test[0] == "CMD":
            return {"exec": test[1:]}
        if test[0] == "CMD-SHELL":
            return {"exec": ["sh", "-c", test[1].replace("$$", "$")]}
    if ports:
        return {"tcp": next(iter(ports.values()))}
    return None


def image_key(image: str) -> str:
    name = image.split("@")[0].split(":")[0].rsplit("/", 1)[-1]
    return name


# Settings the cluster needs that Compose does not.
EXTRA_ENV = {"simulator": {"AEGIS_LAB_OUTSIDE": "0"}}


def container(name: str, s: dict, volumes: dict) -> dict:
    image = s["image"]
    key = image_key(image)
    ports = PORTS.get(name, {})
    cpu, memory = RESOURCES.get(name, DEFAULT_RESOURCES)
    out = {
        "name": name,
        "image": key,
        "env": environment({**(s.get("environment") or {}), **EXTRA_ENV.get(name, {})}),
        "user": USERS.get(key, 65532),
        "readOnly": bool(s.get("read_only")) or name in READ_ONLY_TOO,
        "resources": {"cpu": cpu, "memory": memory},
    }
    if s.get("entrypoint"):
        out["command"] = s["entrypoint"]
    if s.get("command"):
        out["args"] = [value(str(a), set())[0] for a in s["command"]]
    if ports:
        out["ports"] = ports
    if found := PROBES.get(name) or probe(name, s.get("healthcheck"), ports):
        out["probe"] = found
    mounts = []
    for v in s.get("volumes") or []:
        if v["type"] == "volume":
            mounts.append({"name": v["source"], "path": v["target"]})
            volumes.setdefault(v["source"], {})
    for path in s.get("tmpfs") or []:
        mounts.append({"name": "tmp", "path": path})
        volumes.setdefault("tmp", {})
    if name == "envoy":
        mounts.append({"name": "envoy-config", "path": "/etc/envoy"})
    if mounts:
        out["mounts"] = mounts
    return out


def services(spec: dict) -> dict:
    out = {}
    for name in PLATFORM + LAB + TESTS:
        if name in EDGE[1:]:
            continue
        group = EDGE if name == "envoy" else [name]
        volumes: dict = {}
        members = [container(n, spec["services"][n], volumes) for n in group]
        networks = sorted({net for n in group for net in (spec["services"][n].get("networks") or {})})
        workload = "edge" if name == "envoy" else name
        kind = (
            "Test" if name in TESTS else "Job" if name in JOBS
            else "StatefulSet" if name in STATEFUL or workload == "edge" else "Deployment"
        )  # fmt: skip
        persistent = {"kafka": {"kafka"}, "opensearch": {"opensearch"}, "edge": {"bundle", "routes"}}.get(
            workload, set()
        )
        entry = {
            "kind": kind,
            "replicas": (spec["services"]["gateway"].get("deploy") or {}).get("replicas", 1)
            if workload == "edge"
            else 1,
            "networks": networks,
            "pool": "backends" if name in BACKENDS else "platform",
            "containers": members,
            "volumes": {
                v: (
                    {"claim": STORAGE[workload if workload != "edge" else "gateway"]}
                    if v in persistent
                    else {}
                )
                for v in sorted(volumes)
            },
        }
        if workload == "edge":
            entry["services"] = EDGE_SERVICES
        elif PORTS.get(name) and kind in ("Deployment", "StatefulSet"):
            entry["services"] = {name: PORTS[name]}
            entry["headless"] = name in BACKENDS
        out[workload] = entry
    return out


def envoy() -> str:
    text = (ROOT / "gateway" / "envoy" / "envoy.yaml").read_text(encoding="utf-8")
    for old, new in ENVOY_REWRITES.items():
        assert text.count(old) == 1, f"envoy.yaml changed: {old}"
        text = text.replace(old, new)
    return "# Generated by deploy/kube_values.py from gateway/envoy/envoy.yaml. Do not edit.\n" + text


class Plain(yaml.SafeDumper):
    """No anchors and aliases: the file is read by people."""

    def ignore_aliases(self, data) -> bool:
        return True


# The only containers with a writable root file system; .trivyignore.yaml accepts
# exactly these. Lint fails if one of ours joins them.
WRITABLE = {"kafka", "opensearch", "keycloak"}


def main() -> None:
    spec = compose()
    if sys.argv[1:] == ["--images"]:
        # What dev.py kube-deploy pushes: each image key and where it comes from.
        found = {
            image_key(spec["services"][n]["image"]): spec["services"][n]["image"]
            for n in PLATFORM + LAB + TESTS
        }
        print(json.dumps(found))
        return
    values = "# Generated by deploy/kube_values.py from compose.yaml. Do not edit.\n" + yaml.dump(
        {"services": services(spec)}, Dumper=Plain, sort_keys=False, width=200
    )
    writable = {c["name"] for s in services(spec).values() for c in s["containers"] if not c["readOnly"]}
    if writable != WRITABLE:
        sys.exit(f"containers with a writable root file system changed: {sorted(writable ^ WRITABLE)}")
    files = {CHART / "values-services.yaml": values, CHART / "files" / "envoy.yaml": envoy()}
    stale = [p for p, text in files.items() if not p.exists() or p.read_text(encoding="utf-8") != text]
    if sys.argv[1:] == ["--check"]:
        if stale:
            sys.exit(
                "out of date, run `dev.py kube-values`: " + ", ".join(str(p.relative_to(ROOT)) for p in stale)
            )
        return
    for path in stale:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(files[path], encoding="utf-8", newline="\n")
        print(f"wrote {path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
