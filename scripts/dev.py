"""Developer and CI entry point.

    uv run --no-project scripts/dev.py <command>

Runs the same checks locally and in CI. Go and the scanners run in pinned
containers, so nothing unsigned has to run on the host (see ADR 0005).
"""

import base64
import hmac
import http.client
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from secrets import token_hex

import vault

ROOT = Path(__file__).resolve().parent.parent
G0 = ROOT / "experiments" / "g0"

GO = "golang:1.27.5-alpine@sha256:5f45016684b61f62471a0fb44e9f5db16a4583df2cd2897c8e601123415c124d"
GITLEAKS = "zricethezav/gitleaks:v8.30.1"
SEMGREP = "semgrep/semgrep:1.189.0"
TRIVY = "aquasec/trivy:0.77.0"
RUFF = "ruff@0.17.7"

SKIP_DIRS = {".git", ".venv", "node_modules"}


def child_env(cmd=("docker", "compose")) -> dict[str, str] | None:
    """Compose gets the platform's secrets from the vault. No other program is given them."""
    return os.environ | dotenv() if tuple(cmd[:2]) == ("docker", "compose") else None


def run(*cmd: str, cwd: Path = ROOT, check: bool = True) -> int:
    print("+", " ".join(cmd), flush=True)
    # Another folder is an experiment with a Compose project of its own.
    code = subprocess.run(cmd, cwd=cwd, check=False, env=child_env(cmd) if cwd == ROOT else None).returncode
    if check and code:
        sys.exit(code)
    return code


def container(image: str, *args: str, env: tuple[str, ...] = ()) -> None:
    flags = [f for e in env for f in ("-e", e)]
    run("docker", "run", "--rm", "-v", f"{ROOT}:/src", "-w", "/src", *flags, image, *args)


def files(*suffixes: str):
    for path in ROOT.rglob("*"):
        if path.suffix in suffixes and not SKIP_DIRS & set(path.relative_to(ROOT).parts):
            yield path


def setup() -> None:
    """Enable the git hooks for this clone."""
    run("git", "config", "core.hooksPath", ".githooks")


def guard() -> None:
    """Project rules that generic linters do not know."""
    problems = []
    for path in files(".yaml", ".yml", ".json"):
        text = path.read_text(encoding="utf-8")
        name = path.relative_to(ROOT).as_posix()
        if re.search(r"failure_mode_allow[\"']?\s*:\s*[\"']?true", text, re.IGNORECASE):
            problems.append(f"{name}: failure_mode_allow must never be true (ADR 0001)")
        if name.startswith(".github/workflows/"):
            for use in re.findall(r"uses:\s*(\S+)", text):
                if not use.startswith("./") and not re.search(r"@[0-9a-f]{40}$", use):
                    problems.append(f"{name}: pin {use} to a full commit hash")
    print("\n".join(problems) or "guard: ok")
    if problems:
        sys.exit(1)


def lint() -> None:
    run("uvx", RUFF, "check", "--line-length", "110", ".")
    run("uvx", RUFF, "format", "--line-length", "110", "--check", ".")
    for mod in files(".mod"):
        where = "/src/" + mod.parent.relative_to(ROOT).as_posix()
        container(
            GO, "sh", "-c", f'cd "{where}" && test -z "$(gofmt -l . | tee /dev/stderr)" && go vet ./...'
        )
    # The ASVS mapping: every requirement once, every linked file there, summary current.
    run("uv", "run", "-q", "--no-project", "scripts/asvs.py", "--check")
    # Monitoring: generated rules and dashboards current, every query parses, alerts tested.
    run("uv", "run", "-q", "--no-project", "--with", "pyyaml", "observability/rules.py", "--check")
    run("uv", "run", "-q", "--no-project", "observability/dashboards.py", "--check")
    prometheus, alertmanager = (compose_image(n) for n in ("prometheus", "alertmanager"))
    queries = subprocess.run(["uv", "run", "-q", "--no-project", "observability/dashboards.py", "--queries"],
                             cwd=ROOT, check=True, capture_output=True, text=True).stdout  # fmt: skip
    with tempfile.TemporaryDirectory() as tmp:
        # A folder inside: promtool runs as another user, which the private one keeps out.
        folder = Path(tmp) / "queries"
        folder.mkdir()
        (folder / "queries.json").write_text(queries, encoding="utf-8")
        run("docker", "run", "--rm", "-v", f"{folder}:/q:ro", "--entrypoint", "promtool", prometheus,
            "check", "rules", "/q/queries.json")  # fmt: skip
    obs = ["docker", "run", "--rm", "-v", f"{ROOT / 'observability'}:/o:ro"]
    run(*obs, "-w", "/o/prometheus", "--entrypoint", "promtool", prometheus, "check", "config", "prometheus.yml",
        "--syntax-only")  # fmt: skip
    run(
        *obs,
        "-w",
        "/o/prometheus/tests",
        "--entrypoint",
        "promtool",
        prometheus,
        "test",
        "rules",
        "alerts_test.yml",
    )
    run(*obs, "--entrypoint", "amtool", alertmanager, "check-config", "/o/alertmanager/alertmanager.yml")
    # The chart's service values and Envoy copy are written from compose.yaml: never stale.
    run("uv", "run", "-q", "--no-project", "--with", "pyyaml", "deploy/kube_values.py", "--check")
    tools_image()
    container("aegis-tools:local", "helm", "lint", "--strict", "deploy/helm/aegis",
              "-f", "deploy/helm/aegis/values-services.yaml", *placeholder_images())  # fmt: skip


def compose_image(service: str) -> str:
    """The pinned image of a third-party service, as compose.yaml names it."""
    text = (ROOT / "compose.yaml").read_text(encoding="utf-8")
    return re.search(rf"^  {service}:\n(?:    .*\n)*?    image: (\S+)", text, re.MULTILINE)[1]


def asvs() -> None:
    """Write the summary table of docs/security/asvs.md from its rows."""
    run("uv", "run", "-q", "--no-project", "scripts/asvs.py")


def rules() -> None:
    """Write Prometheus's rules and Grafana's dashboards from observability/*.py."""
    run("uv", "run", "-q", "--no-project", "--with", "pyyaml", "observability/rules.py")
    run("uv", "run", "-q", "--no-project", "observability/dashboards.py")


def secrets() -> None:
    """Scan the full history and the working tree."""
    safe = ("GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=safe.directory", "GIT_CONFIG_VALUE_0=/src")
    container(GITLEAKS, "git", "--redact", "--no-banner", "/src", env=safe)
    # Only files that could be committed: .env holds real local secrets on purpose.
    listed = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=ROOT, check=True, capture_output=True, text=True, encoding="utf-8",
    ).stdout.split("\0")  # fmt: skip
    with tempfile.TemporaryDirectory() as tmp:
        for name in listed:
            if name and (ROOT / name).is_file():
                target = Path(tmp) / name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, target)
        scan = subprocess.run(
            ["docker", "run", "--rm", "-v", f"{tmp}:/tree:ro", GITLEAKS, "dir", "-v", "--redact", "--no-banner", "/tree"],
            check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8",
        )  # fmt: skip
    print(scan.stdout, flush=True)
    # It answers "no leaks" even when it could not read some of the files.
    if scan.returncode or "could not read" in scan.stdout:
        sys.exit("secrets: a leak, or files that could not be read")


def sast() -> None:
    configs = [
        "p/golang",
        "p/python",
        "p/dockerfile",
        "p/github-actions",
        "p/security-audit",
        "p/typescript",
        "p/react",
    ]
    flags = [f for c in configs for f in ("--config", c)]
    container(SEMGREP, "semgrep", "scan", "--error", "--metrics=off", "--quiet", *flags, ".")


def placeholder_images() -> list[str]:
    """--set-string flags that give every image of the chart a well-formed digest, for lint and scans."""
    keys = json.loads(subprocess.run(["uv", "run", "-q", "--no-project", "--with", "pyyaml", "deploy/kube_values.py",
                                      "--images"], cwd=ROOT, check=True, capture_output=True, text=True).stdout)  # fmt: skip
    digest = "@sha256:" + "0" * 64
    return [f for k in [*keys, "postgres"] for f in ("--set-string", f"images.{k}={PULL}/aegis/{k}{digest}")]


def deps() -> None:
    container(
        TRIVY, "fs", "--scanners", "vuln,misconfig", "--severity", "HIGH,CRITICAL", "--exit-code", "1",
        "--skip-dirs", "**/.venv", "--quiet", ".",
    )  # fmt: skip
    # The chart renders only with images given, so the scan above skips it.
    sets = ",".join(placeholder_images()[1::2])
    container(
        TRIVY, "config", "--severity", "HIGH,CRITICAL", "--exit-code", "1", "--quiet",
        "--ignorefile", "deploy/helm/aegis/.trivyignore.yaml",
        "--helm-values", "deploy/helm/aegis/values-services.yaml", "--helm-set-string", sets, "deploy/helm/aegis",
    )  # fmt: skip


def dataset() -> None:
    """Generate labelled traffic and build a dataset in ml/data, named by its content."""
    run("docker", "build", "-q", "-f", "ml/Dockerfile", "--target", "runtime", "-t", "aegis-ml:local", ".")
    (ROOT / "ml" / "data").mkdir(exist_ok=True)
    seed = os.environ.get("AEGIS_SEED", "7")
    run(
        "docker", "run", "--rm", "--network", "none", "-v", f"{ROOT / 'ml' / 'data'}:/data", "aegis-ml:local",
        "dataset", "--seed", seed,
    )  # fmt: skip


def train() -> None:
    """Train, evaluate and export every model on the newest dataset in ml/data."""
    data = ROOT / "ml" / "data"
    folders = sorted(
        (p for p in data.glob("*") if (p / "manifest.json").exists()), key=lambda p: p.stat().st_mtime
    )
    if not folders:
        sys.exit("no dataset: run `dev.py dataset` first")
    run("docker", "build", "-q", "-f", "ml/Dockerfile", "--target", "runtime", "-t", "aegis-ml:local", ".")
    (ROOT / "ml" / "models").mkdir(exist_ok=True)
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], check=False, capture_output=True, text=True, cwd=ROOT
    ).stdout.strip()
    seed = os.environ.get("AEGIS_SEED", "7")
    run(
        "docker", "run", "--rm", "--network", "none", "-e", f"AEGIS_COMMIT={commit}",
        "-v", f"{folders[-1]}:/dataset:ro", "-v", f"{ROOT / 'ml' / 'models'}:/models", "aegis-ml:local",
        "train", "--dataset", "/dataset", "--seed", seed,
    )  # fmt: skip


def experiments() -> None:
    """Re-run the G0 experiments that the architecture depends on."""
    for name, steps in {
        "extproc": [("docker", "compose", "run", "--rm", "runner", "/bin/runner")],
        "rls": [("docker", "compose", "run", "--rm", "--build", "tests")],
    }.items():
        cwd = G0 / name
        try:
            run("docker", "compose", "up", "-d", "--build", "--wait", cwd=cwd)
            code = max(run(*s, cwd=cwd, check=False) for s in steps)
        finally:
            run("docker", "compose", "down", "-v", cwd=cwd, check=False)
        if code:
            sys.exit(code)


DERIVE_PUBLIC_KEY = """
import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
for seed in sys.stdin.read().split():
    print(Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed)).public_key().public_bytes_raw().hex())
"""


# A lab certificate authority and a certificate for each TLS server, by host name.
# Every server with a certificate from the lab authority, and the other names it
# answers to. Kubernetes reaches the databases through the operator's services,
# which its own checks also expect in the certificate.
_CNPG = [
    f"{{}}-{s}{d}"
    for s in ("rw", "r", "ro")
    for d in ("", ".aegis", ".aegis.svc", ".aegis.svc.cluster.local")
]
TLS_HOSTS = {
    "opensearch": [], "offsite": [], "redis": [], "kafka": [], "keycloak": [], "control-plane": [],
    # The edge answers for the tenants' names; clients that check those against its certificate need them.
    "envoy": ["*.lab.test"], "gateway": [], "postgres": [n.format("postgres") for n in _CNPG],
    "identity-db": [n.format("identity-db") for n in _CNPG],
    # The workers' metrics endpoints share one certificate, as do the monitoring services.
    "workers": ["processor", "detector", "featurizer", "indexer", "ml-worker"],
    "monitoring": ["prometheus", "alertmanager", "grafana"],
    # The lab's issuer and backends. Each backend proves its own name to Envoy and the scanner.
    "issuer": [], "bank-a-customer": [], "bank-a-admin": [], "bank-b-customer": [], "bank-b-admin": [],
    "scanner": [],
}  # fmt: skip
TLS_NAMES = {"AEGIS_CA_CERT", "AEGIS_CA_KEY"} | {
    f"AEGIS_{h.upper().replace('-', '_')}_{p}" for h in TLS_HOSTS for p in ("CERT", "KEY")
}
ISSUE_CERTIFICATES = """
import base64, datetime, ipaddress, json, sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

have, hosts = json.load(sys.stdin)
now = datetime.datetime.now(datetime.UTC)
out = {}

def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Aegis lab"), x509.NameAttribute(NameOID.COMMON_NAME, cn)])

def pem(value):
    return base64.b64encode(value).decode()

def private(key):
    return pem(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

def usage(**on):
    flags = ("digital_signature content_commitment key_encipherment data_encipherment key_agreement "
             "key_cert_sign crl_sign encipher_only decipher_only").split()
    return x509.KeyUsage(**{f: on.get(f, False) for f in flags})

fresh = not {"AEGIS_CA_CERT", "AEGIS_CA_KEY"} <= have.keys()
if fresh:
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = (
        x509.CertificateBuilder().subject_name(name("Aegis lab CA")).issuer_name(name("Aegis lab CA"))
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1)).not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(usage(key_cert_sign=True, crl_sign=True), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    out["AEGIS_CA_CERT"], out["AEGIS_CA_KEY"] = pem(ca.public_bytes(serialization.Encoding.PEM)), private(ca_key)
else:
    ca_key = serialization.load_pem_private_key(base64.b64decode(have["AEGIS_CA_KEY"]), None)
    ca = x509.load_pem_x509_certificate(base64.b64decode(have["AEGIS_CA_CERT"]))
for host, extra in hosts.items():
    prefix = f"AEGIS_{host.upper().replace('-', '_')}_"
    if not fresh and {prefix + "CERT", prefix + "KEY"} <= have.keys():
        continue
    key = ec.generate_private_key(ec.SECP256R1())
    names = [x509.DNSName(n) for n in [host, *extra, "localhost"]] + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    cert = (
        x509.CertificateBuilder().subject_name(name(host)).issuer_name(ca.subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1)).not_valid_after(now + datetime.timedelta(days=825))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(usage(digital_signature=True), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    out[prefix + "CERT"], out[prefix + "KEY"] = pem(cert.public_bytes(serialization.Encoding.PEM)), private(key)
print(json.dumps(out))
"""


def lab_tls() -> ssl.SSLContext:
    """Client settings for the platform's published ports: the lab authority only."""
    ca = dotenv()["AEGIS_CA_CERT"]
    return ssl.create_default_context(cadata=base64.b64decode(ca).decode())


def names() -> list[str]:
    return re.findall(r"^(\w+)=", (ROOT / ".env.example").read_text(encoding="utf-8"), re.MULTILINE)


def generate(have: dict[str, str]) -> None:
    """Add what is missing. Existing values are never changed."""
    for name in names():
        if not name.endswith("_PUBLIC_KEY") and name not in TLS_NAMES:
            have.setdefault(name, token_hex(32))
    if not have.keys() >= TLS_NAMES:
        # The CA's key goes in and out through pipes, never a command line.
        issued = subprocess.run(
            ["uv", "run", "--no-project", "--with", "cryptography==49.0.0", "python", "-c", ISSUE_CERTIFICATES],
            input=json.dumps([{k: v for k, v in have.items() if k in TLS_NAMES}, TLS_HOSTS]),
            check=True, capture_output=True, text=True,
        ).stdout  # fmt: skip
        have.update(json.loads(issued))
    pairs = {
        "AEGIS_BUNDLE_PUBLIC_KEY": have["AEGIS_BUNDLE_SIGNING_KEY"],
        "AEGIS_ASSERTION_PUBLIC_KEY": have["AEGIS_ASSERTION_KEY"],
    }
    # Seeds go through standard input, so they do not show in a process list.
    public = subprocess.run(
        ["uv", "run", "--no-project", "--with", "cryptography==49.0.0", "python", "-c", DERIVE_PUBLIC_KEY],
        input="\n".join(pairs.values()),
        check=True,
        capture_output=True,
        text=True,
    ).stdout.split()
    have.update(zip(pairs, public, strict=True))


SECRETS: dict[str, str] = {}  # read once per run


def store(change) -> None:
    """Change the secrets as the role that may, then forget what this run had read."""
    with vault.Session("issue") as s:
        platform, at = s.read("platform")
        authority, authority_at = s.read("authority")
        have = platform | authority
        change(have)
        apart = {k: v for k, v in have.items() if k in vault.AUTHORITY}
        rest = {k: v for k, v in have.items() if k not in vault.AUTHORITY}
        # The authority first: certificates without the key that signed them could not be renewed.
        if apart != authority:
            s.write("authority", apart, authority_at)
        if rest != platform:
            s.write("platform", rest, at)
        SECRETS.clear()


def from_file() -> dict[str, str]:
    """Secrets in .env, where they were kept before ADR 0025."""
    file = ROOT / ".env"
    text = file.read_text(encoding="utf-8") if file.exists() else ""
    return {k: v for k, v in re.findall(r"^(\w+)=(.+)$", text, re.MULTILINE) if k in names()}


def env() -> None:
    """Create missing secrets in the vault. Moves those of an older .env there first."""
    if SECRETS:
        return
    old, held = from_file(), vault.deployed()
    if not old and held.keys() >= set(names()) - vault.AUTHORITY:
        SECRETS.update(held)
        return

    def change(have: dict[str, str]) -> None:
        if differ := sorted(k for k, v in old.items() if have.get(k, v) != v):
            sys.exit(
                f"env: .env and the vault disagree about {', '.join(differ)}. Remove the wrong ones from .env."
            )
        have.update(old)
        generate(have)

    store(change)  # reads back what it wrote
    print("env: added missing secrets to the vault")
    if old:
        file = ROOT / ".env"
        # Lines that are not ours stay.
        rest = [x for x in file.read_text(encoding="utf-8").splitlines() if x.split("=")[0] not in old]
        if any(x.strip() for x in rest):
            file.write_text("\n".join(rest) + "\n", encoding="utf-8", newline="\n")
        else:
            file.unlink()
        print(f"env: moved {len(old)} secrets from .env to the vault and removed them from the file")


def dotenv() -> dict[str, str]:
    """What the platform runs with, from the vault. Created first if need be."""
    env()
    if not SECRETS:
        SECRETS.update(vault.deployed())
    return SECRETS


def secret(name: str) -> None:
    """Print one secret."""
    if name not in dotenv():
        sys.exit(f"no secret {name}")
    print(dotenv()[name])


# Data written with these cannot be read with new ones.
KEPT = {"AEGIS_BACKUP_PASSWORD", "AEGIS_IDENTITY_BACKUP_PASSWORD"}


def rotate(*chosen: str) -> None:
    """Replace secrets by new ones and destroy the old versions. Services take them when recreated."""
    if not chosen or (unknown := set(chosen) - set(names())):
        sys.exit(f"rotate: name secrets of .env.example{', not ' + ', '.join(unknown) if chosen else ''}")
    if stay := KEPT & set(chosen):
        sys.exit(f"rotate: {', '.join(stay)}: existing backups need it. Add a key with restic instead.")

    def change(have: dict[str, str]) -> None:
        for name in chosen:
            have.pop(name, None)
        generate(have)

    store(change)
    with vault.Session("issue") as s:
        for name in ("platform", "authority"):
            _, at = s.read(name)
            if at > 1:
                s.destroy(name, list(range(max(1, at - 10), at)))
    print(f"rotate: replaced {', '.join(chosen)}; the old versions are destroyed")


def compose(*args: str) -> None:
    """Docker Compose with the platform's secrets: `dev.py compose logs gateway`."""
    env()
    sys.exit(run("docker", "compose", *args, check=False))


def vault_check() -> None:
    """The vault's own promises, checked on the running one."""
    env()
    vault.check()


def up() -> None:
    """Start the platform and register the fictional banks."""
    env()
    run("docker", "compose", "up", "-d", "--build", "--wait")
    run("docker", "compose", "run", "--rm", "simulator", "seed")


def together(jobs: dict[str, tuple[list[str], dict[str, str]]]) -> None:
    """Run independent commands at the same time. Each one's output is printed whole, and all must succeed."""
    started, failed = {}, []
    with tempfile.TemporaryDirectory() as tmp:
        for name, (cmd, extra) in jobs.items():
            print("+", " ".join(cmd), flush=True)
            with (Path(tmp) / name).open("wb") as log:
                started[name] = subprocess.Popen(
                    cmd,
                    cwd=ROOT,
                    env=(child_env(cmd) or os.environ) | extra,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                )
        for name, process in started.items():
            if process.wait():
                failed.append(name)
            print(f"--- {name}: exit {process.returncode}")
            print((Path(tmp) / name).read_text(encoding="utf-8", errors="replace"), flush=True)
    if failed:
        sys.exit(f"failed: {', '.join(failed)}")


# The control plane's tests run in parts, each with a database of its own. The
# first one's is made with the server; the Go tests use it afterwards.
TEST_PARTS = 4
TEST_DATABASES = """
for n in $(seq 1 $1); do
  db=aegis_test_$n
  echo "SELECT 'CREATE DATABASE $db OWNER aegis_owner' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = '$db') \\gexec" |
    psql -q -v ON_ERROR_STOP=1 -U postgres -d postgres
  psql -q -v ON_ERROR_STOP=1 -U postgres -d $db <<SQL
REVOKE ALL ON DATABASE $db FROM PUBLIC;
GRANT CONNECT ON DATABASE $db TO aegis_app, aegis_platform, aegis_ingest;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO aegis_owner;
GRANT USAGE ON SCHEMA public TO aegis_app, aegis_platform, aegis_ingest;
SQL
done
"""


def fast_tests() -> None:
    """The tests of the control plane, the scanner and the models, all at once."""
    run(
        "docker", "compose", "exec", "-T", "postgres", "sh", "-euc", TEST_DATABASES, "sh", str(TEST_PARTS - 1)
    )
    run("docker", "compose", "--profile", "run", "build", "control-plane-tests", "scanner-tests")
    run("docker", "build", "-q", "-f", "ml/Dockerfile", "--target", "test", "-t", "aegis-ml-tests:local", ".")
    once = ["docker", "compose", "run", "--rm", "--no-deps"]
    jobs = {
        f"control-plane-{n}": (
            [*once, "-e", f"TEST_PART={n}/{TEST_PARTS}", "control-plane-tests"],
            {"TEST_DATABASE": f"aegis_test_{n}" if n else "aegis_test"},
        )
        for n in range(TEST_PARTS)
    }
    jobs["scanner"] = ([*once, "scanner-tests"], {})
    # The full training run takes most of the time: the rest does not wait for it.
    models = ["docker", "run", "--rm", "--network", "none", "aegis-ml-tests:local"]
    models += ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    jobs["models"] = ([*models, "tests/test_models.py"], {})
    jobs["models-others"] = ([*models, "--ignore=tests/test_models.py"], {})
    together(jobs)


def code() -> None:
    """Print the lab operators' current one-time code. Their password: `dev.py secret AEGIS_LAB_PASSWORD`."""
    secret = dotenv()["AEGIS_LAB_OTP_SECRET"]
    digest = hmac.digest(secret.encode(), (int(time.time()) // 30).to_bytes(8), "sha1")
    start = digest[-1] & 15
    print(f"{(int.from_bytes(digest[start : start + 4]) & 0x7FFFFFFF) % 1_000_000:06d}")


def down() -> None:
    """Stop the platform and delete its data."""
    env()
    run("docker", "compose", "--profile", "run", "--profile", "zap", "down", "-v", "--remove-orphans")


def unit() -> None:
    """The vault's checks, Go tests with a real Redis and Postgres, and the control plane tests."""
    vault_check()
    run("docker", "compose", "up", "-d", "--wait", "postgres", "redis", "kafka", "opensearch")
    fast_tests()  # before the Go tests: they also prepare the test database
    secret = dotenv()
    # Passed to Docker by name, so the values are not printed.
    os.environ["TEST_REDIS_PASSWORD"] = secret["AEGIS_REDIS_PASSWORD"]
    os.environ["TEST_EVENTS_URL"] = (
        f"postgres://aegis_ingest:{secret['AEGIS_INGEST_PASSWORD']}@postgres/aegis_test"
    )
    os.environ["TEST_PLATFORM_URL"] = (
        f"postgres://aegis_platform:{secret['AEGIS_PLATFORM_PASSWORD']}@postgres/aegis_test"
    )
    for user in ("ADMIN", "GATEWAY", "PROCESSOR", "DETECTOR", "FEATURES"):
        os.environ[f"TEST_KAFKA_{user}"] = secret[f"AEGIS_KAFKA_{user}_PASSWORD"]
    os.environ["TEST_CA"] = secret["AEGIS_CA_CERT"]
    os.environ["TEST_OPENSEARCH_PASSWORD"] = secret["AEGIS_OPENSEARCH_TEST_PASSWORD"]
    run(
        "docker", "run", "--rm", "--network", "aegis_core", "--network", "aegis_events", "--network", "aegis_search",
        "-e", "TEST_OPENSEARCH_URL=https://opensearch:9200", "-e", "TEST_CA", "-e", "TEST_OPENSEARCH_PASSWORD",
        "-e", "TEST_KAFKA_ADDR=kafka:9092", "-e", "TEST_KAFKA_ADMIN", "-e", "TEST_KAFKA_GATEWAY",
        "-e", "TEST_KAFKA_PROCESSOR", "-e", "TEST_KAFKA_DETECTOR", "-e", "TEST_KAFKA_FEATURES", "-e", "TEST_PLATFORM_URL", "-v", f"{ROOT / 'gateway'}:/src", "-w", "/src",
        "-v", "aegis-gocache:/go", "-e", "GOCACHE=/go/cache", "-e", "GOFLAGS=-tags=no_fs_access", "-e", "TEST_REDIS_ADDR=redis:6379",
        "-e", "TEST_REDIS_PASSWORD", "-e", "TEST_EVENTS_URL", GO,
        "sh", "-c", "go mod tidy -diff && go vet ./... && go test -p 1 ./...",
    )  # fmt: skip


# Runs inside the scoring worker: it may reach Kafka and the database, and nothing
# that takes part in a decision.
ML_REACH = """
import socket
def open_(host, port):
    try:
        socket.create_connection((host, port), 2).close()
        return True
    except OSError:
        return False
must = [("kafka", 9092), ("postgres", 5432)]
never = [("gateway", 9001), ("gateway", 9002), ("redis", 6379), ("envoy", 8080), ("control-plane", 8000),
         ("keycloak", 8443), ("1.1.1.1", 443)]
problems = [f"cannot reach {h}:{p}" for h, p in must if not open_(h, p)]
problems += [f"reaches {h}:{p}" for h, p in never if open_(h, p)]
print(("FAIL  " if problems else "PASS  ") + "the scoring worker reaches only Kafka and the database " + "; ".join(problems))
raise SystemExit(1 if problems else 0)
"""

# Runs inside the scanner: it may reach the control plane and backends, nothing else of ours.
SCANNER_REACH = """
import socket
def open_(host, port):
    try:
        socket.create_connection((host, port), 2).close()
        return True
    except OSError:
        return False
closed = [("postgres", 5432), ("redis", 6379), ("kafka", 9092), ("gateway", 9002), ("gateway", 9001),
          ("keycloak", 8443), ("identity-db", 5432), ("1.1.1.1", 443)]
bad = [h for h, p in closed if open_(h, p)]
bad += [h for h, p in (("control-plane", 8000), ("bank-a-customer", 8000)) if not open_(h, p)]
print("FAIL" if bad else "PASS", " the scanner reaches only the control plane and backends", *bad)
raise SystemExit(bool(bad))
"""


PUBLISHED = {18080: "gateway", 18000: "console", 18081: "identity provider", 18090: "Prometheus",
             18093: "Alertmanager", 18300: "Grafana"}  # fmt: skip


def edge_tls() -> None:
    """Every published port: TLS 1.2 or later with the lab authority's certificate for
    127.0.0.1; no answer to plain HTTP or to TLS 1.1."""
    bad = []
    for port, name in PUBLISHED.items():
        try:
            with (
                socket.create_connection(("127.0.0.1", port), 5) as raw,
                lab_tls().wrap_socket(raw, server_hostname="127.0.0.1") as s,
            ):
                if s.version() not in ("TLSv1.2", "TLSv1.3"):
                    bad.append(f"{name}: {s.version()}")
        except (OSError, ssl.SSLError) as e:
            bad.append(f"{name}: no TLS with the lab authority ({e})")
        # OpenSSL itself would refuse TLS 1.1 at its default level: lowered, so the server decides.
        old = lab_tls()
        old.set_ciphers("DEFAULT:@SECLEVEL=0")
        old.minimum_version = old.maximum_version = ssl.TLSVersion.TLSv1_1
        try:
            with (
                socket.create_connection(("127.0.0.1", port), 5) as raw,
                old.wrap_socket(raw, server_hostname="127.0.0.1"),
            ):
                bad.append(f"{name}: accepted TLS 1.1")
        except (OSError, ssl.SSLError):
            pass
        with socket.create_connection(("127.0.0.1", port), 5) as raw:
            raw.settimeout(5)
            raw.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            try:
                reply = raw.recv(64)
            except OSError:
                reply = b""
            # Either nothing, or a refusal: never a page or a redirect over plaintext.
            if reply and not reply.startswith(b"HTTP/1.1 400") and not reply.startswith(b"HTTP/1.0 400"):
                bad.append(f"{name}: answered plain HTTP with {reply[:20]!r}")
    print(
        "FAIL" if bad else "PASS",
        " every published port is TLS only, with the lab's certificate",
        *bad,
        flush=True,
    )
    if bad:
        sys.exit(1)


def zap() -> None:
    """Start OWASP ZAP, for scans with `"tool": "zap"`. Needs 2 GB of memory."""
    env()
    run("docker", "compose", "up", "-d", "--no-deps", "--wait", "zap")


def attack() -> None:
    """Attack the running platform, then repeat while dependencies are down."""

    def simulate(*args: str) -> None:
        run("docker", "compose", "run", "--rm", "--no-deps", "simulator", *args)

    exposed = subprocess.run(
        ["docker", "compose", "ps", "--format", "{{.Service}} {{.Ports}}"],
        cwd=ROOT,
        env=child_env(),
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    published = set(re.findall(r"(\S+):(\d+)->", exposed))
    # Console, gateway, identity provider, and monitoring (Prometheus, Alertmanager, Grafana): localhost only.
    if published != {("127.0.0.1", port) for port in ("18000", "18080", "18081", "18090", "18093", "18300")}:
        sys.exit(f"attack: unexpected published ports {published}")
    print("PASS  only the edge, the control plane and the login are published, on 127.0.0.1", flush=True)
    edge_tls()
    # The whole attack suite with machine learning stopped: enforcement must not need it.
    run("docker", "compose", "stop", "featurizer", "ml-worker")
    simulate("attack")
    print("PASS  every attack handled as expected with machine learning stopped", flush=True)
    run("docker", "compose", "up", "-d", "--no-deps", "--wait", "featurizer", "ml-worker")
    run("docker", "compose", "exec", "-T", "ml-worker", "python", "-c", ML_REACH)
    simulate("ml")
    simulate("incident")
    zap()
    simulate("scan")
    run("docker", "compose", "stop", "zap")  # it needs a lot of memory
    run("docker", "compose", "run", "--rm", "--no-deps", "outsider")
    run("docker", "compose", "exec", "-T", "scanner", "python", "-c", SCANNER_REACH)
    run("docker", "compose", "stop", "bank-b-customer", "routes")
    simulate("degraded", "backend")
    simulate("degraded", "routes")
    run("docker", "compose", "start", "bank-b-customer", "routes")
    events_outage(simulate)
    search_outage(simulate)
    disk_full(simulate)
    provider_outage()
    run("docker", "compose", "stop", "postgres")
    simulate("degraded", "postgres")
    run("docker", "compose", "start", "postgres")
    run("docker", "compose", "up", "-d", "--no-deps", "--wait", "postgres", "control-plane")
    run("docker", "compose", "stop", "redis")
    simulate("degraded", "redis")
    run("docker", "compose", "start", "redis")
    run("docker", "compose", "stop", "control-plane", "postgres")
    simulate("degraded", "control-plane")
    # A gateway restarted now must start from its saved policies.
    run("docker", "compose", "restart", "--no-deps", "gateway")
    time.sleep(5)
    simulate("degraded", "control-plane")
    # The same outage, once it lasts longer than policies may go unconfirmed.
    os.environ["AEGIS_POLICY_MAX_AGE"] = "5s"
    run("docker", "compose", "up", "-d", "--no-deps", "--wait", "gateway")
    time.sleep(5)
    simulate("degraded", "stale")
    del os.environ["AEGIS_POLICY_MAX_AGE"]
    run("docker", "compose", "stop", "gateway")
    simulate("degraded", "gateway")
    run("docker", "compose", "up", "-d", "--wait")
    simulate("degraded", "recovered")
    rolling_restart()


def events_outage(simulate) -> None:
    """Stop the event pipeline in three places. Nothing important may be lost."""
    for stopped in ("processor", "detector", "kafka"):
        run_id = token_hex(4)
        run("docker", "compose", "stop", stopped)
        simulate("degraded", stopped, run_id)
        if stopped == "kafka":
            # Their events are on disk now, and must survive this too.
            run("docker", "compose", "restart", "--no-deps", "gateway")
            run("docker", "compose", "up", "-d", "--no-deps", "--wait", "gateway")
        run("docker", "compose", "start", stopped)
        simulate("degraded", "events-arrive", run_id)


def rolling_restart() -> None:
    """Replace the gateways one at a time under traffic. Not one request may fail."""
    gateways = subprocess.run(
        ["docker", "compose", "ps", "-q", "gateway"],
        cwd=ROOT,
        env=child_env(),
        check=True,
        capture_output=True,
        text=True,
    ).stdout.split()
    traffic = ["docker", "compose", "run", "--rm", "--no-deps", "-e", "RATE=300", "-e", "DURATION=60s"]
    traffic += ["-e", "ONLY=gateway", "load", "/scripts/gateway.js"]
    print("+", " ".join(traffic), "(in the background)", flush=True)
    with subprocess.Popen(traffic, cwd=ROOT, env=child_env()) as load:
        time.sleep(10)
        for gateway in gateways:
            began = time.monotonic()
            run("docker", "restart", "--time", "20", gateway)
            while health(gateway) != "healthy":
                if time.monotonic() - began > 60:
                    load.kill()
                    sys.exit(f"rolling restart: gateway {gateway[:12]} did not become healthy")
                time.sleep(1)
            print(f"gateway {gateway[:12]} replaced in {time.monotonic() - began:.0f}s", flush=True)
            time.sleep(5)  # Envoy sees it serving before the next one goes
    if load.returncode:
        for gateway in gateways:  # since its restart
            seen = scrape(gateway, 9002).items()
            print(gateway[:12], {k: int(v) for k, v in seen if k.startswith("aegis_decisions_total")})
        sys.exit("rolling restart: requests failed or were answered wrongly while gateways were replaced")
    print("PASS  both gateways replaced under 300 requests a second without a failed request", flush=True)


def health(container: str) -> str:
    return subprocess.run(
        ["docker", "inspect", "--format", "{{.State.Health.Status}}", container],
        cwd=ROOT, check=True, capture_output=True, text=True,
    ).stdout.strip()  # fmt: skip


def disk_full(simulate) -> None:
    """Fill a small event directory while Kafka is down. Decisions go on; the dashboard warns."""
    os.environ["AEGIS_SPOOL_LIMIT_BYTES"] = str(256 * 1024)
    run("docker", "compose", "up", "-d", "--no-deps", "--wait", "gateway")
    run("docker", "compose", "stop", "kafka")
    simulate("degraded", "disk-full", token_hex(4))
    del os.environ["AEGIS_SPOOL_LIMIT_BYTES"]
    run("docker", "compose", "start", "kafka")
    run("docker", "compose", "up", "-d", "--no-deps", "--wait", "kafka", "gateway")


def search_outage(simulate) -> None:
    """Stop search. Decisions and alerts go on; search catches up afterwards."""
    run_id = token_hex(4)
    run("docker", "compose", "stop", "opensearch")
    simulate("degraded", "opensearch", run_id)
    run("docker", "compose", "up", "-d", "--no-deps", "--wait", "opensearch")
    simulate("degraded", "search-catches-up", run_id)


def provider_outage() -> None:
    """Stop the identity provider once an operator has logged in."""
    drill = ["docker", "compose", "run", "--rm", "--no-deps", "-T", "simulator", "degraded", "keycloak"]
    print("+", " ".join(drill), flush=True)
    with subprocess.Popen(drill, cwd=ROOT, env=child_env(), stdout=subprocess.PIPE, text=True) as simulator:
        assert simulator.stdout
        for line in simulator.stdout:
            print(line, end="", flush=True)
            if line.strip() == "READY":
                run("docker", "compose", "stop", "keycloak")
                break
        for line in simulator.stdout:
            print(line, end="", flush=True)
    run("docker", "compose", "up", "-d", "--no-deps", "--wait", "keycloak")
    if simulator.returncode:
        sys.exit(f"the identity provider drill failed ({simulator.returncode})")


KEEP_BACKUPS = 3
RPO_S, RTO_S = 15 * 60, 60 * 60  # the plan's targets


# Each database: its superuser, its name, its volumes and what copies it off the machine.
DATABASES = {
    "postgres": ("postgres", "aegis", "postgres", "backups", "backup"),
    "identity-db": ("keycloak", "keycloak", "identity", "identity-backups", "identity-backup"),
}


def psql(sql: str, db: str = "postgres") -> str:
    user, name, *_ = DATABASES[db]
    return subprocess.run(
        ["docker", "compose", "exec", "-T", "-u", "postgres", db, "psql", "-U", user, "-d", name, "-tAc", sql],
        cwd=ROOT, env=child_env(), check=True, capture_output=True, text=True,
    ).stdout.strip()  # fmt: skip


def in_postgres(script: str, db: str = "postgres") -> str:
    return subprocess.run(
        ["docker", "compose", "exec", "-T", "-u", "postgres", "-e", f"PGUSER={DATABASES[db][0]}", db, "sh", "-c", script],
        cwd=ROOT, env=child_env(), check=True, capture_output=True, text=True,
    ).stdout.strip()  # fmt: skip


def backup() -> None:
    """A base backup of both databases, checked against its manifest; older ones and the WAL they alone
    need are removed."""
    for db in DATABASES:
        name = time.strftime("%Y%m%dT%H%M%S", time.gmtime())
        in_postgres(
            f"pg_basebackup -D /backup/base/{name} -Fp -X stream -c fast"
            f" && pg_verifybackup -q /backup/base/{name}", db
        )  # fmt: skip
        kept = in_postgres("ls -1 /backup/base", db).split()
        for old in kept[:-KEEP_BACKUPS]:
            in_postgres(f"rm -rf /backup/base/{old}", db)
        oldest = kept[-KEEP_BACKUPS:][0]
        first_wal = in_postgres(
            f"sed -n 's/^START WAL LOCATION: .* (file \\(.*\\))$/\\1/p' /backup/base/{oldest}/backup_label",
            db,
        )
        in_postgres(f"pg_archivecleanup /backup/wal {first_wal}", db)
        size = in_postgres(f"du -sm /backup/base/{name} | cut -f1", db)
        print(
            f"backup of {db} {name}: {size} MB, verified against its manifest; "
            f"{min(len(kept), KEEP_BACKUPS)} kept",
            flush=True,
        )


def shipped(db: str = "postgres") -> float:
    """When a database's backup volume was last copied off the machine, completely."""
    out = subprocess.run(["docker", "compose", "exec", "-T", f"{DATABASES[db][4]}-ship", "cat", "/tmp/shipped"],
                         check=False, cwd=ROOT, env=child_env(), capture_output=True, text=True).stdout  # fmt: skip
    return float(out.strip() or 0)


def offsite_checks() -> None:
    """The off-site store holds only ciphertext, refuses deletions, and is useless without the key."""
    secret = dotenv()
    plain = subprocess.run(
        ["docker", "compose", "exec", "-T", "offsite", "sh", "-c",
         "grep -rl 'START WAL LOCATION' /data/postgres /data/identity | wc -l"],
        cwd=ROOT, env=child_env(), check=True, capture_output=True, text=True,
    ).stdout.strip()  # fmt: skip
    if plain != "0":
        sys.exit(f"restore drill: {plain} files in the off-site store are readable without the key")

    # Deleting what is not there: an append-only store refuses (403) before it looks (404).
    def store(method: str, path: str, user: str, password: str) -> str:
        with tempfile.TemporaryDirectory() as tmp:
            ca = Path(tmp) / "ca.pem"
            ca.write_bytes(base64.b64decode(secret["AEGIS_CA_CERT"]))
            return subprocess.run(
                ["docker", "run", "--rm", "-i", "--network", "aegis_offsite", "-v", f"{ca}:/ca.pem:ro",
                 "--entrypoint", "curl", "aegis-opensearch:local", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                 "-K", "-", "--cacert", "/ca.pem", "-X", method, f"https://offsite:8000/{path}"],
                input=f'user = "{user}:{password}"\n',
                cwd=ROOT, check=True, capture_output=True, text=True,
            ).stdout  # fmt: skip

    logins = {
        "postgres": secret["AEGIS_OFFSITE_PASSWORD"],
        "identity": secret["AEGIS_OFFSITE_IDENTITY_PASSWORD"],
    }
    for user, other in (("postgres", "identity"), ("identity", "postgres")):
        status = store("DELETE", f"{user}/snapshots/" + "0" * 64, user, logins[user])
        if status != "403":
            sys.exit(f"restore drill: the off-site store answered {status} to a deletion by {user}, not 403")
        if (own := store("GET", f"{user}/config", user, logins[user])) != "200":
            sys.exit(f"restore drill: the off-site store answered {own} to {user} reading its own copies")
        if (theirs := store("GET", f"{other}/config", user, logins[user])) not in ("401", "403"):
            sys.exit(
                f"restore drill: the off-site store answered {theirs} to {user} reading {other}'s copies"
            )
    wrong = subprocess.run(
        ["docker", "compose", "exec", "-T", "-e", "RESTIC_PASSWORD=not-the-key", "backup-ship", "sh", "-c",
         "RESTIC_CACERT=/tmp/ca.pem RESTIC_CACHE_DIR=/tmp/cache restic snapshots"],
        check=False, cwd=ROOT, env=child_env(), capture_output=True, text=True,
    )  # fmt: skip
    if wrong.returncode == 0:
        sys.exit("restore drill: the off-site copies opened with a wrong key")
    print("PASS  off-site store: ciphertext only, deletions refused, a wrong key opens nothing,"
          " neither login reads the other's copies", flush=True)  # fmt: skip


# Every account with its password and code, as one hash. Nothing in the drill changes them.
PEOPLE = """
SELECT md5(string_agg(u.id || u.username || c.id || c.type || c.secret_data, '' ORDER BY u.id, c.id))
FROM user_entity u JOIN credential c ON c.user_id = u.id
"""


def bring_back(db: str, copier: str) -> None:
    """Restore one database from the off-site copy alone, checked and decrypted, and wait until it serves."""

    def inside(script: str, capture: bool = False) -> str:
        return subprocess.run(
            ["docker", "compose", "run", "--rm", "--no-deps", "-T", "--entrypoint", "sh", db, "-c", script],
            cwd=ROOT, env=child_env(), check=True, stdout=subprocess.PIPE if capture else None, text=True,
        ).stdout or ""  # fmt: skip

    inside("chown postgres:postgres /backup")
    run("docker", "compose", "run", "--rm", "--no-deps", f"{copier}-restore")
    latest = inside("ls /backup/base", capture=True).split()[-1]
    data = "/var/lib/postgresql/18/docker"
    inside(
        f"pg_verifybackup -q -n /backup/base/{latest}"
        f" && mkdir -p {data} && cp -a /backup/base/{latest}/. {data}/ && touch {data}/recovery.signal"
        f" && chown -R postgres:postgres /var/lib/postgresql && chmod 700 {data}"
    )
    run("docker", "compose", "up", "-d", "--no-deps", "--wait", db)
    while psql("SELECT pg_is_in_recovery()", db) != "f":
        time.sleep(1)


def restore_drill() -> None:
    """Lose both databases and their local backups under traffic, restore them from the encrypted off-site
    copies alone, and check that what came back is whole."""
    run_id = token_hex(4)

    def simulate(*args: str) -> None:
        run("docker", "compose", "run", "--rm", "--no-deps", "simulator", *args)

    def mark(phase: str) -> str:
        printed = subprocess.run(
            ["docker", "compose", "run", "--rm", "--no-deps", "-T", "simulator", "restore", "mark", run_id, phase],
            cwd=ROOT, env=child_env(), check=True, capture_output=True, text=True,
        ).stdout  # fmt: skip
        return json.loads(printed.strip().splitlines()[-1])["head"]

    heads = [mark("before")]
    backup()
    heads.append(mark("after"))
    backed_up = time.time()
    while min(shipped(db) for db in DATABASES) < backed_up:  # the new base backups off the machine
        if time.time() - backed_up > 180:
            sys.exit("restore drill: a base backup did not reach the off-site store within 3 minutes")
        time.sleep(5)
    offsite_checks()
    people = psql(PEOPLE, "identity-db")
    # A heartbeat committed twice a second until the disk is lost: the newest one
    # restored says how much was lost. Events are no measure: Kafka keeps them.
    tickers = []
    for db, (user, name, *_) in DATABASES.items():
        psql("CREATE TABLE IF NOT EXISTS restore_drill_ticks (at timestamptz NOT NULL)", db)
        ticker = subprocess.Popen(
            ["docker", "compose", "exec", "-T", "-u", "postgres", db, "psql", "-q", "-U", user, "-d", name],
            cwd=ROOT, env=child_env(), stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, text=True,
        )  # fmt: skip
        assert ticker.stdin
        ticker.stdin.write("INSERT INTO restore_drill_ticks VALUES (clock_timestamp()) \\watch 0.5\n")
        ticker.stdin.flush()
        tickers.append(ticker)
    ticks_from = time.time()
    traffic = ["docker", "compose", "run", "--rm", "--no-deps", "-e", "RATE=50", "-e", "DURATION=300s"]
    traffic += ["-e", "ONLY=gateway", "load", "/scripts/gateway.js"]
    print("+", " ".join(traffic), "(in the background)", flush=True)
    with subprocess.Popen(traffic, cwd=ROOT, env=child_env(), stdout=subprocess.DEVNULL) as load:
        time.sleep(5)
        if any(ticker.poll() is not None for ticker in tickers):
            sys.exit("restore drill: a heartbeat stopped, so the loss could not be measured")
        time.sleep(70)  # with the 5: longer than archive_timeout, so the second incident is archived
        # The loss is measured from heartbeats that reached the off-site copy: wait for a WAL
        # segment written after they began, then for a copy that started after it (the second
        # one to finish). A fixed wait sometimes ended before any heartbeat had left.
        deadline = time.monotonic() + 240
        for db in DATABASES:
            while int(in_postgres("stat -c %Y $(ls -t /backup/wal/* | head -1)", db)) <= ticks_from:
                if time.monotonic() > deadline:
                    sys.exit(f"restore drill: no WAL of {db} archived since the heartbeats began")
                time.sleep(2)
        seen, copies = {db: shipped(db) for db in DATABASES}, dict.fromkeys(DATABASES, 0)
        while min(copies.values()) < 2:
            if time.monotonic() > deadline:
                sys.exit("restore drill: an off-site copy did not run twice in time")
            time.sleep(2)
            for db in DATABASES:
                if (now := shipped(db)) != seen[db]:
                    seen[db], copies[db] = now, copies[db] + 1
        print("losing both databases and their local backups now", flush=True)
        lost_at = time.time()
        # A crash, not a shutdown: a clean stop would archive the last WAL first.
        gone = [*DATABASES, *(f"{d[4]}-ship" for d in DATABASES.values())]
        run("docker", "compose", "kill", *gone)
        run("docker", "compose", "rm", "--force", *gone)
        run("docker", "volume", "rm", *(f"aegis_{v}" for d in DATABASES.values() for v in d[2:4]))
        for db, (*_, copier) in DATABASES.items():
            bring_back(db, copier)
        # Only what stopped with the databases; nothing else is recreated.
        run("docker", "compose", "up", "-d", "--wait", "--no-recreate")
        recovered_at = time.time()
        lost = {}
        for db in DATABASES:
            lost[db] = lost_at - float(
                psql("SELECT extract(epoch FROM max(at)) FROM restore_drill_ticks", db)
            )
            psql("DROP TABLE restore_drill_ticks", db)
        for ticker in tickers:
            ticker.kill()
        load.terminate()
    lost_s, took_s = max(lost.values()), recovered_at - lost_at
    for db, seconds in lost.items():
        print(f"data lost in {db}: the last {seconds:.1f} s of writes (target {RPO_S // 60} min)", flush=True)
    print(
        f"recovery: {took_s:.0f} s from losing the disks to serving again (target {RTO_S // 60} min)",
        flush=True,
    )
    if not people or psql(PEOPLE, "identity-db") != people:
        sys.exit("restore drill: Keycloak's accounts or their credentials are not what they were")
    print("PASS  Keycloak's accounts and credentials came back unchanged", flush=True)
    simulate("restore", "check", run_id, *heads)
    simulate("degraded", "recovered")
    if lost_s > RPO_S or took_s > RTO_S:
        sys.exit("restore drill: a target was missed")
    print("PASS  restored within both targets, chains intact", flush=True)


# Kubernetes staging (G7d): a kind cluster driven entirely from the tools image.
KIND_NODE = "kindest/node:v1.34.0@sha256:7416a61b42b1662ca6ca89f02028ac133a309a2a30ba309614e8ec94d976dc5a"
REGISTRY_IMAGE = "registry@sha256:5899cc96578f6bebce9d7cf8a910ced5f15b42ca5914544d2552ba8e89cfb92a"
# One registry, two names: the host pushes to localhost:18500, the cluster and the
# tools container pull from aegis-registry:5000. Digests are the same under both.
PUSH, PULL = "localhost:18500", "aegis-registry:5000"
CNPG_CHART = "0.30.0"
METRICS_CHART = "3.14.0"
# Images the cluster runs that Compose does not.
EXTRA_IMAGES = {
    "postgres": "ghcr.io/cloudnative-pg/postgresql:18.7-standard-trixie@sha256:4c7059a6c3e560e40347075e8a929c6a62aa3ca87daa0b7d53129f90212de6d5",
    "cloudnative-pg": "ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0@sha256:6ed63fb1eabc68487e1abdc5ca70973ccb8caced885f887a8953f0260ca9293e",
}  # fmt: skip
OUT = ROOT / "deploy" / "out"
HELM_REPOS = "helm repo add cnpg https://cloudnative-pg.github.io/charts >/dev/null && " \
    "helm repo add metrics-server https://kubernetes-sigs.github.io/metrics-server/ >/dev/null && " \
    "helm repo update >/dev/null"  # fmt: skip


def tools_image() -> None:
    """On Linux the image's user gets this user's number: both write to deploy/out."""
    mine = os.getuid() if hasattr(os, "getuid") else 0  # Docker Desktop maps owners itself
    run(
        "docker",
        "build",
        "-q",
        "-t",
        "aegis-tools:local",
        "--build-arg",
        f"UID={mine or 10001}",
        "deploy/tools",
    )


def socket_group() -> list[str]:
    """On Linux the Docker socket often belongs to a group of its own; the tools' user is in group 0."""
    socket = Path("/var/run/docker.sock")
    return ["--group-add", str(socket.stat().st_gid)] if os.name == "posix" and socket.exists() else []


def tools(*cmd: str, check: bool = True, capture: bool = False, stdin: str | None = None) -> str:
    """Run a command in the pinned tools image, next to the cluster."""
    full = ["docker", "run", "--rm", "-i", *socket_group(), "--network", "kind", "-v", "/var/run/docker.sock:/var/run/docker.sock",
            "-v", "aegis-tools-home:/home/tools", "-v", f"{ROOT}:/work", "-w", "/work",
            "-e", "COSIGN_PASSWORD", "-e", "COSIGN_PRIVATE_KEY", "-e", "SYFT_REGISTRY_INSECURE_USE_HTTP=true",
            "aegis-tools:local", *cmd]  # fmt: skip
    print("+", " ".join(cmd), flush=True)
    done = subprocess.run(full, cwd=ROOT, check=False, capture_output=capture, text=True, input=stdin)
    if check and done.returncode:
        sys.exit(f"{cmd[0]} failed: {done.stderr if capture else ''}")
    return done.stdout if capture else ""


def kubectl(*args: str, capture: bool = False, check: bool = True, stdin: str | None = None) -> str:
    return tools("kubectl", *args, capture=capture, check=check, stdin=stdin)


def firing() -> set[tuple[str, str]]:
    # Alertmanager's port on this machine, and nothing else, verified against the lab authority.
    # nosemgrep: python.lang.security.audit.httpsconnection-detected.httpsconnection-detected
    connection = http.client.HTTPSConnection("127.0.0.1", 18093, timeout=5, context=lab_tls())
    try:
        connection.request("GET", "/api/v2/alerts?active=true&silenced=false&inhibited=false")
        alerts = json.load(connection.getresponse())
    finally:
        connection.close()
    return {(a["labels"]["alertname"], a["labels"].get("instance", "")) for a in alerts}


def until(what: str, check, limit: float) -> float:
    started = time.monotonic()
    while not check():
        if time.monotonic() - started > limit:
            sys.exit(f"alert drill: {what} did not happen within {limit:.0f} s")
        time.sleep(5)
    return time.monotonic() - started


def alert_drill() -> None:
    """A real fault raises its alert in Alertmanager, and the alert clears when the fault does."""
    until("the watchdog arriving", lambda: ("AegisWatchdog", "") in firing(), 120)
    print("alert drill: watchdog arrives, so rules run and alerts are delivered")
    key = ("AegisGatewayDown", "aegis-gateway-2:9002")
    run("docker", "stop", "--timeout", "20", "aegis-gateway-2")
    try:
        took = until("AegisGatewayDown", lambda: key in firing(), 300)
        print(f"alert drill: AegisGatewayDown reached Alertmanager {took:.0f} s after the gateway stopped")
    finally:
        run("docker", "start", "aegis-gateway-2")
    took = until("the alert clearing", lambda: key not in firing(), 300)
    print(f"alert drill: cleared {took:.0f} s after the gateway came back")


def kube_up() -> None:
    """An empty staging cluster: three nodes, a local registry, the database operator and metrics."""
    tools_image()
    run("docker", "network", "create", "kind", check=False)
    if subprocess.run(["docker", "inspect", "aegis-registry"], check=False, capture_output=True).returncode:
        run("docker", "run", "-d", "--restart=unless-stopped", "--name", "aegis-registry", "--network", "kind",
            "-p", "127.0.0.1:18500:5000", REGISTRY_IMAGE)  # fmt: skip
    if "aegis" not in tools("kind", "get", "clusters", capture=True).split():
        tools(
            "kind",
            "create",
            "cluster",
            "--config",
            "deploy/kind/cluster.yaml",
            "--image",
            KIND_NODE,
            "--wait",
            "120s",
        )
    tools("sh", "-c", "mkdir -p ~/.kube && kind get kubeconfig --name aegis --internal > ~/.kube/config")
    # The registry speaks plain HTTP on the cluster's own network.
    hosts = f'[host."http://{PULL}"]\\n  capabilities = ["pull", "resolve"]\\n'
    for node in tools("kind", "get", "nodes", "--name", "aegis", capture=True).split():
        run("docker", "exec", node, "sh", "-c",
            f"mkdir -p /etc/containerd/certs.d/{PULL} && printf '{hosts}' > /etc/containerd/certs.d/{PULL}/hosts.toml")  # fmt: skip
    kubectl(
        "taint", "nodes", "-l", "aegis.io/pool=backends", "aegis.io/pool=backends:NoSchedule", "--overwrite"
    )
    # The operator's image is injected into database pods, so it too comes by digest.
    operator = push("cloudnative-pg", EXTRA_IMAGES["cloudnative-pg"])
    named, digest = operator.split("@")
    repository = named.rsplit(":", 1)[0]
    tools("sh", "-c", f"{HELM_REPOS} && "
          f"helm upgrade --install cnpg cnpg/cloudnative-pg --version {CNPG_CHART} -n cnpg-system --create-namespace "
          f"--set image.repository={repository} --set image.tag={digest_tag(EXTRA_IMAGES['cloudnative-pg'])}@{digest} --wait && "
          f"helm upgrade --install metrics-server metrics-server/metrics-server --version {METRICS_CHART} -n kube-system "
          "--set 'args={--kubelet-insecure-tls}' --wait")  # fmt: skip
    kubectl("get", "nodes", "-o", "wide")


def kube_down() -> None:
    """Delete the staging cluster and its registry."""
    tools("kind", "delete", "cluster", "--name", "aegis", check=False)
    run("docker", "rm", "-f", "aegis-registry", check=False)


def digest_tag(source: str) -> str:
    name = source.split("@")[0]
    return name.rsplit(":", 1)[1] if ":" in name.rsplit("/", 1)[-1] else "latest"


def push(key: str, source: str) -> str:
    """Copy an image into the staging registry; returns its reference there, by digest."""
    if (
        "@" in source
        and subprocess.run(
            ["docker", "image", "inspect", source], check=False, capture_output=True
        ).returncode
    ):
        run("docker", "pull", "-q", source)
    tag = digest_tag(source)
    if tag == "local":
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, check=True,
                                capture_output=True, text=True).stdout.strip()  # fmt: skip
        tag = commit + ("-dirty" if subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, check=True,
                                                   capture_output=True, text=True).stdout.strip() else "")  # fmt: skip
    target = f"{PUSH}/aegis/{key}:{tag}"
    run("docker", "tag", source, target)
    printed = subprocess.run(["docker", "push", "--platform", "linux/amd64", target], check=True,
                             capture_output=True, text=True).stdout  # fmt: skip
    digest = re.findall(r"digest: (sha256:[0-9a-f]{64})", printed)[-1]
    # Tag and digest: the digest decides what runs; the tag tells people (and the
    # database operator, which reads the Postgres version from it) what it is.
    return f"{PULL}/aegis/{key}:{tag}@{digest}"


def kube_deploy() -> None:
    """Build once, push, SBOM, scan, sign, verify, then deploy by digest. Safe to repeat."""
    secrets = dotenv()
    os.environ["COSIGN_PASSWORD"] = secrets["COSIGN_PASSWORD"]
    run("docker", "compose", "build")
    sources = json.loads(subprocess.run(["uv", "run", "-q", "--no-project", "--with", "pyyaml", "deploy/kube_values.py",
                                         "--images"], cwd=ROOT, check=True, capture_output=True, text=True).stdout)  # fmt: skip
    sources["postgres"] = EXTRA_IMAGES["postgres"]
    (OUT / "sbom").mkdir(parents=True, exist_ok=True)
    (OUT / "scan").mkdir(exist_ok=True)
    if not (OUT / "cosign.key").exists():
        tools("sh", "-c", "cd deploy/out && cosign generate-key-pair >/dev/null")
    # The encrypted key goes in through the environment, so whoever owns the file
    # on this machine, the tools image's own user can sign.
    os.environ["COSIGN_PRIVATE_KEY"] = (OUT / "cosign.key").read_text(encoding="utf-8")
    images, findings = {}, {}
    for key, source in sources.items():
        ref = images[key] = push(key, source)
        sbom = f"deploy/out/sbom/{key}.spdx.json"
        # Written afresh: an old copy may belong to another user than the tools image's.
        (ROOT / sbom).unlink(missing_ok=True)
        tools("syft", "-q", ref, "-o", f"spdx-json={sbom}")
        # Scanned from the SBOM: what was scanned is what was signed and what runs.
        report = subprocess.run(
            ["docker", "run", "--rm", "-v", f"{ROOT}:/src", "-w", "/src", "-v", "aegis-trivy:/root/.cache", TRIVY,
             "sbom", "--quiet", "--severity", "CRITICAL", "--ignore-unfixed", "--format", "json", sbom],
            check=True, capture_output=True, text=True,
        ).stdout  # fmt: skip
        (OUT / "scan" / f"{key}.json").write_text(report, encoding="utf-8")
        found = sorted({v["VulnerabilityID"] for r in json.loads(report).get("Results") or []
                        for v in r.get("Vulnerabilities") or []})  # fmt: skip
        findings[key] = found
        # No public transparency log: the key is the trust root of this staging cluster.
        sign = ["--key", "env://COSIGN_PRIVATE_KEY", "--tlog-upload=false", "--allow-http-registry", "-y"]
        tools("cosign", "sign", *sign, ref)
        tools("cosign", "attest", *sign, "--type", "spdxjson", "--predicate", sbom, ref)
    # Before anything is released: each signature, and the signed SBOM, checks out against our key.
    check = ["--key", "deploy/out/cosign.pub", "--insecure-ignore-tlog=true", "--allow-http-registry",
             "--allow-insecure-registry"]  # fmt: skip
    for ref in images.values():
        tools("cosign", "verify", *check, ref, capture=True)
        tools("cosign", "verify-attestation", *check, "--type", "spdxjson", ref, capture=True)
    print("signatures and SBOM attestations: verified for", len(images), "images")
    own = {k: v for k, v in findings.items() if k.startswith("aegis-") and v}
    for key, found in findings.items():
        print(f"critical, fixable: {key}: {', '.join(found) or 'none'}")
    if own:
        sys.exit(f"our images have fixable critical vulnerabilities: {own}")
    (OUT / "images.json").write_text(json.dumps({"images": images}, indent=2), encoding="utf-8")
    release()


def release(*extra: str, check: bool = True) -> int:
    """Install or upgrade the release from deploy/out/images.json."""
    # Without the authority's key, which the deploying role cannot read (ADR 0025).
    secrets = dict(dotenv())
    namespace = {
        "apiVersion": "v1", "kind": "Namespace",
        "metadata": {"name": "aegis", "labels": {
            f"pod-security.kubernetes.io/{mode}": "restricted" for mode in ("enforce", "audit", "warn")}},
    }  # fmt: skip
    # Secrets go through standard input, never a command line or a file in the chart.
    roles = {"pg-aegis-owner": "aegis_owner", "pg-aegis-app": "aegis_app", "pg-aegis-platform": "aegis_platform",
             "pg-aegis-ingest": "aegis_ingest", "pg-keycloak": "keycloak"}  # fmt: skip
    passwords = {"aegis_owner": "AEGIS_OWNER_PASSWORD", "aegis_app": "AEGIS_APP_PASSWORD",
                 "aegis_platform": "AEGIS_PLATFORM_PASSWORD", "aegis_ingest": "AEGIS_INGEST_PASSWORD",
                 "keycloak": "KEYCLOAK_DB_PASSWORD"}  # fmt: skip
    items = [namespace, {"apiVersion": "v1", "kind": "Secret", "type": "Opaque",
                         "metadata": {"name": "aegis-secrets", "namespace": "aegis"}, "stringData": secrets}]  # fmt: skip
    items += [{"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/basic-auth",
               "metadata": {"name": name, "namespace": "aegis", "labels": {"cnpg.io/reload": "true"}},
               "stringData": {"username": user, "password": secrets[passwords[user]]}}
              for name, user in roles.items()]  # fmt: skip
    # The databases' certificates and the authority that signed them, for the operator.
    pem = {k: base64.b64decode(secrets[k]).decode() for k in
           ("AEGIS_CA_CERT", "AEGIS_POSTGRES_CERT", "AEGIS_POSTGRES_KEY", "AEGIS_IDENTITY_DB_CERT", "AEGIS_IDENTITY_DB_KEY")}  # fmt: skip
    items += [{"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/tls",
               "metadata": {"name": f"{db}-server-tls", "namespace": "aegis", "labels": {"cnpg.io/reload": "true"}},
               "stringData": {"tls.crt": pem[f"AEGIS_{env}_CERT"], "tls.key": pem[f"AEGIS_{env}_KEY"]}}
              for db, env in (("postgres", "POSTGRES"), ("identity-db", "IDENTITY_DB"))]  # fmt: skip
    items.append({"apiVersion": "v1", "kind": "Secret", "type": "Opaque",
                  "metadata": {"name": "lab-ca", "namespace": "aegis", "labels": {"cnpg.io/reload": "true"}},
                  "stringData": {"ca.crt": pem["AEGIS_CA_CERT"]}})  # fmt: skip
    kubectl("apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))
    backends = kubectl("get", "nodes", "-l", "aegis.io/pool=backends", "-o", "jsonpath={.items[0].spec.podCIDR}",
                       capture=True).strip()  # fmt: skip
    values = json.loads((OUT / "images.json").read_text(encoding="utf-8"))
    (OUT / "release.json").write_text(json.dumps({**values, "backendNetwork": backends}), encoding="utf-8")
    full = ["helm", "upgrade", "--install", "aegis", "deploy/helm/aegis", "-n", "aegis",
            "-f", "deploy/helm/aegis/values-services.yaml", "-f", "deploy/out/release.json",
            "--wait", "--wait-for-jobs", "--timeout", "15m", *extra]  # fmt: skip
    started = time.monotonic()
    code = subprocess.run(["docker", "run", "--rm", "--network", "kind", "-v", "aegis-tools-home:/home/tools", "-v", f"{ROOT}:/work",
                           "-w", "/work", "aegis-tools:local", *full], cwd=ROOT, check=False).returncode  # fmt: skip
    print(f"release: {'ready' if code == 0 else 'FAILED'} after {time.monotonic() - started:.0f} s")
    if check and code:
        sys.exit(code)
    return code


def kube_values() -> None:
    """Write the chart's service values and Envoy copy from compose.yaml."""
    run("uv", "run", "-q", "--no-project", "--with", "pyyaml", "deploy/kube_values.py")


def kube_release() -> None:
    """Install or upgrade the release from the images kube-deploy last verified, without rebuilding."""
    release()


def kube_smoke() -> None:
    """helm test: the attack simulator registers the banks inside the cluster, then attacks them."""
    tools("helm", "test", "aegis", "-n", "aegis", "--timeout", "20m", "--logs")


def kube_status() -> None:
    kubectl("get", "pods,pvc,hpa,pdb", "-n", "aegis", "-o", "wide")
    tools("helm", "history", "aegis", "-n", "aegis")


def kube_rollback() -> None:
    """A bad release does not take the service down, and a rollback restores the last good one."""
    images = json.loads((OUT / "images.json").read_text(encoding="utf-8"))["images"]
    good = int(
        json.loads(tools("helm", "status", "aegis", "-n", "aegis", "-o", "json", capture=True))["version"]
    )
    watch = watcher()
    # A plausible mistake: the gateway is pointed at another of our signed images.
    bad = json.dumps({"images": {**images, "aegis-gateway": images["aegis-control-plane"]}})
    (OUT / "bad.json").write_text(bad, encoding="utf-8")
    code = release("-f", "deploy/out/bad.json", "--timeout", "3m", check=False)
    (OUT / "bad.json").unlink()
    if code == 0:
        sys.exit("the bad release was accepted")
    kubectl("get", "pods", "-n", "aegis", "-l", "app.kubernetes.io/name=edge")
    started = time.monotonic()
    tools("helm", "rollback", "aegis", str(good), "-n", "aegis", "--wait", "--timeout", "10m")
    print(f"rollback: to revision {good} in {time.monotonic() - started:.0f} s")
    kubectl("rollout", "status", "statefulset/edge", "-n", "aegis", "--timeout", "5m")
    running = kubectl("get", "pods", "-n", "aegis", "-l", "app.kubernetes.io/name=edge", "-o",
                      "jsonpath={range .items[*]}{.spec.containers[1].image}{'\\n'}{end}", capture=True).split()  # fmt: skip
    if set(running) != {images["aegis-gateway"]}:
        sys.exit(f"gateways run {set(running)}, not the last good image")
    result = finish(watch)
    print(f"rollback: gateways back on {images['aegis-gateway']}")
    if result["failed"]:
        sys.exit(
            f"{result['failed']} of {result['sent']} requests failed during the bad release and the rollback"
        )


# kind's network drops a packet now and then while it applies network policies to
# changing pods. TCP sends it again after 1, 3 and 7 seconds, so the watcher waits
# 10 and looks the name up once. What the platform itself loses still counts: an
# error, a refused connection, or a pod that is gone, which never answers.
WATCH = """
import base64, functools, json, os, socket, ssl, time, urllib.error, urllib.request
from datetime import datetime, timezone
secure = ssl.create_default_context(cadata=base64.b64decode(os.environ["AEGIS_CA_CERT"]).decode())
sent = failed = slow = 0; worst = 0.0; first = said = time.monotonic(); what = []
socket.getaddrinfo = functools.cache(socket.getaddrinfo)
while time.monotonic() - first < float(__import__("os").environ["SECONDS_"]):
    sent += 1; error = None; asked = time.monotonic()
    try:
        urllib.request.urlopen(urllib.request.Request("https://envoy:8080/", headers={"Host": "bank-a.example"}), timeout=10, context=secure)
    except urllib.error.HTTPError as e:
        if e.code >= 500:
            error = f"{e.code} {e.read(200)!r}"
    except Exception as e:
        error = repr(e)
    took = time.monotonic() - asked
    slow += took > 1; worst = max(worst, took)
    if error:
        failed += 1
        what = [*what, f"{datetime.now(timezone.utc):%H:%M:%S.%f} after {took:.2f} s: {error}"][-20:]
    if time.monotonic() - said > 1:
        print(json.dumps({"sent": sent, "failed": failed, "slow": slow, "worst": round(worst, 2), "what": what}), flush=True); said = time.monotonic()
    time.sleep(0.05)
"""


def watcher(seconds: int = 900) -> str:
    """A pod that asks the gateway twenty times a second and counts answers that are not decisions."""
    images = json.loads((OUT / "images.json").read_text(encoding="utf-8"))["images"]
    pod = {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": "watch", "namespace": "aegis", "labels": {"net.aegis.io/edge": "true"}},
        "spec": {
            "restartPolicy": "Never", "automountServiceAccountToken": False,
            "nodeSelector": {"aegis.io/pool": "platform"},
            "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [{
                "name": "watch", "image": images["aegis-lab"], "command": ["python", "-c", WATCH],
                "env": [{"name": "SECONDS_", "value": str(seconds)},
                        {"name": "AEGIS_CA_CERT", "valueFrom": {"secretKeyRef": {"name": "aegis-secrets", "key": "AEGIS_CA_CERT"}}}],
                "securityContext": {"runAsUser": 65532, "allowPrivilegeEscalation": False,
                                    "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
                "resources": {"limits": {"cpu": "200m", "memory": "128Mi"}},
            }],
        },
    }  # fmt: skip
    kubectl("delete", "pod", "watch", "-n", "aegis", "--ignore-not-found")
    kubectl("apply", "-f", "-", stdin=json.dumps(pod))
    kubectl("wait", "pod/watch", "-n", "aegis", "--for=condition=Ready", "--timeout=120s")
    return "watch"


def kube_gate() -> None:
    """From no cluster: deployed, upgraded, attacked from inside, then a bad release rolled back."""
    for step in (kube_up, kube_deploy, kube_release, kube_smoke, kube_rollback):
        print(f"\n=== {step.__name__}", flush=True)
        started = time.monotonic()
        step()
        print(f"{step.__name__}: done in {time.monotonic() - started:.0f} s", flush=True)
    kube_status()


def finish(pod: str) -> dict:
    time.sleep(12)  # a request still waiting must be counted too
    last = json.loads(kubectl("logs", pod, "-n", "aegis", "--tail=1", capture=True))
    kubectl("delete", "pod", pod, "-n", "aegis", "--wait=false")
    print(
        f"watch: {last['failed']} of {last['sent']} requests got no decision (5xx or no answer); "
        f"{last['slow']} took over 1 s, the slowest {last['worst']} s"
    )
    for failure in last["what"]:
        print("watch:", failure)
    return last


def dlq() -> None:
    """List events that could not be processed. `dlq-replay` sends them through again."""
    run("docker", "compose", "run", "--rm", "--no-deps", "topics", "dlq")


def dlq_replay() -> None:
    """Send the events listed by `dlq` through the pipeline again, once the cause is fixed."""
    run("docker", "compose", "run", "--rm", "--no-deps", "topics", "dlq", "replay")


def load() -> None:
    """Measure latency and throughput while mixing in attacks."""
    run("docker", "compose", "run", "--rm", "--no-deps", "load", "/scripts/gateway.js")


def scrape(container: str, port: int) -> dict[str, float]:
    """A container's Prometheus metrics, read on its own loopback, so there is no one to verify."""
    text = subprocess.run(
        ["docker", "run", "--rm", "--network", f"container:{container}", GO,
         "wget", "-qO-", "--no-check-certificate", f"https://127.0.0.1:{port}/metrics"],
        cwd=ROOT, check=True, capture_output=True, text=True,
    ).stdout  # fmt: skip
    values = {}
    for line in text.splitlines():
        if line and not line.startswith("#"):
            name, _, value = line.rpartition(" ")
            values[name] = float(value)
    return values


def quantiles(before: list[dict], after: list[dict], metric: str) -> str:
    """Upper bounds of p50, p95 and p99 of a histogram over the run, across containers."""
    buckets: dict[float, float] = {}
    for old, new in zip(before, after, strict=True):
        for name, value in new.items():
            found = re.fullmatch(metric + r'_bucket\{le="([^"]+)"\}', name)
            if found:
                edge = float(found[1])
                buckets[edge] = buckets.get(edge, 0) + value - old.get(name, 0)
    edges = sorted(buckets)
    total = buckets[edges[-1]] if edges else 0
    if not total:
        return "no samples"
    said = []
    for q in (0.5, 0.95, 0.99):
        edge = next(e for e in edges if buckets[e] >= q * total)
        said.append(f"p{round(q * 100)} <= {edge * 1000:g} ms")
    return ", ".join(said) + f" ({total:.0f} samples)"


def capacity() -> None:
    """The load suite: eight kinds of traffic at about 1,000 requests a second (SCALE=0.5 halves it)."""
    cpus, memory = subprocess.run(
        ["docker", "info", "--format", "{{.NCPU}} {{.MemTotal}}"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.split()
    print(
        f"machine: {cpus} CPUs and {int(memory) / 2**30:.0f} GiB for Docker, shared by k6 and the platform",
        flush=True,
    )
    # Other work on the same machine changes the numbers: say how much there is.
    usage = subprocess.run(
        ["docker", "stats", "--no-stream", "--format", "{{.Name}} {{.CPUPerc}}"],
        cwd=ROOT, check=True, capture_output=True, text=True,
    ).stdout.splitlines()  # fmt: skip
    others = [line.split() for line in usage if line and not line.startswith("aegis-")]
    busy = sum(float(cpu.rstrip("%")) for _, cpu in others)
    print(f"other containers: {len(others)}, using {busy:.0f}% of one CPU before the run", flush=True)
    gateways = [("aegis-gateway-1", 9002), ("aegis-gateway-2", 9002)]
    detector = [("aegis-detector-1", 9003)]
    before = [scrape(*g) for g in gateways], [scrape(*d) for d in detector]
    scale = [
        "-e",
        f"SCALE={os.environ.get('SCALE', '1')}",
        "-e",
        f"DURATION={os.environ.get('DURATION', '60s')}",
    ]
    code = run(
        "docker", "compose", "run", "--rm", "--no-deps", *scale, "load", "/scripts/suite.js", check=False
    )
    time.sleep(5)  # let detection finish with the last events
    after = [scrape(*g) for g in gateways], [scrape(*d) for d in detector]
    print(
        "gateway overhead (time in gateway logic):", quantiles(before[0], after[0], "aegis_decision_seconds")
    )
    print(
        "detection delay (last event to saved alert):",
        quantiles(before[1], after[1], "aegis_detection_seconds"),
    )
    if code:
        sys.exit(code)


def browser() -> None:
    """The dashboard in a real browser, then its live view while 1,000 requests a second are offered."""
    run("docker", "compose", "run", "--rm", "--build", "e2e")
    offered = ["-e", "RATE=1000", "-e", "DURATION=120s", "-e", "ONLY=gateway"]
    behind = ["docker", "compose", "run", "--rm", "--no-deps", *offered, "load", "/scripts/gateway.js"]
    print("+", " ".join(behind), "(in the background)", flush=True)
    load = subprocess.Popen(behind, cwd=ROOT, env=child_env())
    try:
        live = run("docker", "compose", "run", "--rm", "-e", "LIVE=1", "e2e", "--grep", "@live", check=False)
    finally:
        loaded = load.wait()
    # Under this load k6 enforces only that no attack is allowed and no answer is wrong.
    if live or loaded:
        sys.exit(live or loaded)


def e2e() -> None:
    """A fresh platform: attacked, with dependencies stopped, its database lost and restored, an alert
    raised and cleared, under load, then in a browser."""
    down()
    up()
    attack()
    restore_drill()
    alert_drill()
    load()
    browser()


def check() -> None:
    for step in (guard, lint, secrets, sast, deps, experiments, unit, e2e):
        print(f"\n=== {step.__name__}", flush=True)
        step()


STEPS = (
    setup,
    env,
    secret,
    rotate,
    compose,
    vault_check,
    up,
    code,
    down,
    guard,
    lint,
    secrets,
    sast,
    deps,
    experiments,
    dataset,
    train,
    unit,
    attack,
    dlq,
    dlq_replay,
    load,
    capacity,
    alert_drill,
    asvs,
    rules,
    kube_up,
    kube_deploy,
    kube_release,
    kube_values,
    kube_smoke,
    kube_status,
    kube_rollback,
    kube_gate,
    kube_down,
    backup,
    restore_drill,
    browser,
    e2e,
    check,
)
COMMANDS = {f.__name__.replace("_", "-"): f for f in STEPS}

if __name__ == "__main__":
    takes = {"compose", "rotate", "secret"}
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS or (len(sys.argv) > 2) != (sys.argv[1] in takes):
        sys.exit(f"usage: dev.py [{' | '.join(COMMANDS)}]")
    # Stop Git Bash rewriting container paths on Windows.
    os.environ["MSYS_NO_PATHCONV"] = "1"
    if not shutil.which("docker"):
        sys.exit("docker is required")
    COMMANDS[sys.argv[1]](*sys.argv[2:])
