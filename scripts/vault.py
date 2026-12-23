"""The platform's secrets in OpenBao (ADR 0025), used by dev.py.

What opens the vault is in .vault/bootstrap.json: the key of its storage, its
certificate, and the credentials of two roles. `deploy` reads what the platform
runs with, and nothing else. `issue` creates secrets, and alone reads the key of
the certificate authority. The root token is revoked once these exist.
"""

import base64
import hashlib
import http.client
import json
import os
import ssl
import subprocess
import sys
import time
from pathlib import Path
from secrets import token_bytes
from typing import Self

ROOT = Path(__file__).resolve().parent.parent
STATE = ROOT / ".vault" / "bootstrap.json"
# Both can be changed, to try a second vault next to the first.
PROJECT = os.environ.get("AEGIS_VAULT_PROJECT", "aegis-vault")
PORT = int(os.environ.get("AEGIS_VAULT_PORT", "18200"))
# Kept apart from the rest: whoever holds it can stand in for any service.
AUTHORITY = {"AEGIS_CA_KEY"}

POLICIES = {
    "deploy": 'path "aegis/data/platform" { capabilities = ["read"] }',
    "issue": """
path "aegis/data/platform"     { capabilities = ["create", "read", "update"] }
path "aegis/data/authority"    { capabilities = ["create", "read", "update"] }
path "aegis/destroy/platform"  { capabilities = ["update"] }
path "aegis/destroy/authority" { capabilities = ["update"] }
""",
}

CERTIFICATE = """
import base64, datetime, ipaddress, json
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
key, now = ec.generate_private_key(ec.SECP256R1()), datetime.datetime.now(datetime.UTC)
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Aegis lab vault")])
cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - datetime.timedelta(hours=1)).not_valid_after(now + datetime.timedelta(days=3650))
    .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
    .sign(key, hashes.SHA256()))
b64 = lambda b: base64.b64encode(b).decode()
print(json.dumps({"cert": b64(cert.public_bytes(serialization.Encoding.PEM)), "key": b64(key.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))}))
"""


class Refused(Exception):
    def __init__(self, status: int, body: str) -> None:
        super().__init__(f"vault answered {status}: {body[:300]}")
        self.status = status


def save(state: dict) -> None:
    """Replaced in one step, readable by its owner only."""
    STATE.parent.mkdir(mode=0o700, exist_ok=True)
    new = STATE.with_suffix(".new")
    new.unlink(missing_ok=True)
    with os.fdopen(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
        json.dump(state, f, indent=1)
    new.replace(STATE)


def load() -> dict:
    return json.loads(STATE.read_text(encoding="utf-8")) if STATE.exists() else {}


def ask(state: dict, method: str, path: str, body: dict | None = None, token: str = "") -> dict:
    """One request, over TLS, accepting the vault's own certificate and no other."""
    trust = ssl.create_default_context(cadata=base64.b64decode(state["cert"]).decode())
    # nosemgrep: python.lang.security.audit.httpsconnection-detected.httpsconnection-detected
    connection = http.client.HTTPSConnection("127.0.0.1", PORT, timeout=15, context=trust)
    try:
        headers = {"X-Vault-Token": token} if token else {}
        connection.request(method, f"/v1/{path}", json.dumps(body) if body is not None else None, headers)
        reply = connection.getresponse()
        text = reply.read().decode()
    finally:
        connection.close()
    if reply.status >= 300:
        raise Refused(reply.status, text)
    return json.loads(text) if text else {}


def compose(state: dict, *args: str, **options) -> subprocess.CompletedProcess:
    """Its key and certificate go in through the environment, never a command line."""
    keys = {f"VAULT_{k.upper()}": state[k] for k in ("unseal_key", "cert", "key")}
    return subprocess.run(["docker", "compose", "-p", PROJECT, "-f", "vault/compose.yaml", *args], cwd=ROOT, check=True,
                          env=os.environ | keys, **options)  # fmt: skip


def health(state: dict) -> int:
    """200: serving. 501: never set up. 503: sealed. 429 and 473: open, but not serving yet."""
    try:
        ask(state, "GET", "sys/health")
    except Refused as e:
        return e.status
    return 200


def initialized(state: dict, limit: float = 60) -> bool:
    """Wait until the vault serves requests, or says that it was never set up."""
    until = time.monotonic() + limit
    while True:
        try:
            found = health(state)
            if found in (200, 501):
                return found == 200
            problem = (
                "it is sealed: is .vault/bootstrap.json the one it was set up with?"
                if found == 503
                else f"health {found}"
            )
        except OSError as e:
            problem = str(e)
        if time.monotonic() > until:
            sys.exit(f"vault: not ready after {limit:.0f} s ({problem})")
        time.sleep(0.5)


def start() -> dict:
    """Start the vault, and set it up the first time. Safe to repeat, also after a crash half-way."""
    state = load()
    if "unseal_key" not in state:
        made = subprocess.run(["uv", "run", "--no-project", "--with", "cryptography==49.0.0", "python", "-c", CERTIFICATE],
                              check=True, capture_output=True, text=True).stdout  # fmt: skip
        state = {"unseal_key": base64.b64encode(token_bytes(32)).decode(), **json.loads(made)}
        save(state)
    try:
        ready = health(state) == 200
    except OSError:
        ready = False
    if not ready:
        compose(state, "up", "-d", "--quiet-pull")
    if not initialized(state):
        if "roles" in state:
            # Its volume is gone. Say so: a new, empty vault would quietly get new secrets.
            sys.exit("vault: it is empty, but .vault/bootstrap.json says it held secrets. Restore its volume, "
                     "or delete .vault to begin again with new ones (old backups then stay unreadable).")  # fmt: skip
        made = ask(state, "PUT", "sys/init", {"recovery_shares": 1, "recovery_threshold": 1})
        state |= {"recovery_key": made["recovery_keys_base64"][0], "root": made["root_token"]}
        save(state)
        initialized(state)
    if "root" in state:
        configure(state)
    return state


def configure(state: dict) -> None:
    root = state["root"]
    mounts, methods = (ask(state, "GET", p, token=root) for p in ("sys/mounts", "sys/auth"))
    if "aegis/" not in mounts:
        ask(state, "POST", "sys/mounts/aegis", {"type": "kv", "options": {"version": "2"}}, root)
    if "approle/" not in methods:
        ask(state, "POST", "sys/auth/approle", {"type": "approle"}, root)
    state["roles"] = {}
    for role, policy in POLICIES.items():
        ask(state, "PUT", f"sys/policies/acl/{role}", {"policy": policy}, root)
        ask(state, "POST", f"auth/approle/role/{role}",
            {"token_policies": [role], "token_ttl": "2m", "token_max_ttl": "2m"}, root)  # fmt: skip
        role_id = ask(state, "GET", f"auth/approle/role/{role}/role-id", token=root)["data"]["role_id"]
        secret_id = ask(state, "POST", f"auth/approle/role/{role}/secret-id", {}, root)["data"]["secret_id"]
        state["roles"][role] = {"role_id": role_id, "secret_id": secret_id}
    save(state)
    ask(state, "POST", "auth/token/revoke-self", {}, root)
    del state["root"]
    save(state)
    print("vault: set up, root token revoked", flush=True)


class Session:
    """A login as one of the two roles, ended with the block."""

    def __init__(self, role: str) -> None:
        self.role = role

    def __enter__(self) -> Self:
        self.state = start()
        login = ask(self.state, "POST", "auth/approle/login", self.state["roles"][self.role])
        self.token = login["auth"]["client_token"]
        return self

    def __exit__(self, *_: object) -> None:
        ask(self.state, "POST", "auth/token/revoke-self", {}, self.token)

    def read(self, name: str) -> tuple[dict[str, str], int]:
        """The secrets under a name and their version, 0 when there are none yet."""
        try:
            found = ask(self.state, "GET", f"aegis/data/{name}", token=self.token)["data"]
        except Refused as e:
            if e.status == 404:
                return {}, 0
            raise
        return found["data"], found["metadata"]["version"]

    def write(self, name: str, values: dict[str, str], version: int) -> None:
        """Refused when someone else wrote in between. Read back before it counts."""
        body = {"data": values, "options": {"cas": version}}
        ask(self.state, "POST", f"aegis/data/{name}", body, self.token)
        if self.read(name)[0] != values:
            sys.exit(f"vault: {name} did not come back as written")

    def destroy(self, name: str, versions: list[int]) -> None:
        ask(self.state, "PUT", f"aegis/destroy/{name}", {"versions": versions}, self.token)


def deployed() -> dict[str, str]:
    """What the platform runs with. Not the certificate authority's key."""
    with Session("deploy") as s:
        return s.read("platform")[0]


def inside(state: dict, script: str) -> str:
    return compose(state, "exec", "-T", "vault", "sh", "-c", script, capture_output=True, text=True).stdout


def check() -> None:
    """The vault keeps what it promises, shown on the running one."""
    bad: list[str] = []

    def refused(what: str, call, *statuses: int) -> None:
        try:
            call()
        except Refused as e:
            if e.status in statuses:
                return
            bad.append(f"{what}: answered {e.status}")
            return
        bad.append(f"{what}: allowed")

    state = start()
    if "root" in state:
        bad.append("the root token is still there")
    refused("reading without a login", lambda: ask(state, "GET", "aegis/data/platform"), 403)
    wrong = {**state["roles"]["deploy"], "secret_id": "00000000-0000-0000-0000-000000000000"}
    refused("a wrong credential", lambda: ask(state, "POST", "auth/approle/login", wrong), 400)
    with Session("deploy") as s:
        held = s.read("platform")[0]
        if AUTHORITY & held.keys():
            bad.append("the authority's key is among the platform's secrets")
        refused("deploy reading the authority's key", lambda: s.read("authority"), 403)
        refused(
            "deploy writing", lambda: ask(state, "POST", "aegis/data/platform", {"data": {}}, s.token), 403
        )
        refused(
            "deploy listing policies", lambda: ask(state, "GET", "sys/policies/acl/issue", token=s.token), 403
        )
        ended = s.token
    refused("a token after its session", lambda: ask(state, "GET", "aegis/data/platform", token=ended), 403)
    # TLS 1.3 with its own certificate only.
    strange = ssl.create_default_context()
    strange.load_default_certs()
    for name, context in (("another authority", strange), ("TLS 1.2", None)):
        if context is None:
            context = ssl.create_default_context(cadata=base64.b64decode(state["cert"]).decode())
            context.maximum_version = ssl.TLSVersion.TLSv1_2
        # nosemgrep: python.lang.security.audit.httpsconnection-detected.httpsconnection-detected
        connection = http.client.HTTPSConnection("127.0.0.1", PORT, timeout=5, context=context)
        try:
            connection.request("GET", "/v1/sys/seal-status")
            connection.getresponse()
            bad.append(f"it answered a client with {name}")
        except OSError:
            pass
        finally:
            connection.close()
    # Neither the audit log nor the storage shows a value. Compared here, so no secret is on a command line.
    log = inside(state, "cat /openbao/logs/audit.log")
    entries = [json.loads(line) for line in log.splitlines()]
    if not any(
        e["type"] == "response" and e["request"].get("path") == "aegis/data/platform" for e in entries
    ):
        bad.append("reading the secrets left no audit entry")
    stored = base64.b64decode(inside(state, "find /openbao/file -type f -exec cat {} + | base64"))
    for name, value in held.items():
        if value in log:
            bad.append(f"the audit log shows {name}")
        if value.encode() in stored:
            bad.append(f"the storage shows {name}")
    # It opens itself after a restart, with the same content.
    before = hashlib.sha256(json.dumps(held, sort_keys=True).encode()).digest()
    compose(state, "restart", "vault")
    initialized(state)
    if hashlib.sha256(json.dumps(deployed(), sort_keys=True).encode()).digest() != before:
        bad.append("the secrets changed over a restart")
    print("FAIL" if bad else "PASS", f" the vault holds {len(held)} secrets: "
          "each role reads only its own, every read is recorded, no value is stored or logged in the clear", *bad, flush=True)  # fmt: skip
    if bad:
        sys.exit(1)
