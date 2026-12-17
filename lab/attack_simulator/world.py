"""Connections to the lab, and the identities used in it."""

import time
from pathlib import Path

import httpx
import yaml

GATEWAY = "http://envoy:8080"
CONTROL = "http://control-plane:8000/api/v1"
ISSUER = "http://issuer:8000"
HERE = Path(__file__).parent
SPECS = HERE.parent / "specs"

http = httpx.Client(timeout=10)
scenarios = yaml.safe_load((HERE / "scenarios.yaml").read_text(encoding="utf-8"))


def token(realm: str, sub: str, **options) -> str:
    reply = http.post(f"{ISSUER}/{realm}/token", json={"sub": sub, **options}).raise_for_status()
    return reply.json()["access_token"]


def operator(role: str, tenant_id: str | None = None, name: str = "operator") -> httpx.Client:
    """A control plane client with a fresh operator token."""
    claims = {"roles": [role]} | ({"tenant_id": tenant_id} if tenant_id else {})
    bearer = token("platform", f"{name}.{role}@aegis.test", aud="aegis", claims=claims, ttl=600)
    return httpx.Client(base_url=CONTROL, timeout=10, headers={"Authorization": f"Bearer {bearer}"})


def tenants() -> dict[str, str]:
    return {t["slug"]: t["id"] for t in operator("super_admin").get("/tenants").raise_for_status().json()}


def identity(name: str, sub: str | None = None, **claims) -> dict[str, str]:
    """Credential headers for a named identity, optionally as another subject."""
    if name == "anonymous":
        return {}
    spec = dict(scenarios["identities"][name])
    realm, default = spec.pop("realm"), spec.pop("sub")
    spec["claims"] = spec["claims"] | claims
    return {"Authorization": f"Bearer {token(realm, sub or default, **spec)}"}


def seen(upstream: str) -> int:
    """How many requests a backend has received."""
    return http.get(f"http://{upstream}:8000/_lab/seen").raise_for_status().json()["seen"]


def wait_until(check, seconds: float = 20, what: str = "condition"):
    deadline = time.monotonic() + seconds
    while True:
        try:
            if result := check():
                return result
        except (httpx.HTTPError, KeyError):
            pass
        if time.monotonic() > deadline:
            raise SystemExit(f"timed out waiting for {what}")
        time.sleep(0.25)
