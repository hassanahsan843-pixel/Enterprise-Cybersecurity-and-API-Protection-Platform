"""Every route against every role. A new route without a rule here fails."""

import time
from uuid import uuid4

import pytest
from app.main import app
from app.security import ROLE_PERMISSIONS
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.routing import APIRoute

from tests.conftest import as_role, client, new_tenant, token

PUBLIC = {"/healthz", "/readyz"}
OWN_CHECK = {"/internal/v1/bundle"}  # gateway token, tested in test_bundle.py
P = "/api/v1"
EXPECTED = {
    ("GET", f"{P}/auth/me"): None,
    ("POST", f"{P}/apis"): "apis:write",
    ("GET", f"{P}/apis"): "apis:read",
    ("GET", f"{P}/apis/{{api_id}}"): "apis:read",
    ("PUT", f"{P}/apis/{{api_id}}"): "apis:write",
    ("DELETE", f"{P}/apis/{{api_id}}"): "apis:write",
    ("POST", f"{P}/apis/{{api_id}}/import-openapi"): "apis:write",
    ("GET", f"{P}/apis/{{api_id}}/endpoints"): "apis:read",
    ("POST", f"{P}/credentials"): "credentials:write",
    ("GET", f"{P}/credentials"): "credentials:read",
    ("POST", f"{P}/credentials/{{credential_id}}/revoke"): "credentials:write",
    ("GET", f"{P}/events"): "events:read",
    ("GET", f"{P}/events/statistics"): "events:read",
    ("GET", f"{P}/events/{{event_id}}"): "events:read",
    ("GET", f"{P}/audit-logs"): "audit:read",
    ("POST", f"{P}/policies"): "policies:write",
    ("GET", f"{P}/policies"): "policies:read",
    ("GET", f"{P}/policies/{{policy_id}}"): "policies:read",
    ("GET", f"{P}/policies/{{policy_id}}/versions"): "policies:read",
    ("POST", f"{P}/policies/{{policy_id}}/versions"): "policies:write",
    ("POST", f"{P}/policies/{{policy_id}}/rollback"): "policies:write",
    ("POST", f"{P}/policies/{{policy_id}}/versions/{{version}}/activate"): "policies:write",
    ("POST", f"{P}/policies/{{policy_id}}/versions/{{version}}/{{decision}}"): "policies:approve",
    ("POST", f"{P}/revocations"): "tokens:revoke",
    ("GET", f"{P}/revocations"): "credentials:read",
    ("GET", f"{P}/audit-logs/verify"): "audit:read",
    ("GET", f"{P}/platform/gateways"): "gateways:read",
    ("POST", f"{P}/tenants"): "tenants:write",
    ("GET", f"{P}/tenants"): "tenants:read",
    ("POST", f"{P}/tenants/{{tenant_id}}/{{state}}"): "tenants:write",
    ("GET", f"{P}/platform/events"): "platform-events:read",
}


def test_every_route_is_covered():
    documented = {(m.upper(), path) for path, item in app.openapi()["paths"].items() for m in item}
    assert documented == EXPECTED.keys()
    hidden = {r.path for r in app.routes if isinstance(r, APIRoute) and not r.include_in_schema}
    assert hidden <= PUBLIC | OWN_CHECK


def url(path: str) -> str:
    return path.format(api_id=uuid4(), credential_id=uuid4(), event_id=uuid4(), policy_id=uuid4(), tenant_id=uuid4(),
                       version=1, decision="approve", state="suspend")  # fmt: skip


@pytest.mark.parametrize(("method", "path"), EXPECTED)
async def test_anonymous_is_refused(method, path):
    async with client() as c:
        assert (await c.request(method, url(path))).status_code == 401


@pytest.mark.parametrize("role", [*ROLE_PERMISSIONS, "customer", "SECURITY_ADMIN"])
@pytest.mark.parametrize(("method", "path"), EXPECTED)
async def test_role(role, method, path, tenant):
    needed = EXPECTED[method, path]
    permitted = needed is None or needed in ROLE_PERMISSIONS.get(role, set())
    async with as_role(role, None if role == "super_admin" else tenant) as c:
        status = (await c.request(method, url(path))).status_code
    # An empty body or a random ID may still be refused, but not as "forbidden".
    assert (status != 403) if permitted else (status == 403), status


async def test_bad_tokens(tenant):
    good = token(["security_admin"], tenant)
    # nosemgrep: python.cryptography.security.insufficient-ec-key-size.insufficient-ec-key-size
    other = ec.generate_private_key(ec.SECP256R1())
    bad = {
        "wrong key": token(["security_admin"], tenant, key=other),
        "expired": token(["security_admin"], tenant, exp=time.time() - 120),
        "wrong audience": token(["security_admin"], tenant, aud="bank-api"),
        "wrong issuer": token(["security_admin"], tenant, iss="http://issuer.test/bank-a"),
        "ID token": token(["security_admin"], tenant, header={"typ": "JWT"}),
        "unknown key": token(["security_admin"], tenant, header={"kid": "2"}),
        "tenant is not an ID": token(["security_admin"], "' OR 1=1"),
        "altered": good[:-6] + "AAAAAA",
        "junk": "a.b.c",
    }
    for name, value in bad.items():
        async with client(value) as c:
            assert (await c.get("/api/v1/apis")).status_code == 401, name
    async with client(good) as c:
        assert (await c.get("/api/v1/apis")).status_code == 200


async def test_tenant_comes_from_the_token_only(admin):
    other = await new_tenant()
    async with as_role("security_admin", other) as c:
        made = (await c.post("/api/v1/apis", json={"name": "theirs", "upstream": "backend"})).json()
    reply = await admin.get("/api/v1/apis", params={"tenant_id": other}, headers={"X-Tenant-Id": other})
    assert reply.json() == []
    body = {"name": "x", "upstream": "backend", "tenant_id": other}
    assert (await admin.post("/api/v1/apis", json=body)).status_code == 422
    for method, path in (("GET", ""), ("DELETE", ""), ("GET", "/endpoints")):
        assert (await admin.request(method, f"/api/v1/apis/{made['id']}{path}")).status_code == 404


async def test_role_without_tenant_reads_nothing():
    async with as_role("security_admin") as c:
        assert (await c.get("/api/v1/apis")).status_code == 403
