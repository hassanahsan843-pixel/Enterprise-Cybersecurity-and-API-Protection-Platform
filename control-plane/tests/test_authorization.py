"""Every route against every role. A new route without a rule here fails."""

from uuid import uuid4

import pytest
from app.api import traffic
from app.main import app
from app.security import ROLE_PERMISSIONS
from fastapi.routing import APIRoute

from tests.conftest import as_role, backend, client, new_tenant

PUBLIC = {"/healthz", "/readyz"}
LOGIN = {("GET", "/api/v1/auth/login"), ("GET", "/api/v1/auth/callback")}
# A gateway token and a signed logout token. Tested in their own files.
OWN_CHECK = {
    "/internal/v1/scanner/paths",
    "/internal/v1/scanner/scans",
    "/internal/v1/scanner/scans/{scan_id}/progress",
    "/internal/v1/scanner/scans/{scan_id}/finish",
    "/internal/v1/scanner/results",
    "/internal/v1/bundle",
    "/api/v1/auth/backchannel-logout",
}
P = "/api/v1"
EXPECTED = {
    ("GET", f"{P}/auth/me"): None,
    ("POST", f"{P}/auth/logout"): None,
    ("GET", f"{P}/auth/sessions"): None,
    ("POST", f"{P}/auth/sessions/end-others"): None,
    ("DELETE", f"{P}/auth/sessions/{{session_id}}"): None,
    ("POST", f"{P}/members/{{member_id}}/log-out"): "members:write",
    ("POST", f"{P}/platform/members/{{member_id}}/log-out"): "platform-members:write",
    ("GET", f"{P}/members"): "members:read",
    ("POST", f"{P}/members"): "members:write",
    ("DELETE", f"{P}/members/{{member_id}}"): "members:write",
    ("GET", f"{P}/platform/members"): "platform-members:read",
    ("POST", f"{P}/platform/members"): "platform-members:write",
    ("DELETE", f"{P}/platform/members/{{member_id}}"): "platform-members:write",
    ("POST", f"{P}/policies/{{policy_id}}/versions/{{version}}/override"): "policies:override",
    ("POST", f"{P}/policies/{{policy_id}}/override/end"): "policies:write",
    ("POST", f"{P}/apis"): "apis:write",
    ("GET", f"{P}/apis"): "apis:read",
    ("GET", f"{P}/apis/{{api_id}}"): "apis:read",
    ("PUT", f"{P}/apis/{{api_id}}"): "apis:write",
    ("DELETE", f"{P}/apis/{{api_id}}"): "apis:write",
    ("POST", f"{P}/apis/{{api_id}}/import-openapi"): "apis:write",
    ("GET", f"{P}/apis/{{api_id}}/endpoints"): "apis:read",
    ("PUT", f"{P}/apis/{{api_id}}/discovery"): "apis:write",
    ("GET", f"{P}/apis/{{api_id}}/drift"): "apis:read",
    ("GET", f"{P}/apis/{{api_id}}/specifications"): "apis:read",
    ("GET", f"{P}/apis/{{api_id}}/specifications/{{version}}/changes"): "apis:read",
    ("GET", f"{P}/apis/{{api_id}}/sensitive-data"): "apis:read",
    ("GET", f"{P}/apis/{{api_id}}/posture"): "apis:read",
    ("GET", f"{P}/scan-targets"): "scans:read",
    ("GET", f"{P}/apis/{{api_id}}/issues"): "scans:read",
    ("PUT", f"{P}/apis/{{api_id}}/issues/{{key}}/decision"): "scans:write",
    ("DELETE", f"{P}/apis/{{api_id}}/issues/{{key}}/decision"): "scans:write",
    ("GET", f"{P}/apis/{{api_id}}/report"): "scans:read",
    ("POST", f"{P}/scan-targets"): "scans:write",
    ("DELETE", f"{P}/scan-targets/{{name}}"): "scans:write",
    ("GET", f"{P}/scans"): "scans:read",
    ("POST", f"{P}/scans"): "scans:write",
    ("GET", f"{P}/scans/{{scan_id}}"): "scans:read",
    ("GET", f"{P}/scans/{{scan_id}}/comparison"): "scans:read",
    ("POST", f"{P}/scans/{{scan_id}}/cancel"): "scans:write",
    ("GET", f"{P}/platform/scanning"): "scanning:write",
    ("PUT", f"{P}/platform/scanning"): "scanning:write",
    ("POST", f"{P}/credentials"): "credentials:write",
    ("GET", f"{P}/credentials"): "credentials:read",
    ("POST", f"{P}/credentials/{{credential_id}}/revoke"): "credentials:write",
    ("GET", f"{P}/events"): "events:read",
    ("GET", f"{P}/events/statistics"): "events:read",
    ("GET", f"{P}/events/{{event_id}}"): "events:read",
    ("GET", f"{P}/alerts"): "alerts:read",
    ("GET", f"{P}/alerts/{{alert_id}}"): "alerts:read",
    ("PUT", f"{P}/alerts/{{alert_id}}/status"): "alerts:write",
    ("GET", f"{P}/risk"): "alerts:read",
    ("POST", f"{P}/risk/resets"): "alerts:write",
    ("GET", f"{P}/rules"): "rules:read",
    ("PUT", f"{P}/rules/{{rule}}"): "rules:write",
    ("GET", f"{P}/suppressions"): "rules:read",
    ("POST", f"{P}/suppressions"): "rules:write",
    ("POST", f"{P}/suppressions/{{suppression_id}}/end"): "rules:write",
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
    ("GET", f"{P}/platform/health"): "gateways:read",
    ("GET", f"{P}/upstreams"): "apis:read",
    ("GET", f"{P}/platform/upstreams"): "upstreams:read",
    ("POST", f"{P}/platform/upstreams"): "upstreams:write",
    ("DELETE", f"{P}/platform/upstreams/{{name}}"): "upstreams:write",
    ("POST", f"{P}/policies/{{policy_id}}/versions/{{version}}/dry-run"): "policies:write",
    ("POST", f"{P}/tenants"): "tenants:write",
    ("GET", f"{P}/tenants"): "tenants:read",
    ("POST", f"{P}/tenants/{{tenant_id}}/{{state}}"): "tenants:write",
    ("GET", f"{P}/platform/events"): "platform-events:read",
    ("POST", f"{P}/ml/models"): "models:write",
    ("GET", f"{P}/ml/models"): "models:read",
    ("PUT", f"{P}/ml/models/{{model_id}}/state"): "models:write",
    ("GET", f"{P}/ml/models/{{model_id}}/drift"): "models:read",
    ("GET", f"{P}/ml/predictions"): "predictions:read",
    ("GET", f"{P}/ml/shadow"): "predictions:read",
    ("GET", f"{P}/traffic"): "events:read",
    ("GET", f"{P}/stream/traffic"): "events:read",
    ("GET", f"{P}/search/events"): "events:read",
    ("GET", f"{P}/search/summary"): "events:read",
    ("GET", f"{P}/incidents"): "incidents:read",
    ("POST", f"{P}/incidents"): "incidents:write",
    ("GET", f"{P}/incidents/{{incident_id}}"): "incidents:read",
    ("PUT", f"{P}/incidents/{{incident_id}}"): "incidents:write",
    ("POST", f"{P}/incidents/{{incident_id}}/alerts"): "incidents:write",
    ("POST", f"{P}/incidents/{{incident_id}}/evidence"): "incidents:write",
    ("GET", f"{P}/incidents/{{incident_id}}/evidence/verify"): "incidents:read",
    ("GET", f"{P}/incidents/{{incident_id}}/graph"): "incidents:read",
    ("POST", f"{P}/incidents/{{incident_id}}/responses"): "incidents:write",
    ("POST", f"{P}/incidents/{{incident_id}}/responses/{{response_id}}/approve"): "responses:approve",
    ("POST", f"{P}/incidents/{{incident_id}}/responses/{{response_id}}/reject"): "responses:approve",
    ("POST", f"{P}/incidents/{{incident_id}}/responses/{{response_id}}/cancel"): "incidents:write",
    ("GET", f"{P}/ip-blocks"): "incidents:read",
    ("POST", f"{P}/ip-blocks/{{block_id}}/end"): "responses:approve",
}


def test_every_route_is_covered():
    documented = {(m.upper(), path) for path, item in app.openapi()["paths"].items() for m in item}
    assert documented == EXPECTED.keys() | LOGIN
    hidden = {r.path for r in app.routes if isinstance(r, APIRoute) and not r.include_in_schema}
    assert hidden <= PUBLIC | OWN_CHECK


def url(path: str) -> str:
    return path.format(session_id=uuid4(), api_id=uuid4(), scan_id=uuid4(), key="0" * 16, alert_id=uuid4(), suppression_id=uuid4(), rule="none", credential_id=uuid4(), event_id=uuid4(), policy_id=uuid4(), member_id=uuid4(), name="none", tenant_id=uuid4(), model_id=uuid4(), incident_id=uuid4(), response_id=uuid4(), block_id=uuid4(),
                       version=1, decision="approve", state="suspend")  # fmt: skip


@pytest.mark.parametrize(("method", "path"), EXPECTED)
async def test_anonymous_is_refused(method, path):
    async with client() as c:
        assert (await c.request(method, url(path))).status_code == 401


@pytest.mark.parametrize("role", ROLE_PERMISSIONS)
@pytest.mark.parametrize(("method", "path"), EXPECTED)
async def test_role(role, method, path, tenant, monkeypatch):
    monkeypatch.setattr(traffic, "LIFETIME_S", -1)  # a live stream ends at once
    needed = EXPECTED[method, path]
    permitted = needed is None or needed in ROLE_PERMISSIONS.get(role, set())
    async with as_role(role, None if role == "super_admin" else tenant) as c:
        status = (await c.request(method, url(path))).status_code
    # An empty body or a random ID may still be refused, but not as "forbidden".
    assert (status != 403) if permitted else (status == 403), status


async def test_tenant_comes_from_the_session_only(admin):
    other = await new_tenant()
    async with as_role("security_admin", other) as c:
        made = (await c.post("/api/v1/apis", json={"name": "theirs", "upstream": await backend(c)})).json()
    reply = await admin.get("/api/v1/apis", params={"tenant_id": other}, headers={"X-Tenant-Id": other})
    assert reply.json() == []
    body = {"name": "x", "upstream": await backend(admin), "tenant_id": other}
    assert (await admin.post("/api/v1/apis", json=body)).status_code == 422
    for method, path in (("GET", ""), ("DELETE", ""), ("GET", "/endpoints")):
        assert (await admin.request(method, f"/api/v1/apis/{made['id']}{path}")).status_code == 404
