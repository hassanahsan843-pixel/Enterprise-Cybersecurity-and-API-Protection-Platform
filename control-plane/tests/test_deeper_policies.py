"""Attributes, object modes, response policies and the dry run."""

import json
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import httpx
import pytest
from app import bundle, dry_run
from app.bundle import build
from app.tables import events
from fastapi import HTTPException
from sqlalchemy import insert

from tests.conftest import ALLOW, as_role, new_tenant
from tests.test_configuration import B, activate, approve, propose, register
from tests.test_isolation import event

RESPONSE = {"type": "response", "match": {"path": "/*"}, "fields": ["national_id"], "action": "remove"}


@pytest.mark.parametrize(
    "change",
    [
        {"when": [{"claim": "x"}]},
        {"when": [{"claim": "x", "one_of": ["y"], "at_least": 1}]},
        {"when": [{"claim": "x", "one_of": []}]},
        {"when": [{"claim": "x", "at_least": "many"}]},
        {"bind": [{"claim": "x"}]},
        {"bind": [{"param": "item_id", "response": "owner", "claim": "x"}]},
        {"bind": [{"response": "owner", "claim": "x", "owner_of": "items"}]},
        {"bind": [{"param": "item_id", "claim": "x", "owner_of": "../admin"}]},
        {"public": True, "roles": [], "bind": [], "when": [{"claim": "x", "at_least": 1}]},
        {"bind": [], "rego": "allow := true"},
    ],
)
async def test_invalid_rules_are_refused(admin, change):
    body = {"name": "p", "reason": "test", "definition": {**ALLOW, **change}}
    assert (await admin.post(f"{B}/policies", json=body)).status_code == 422


@pytest.mark.parametrize("change", [{"fields": []}, {"action": "hide"}, {"mode": "off"}])
async def test_invalid_response_rules_are_refused(admin, change):
    body = {"name": "p", "reason": "test", "definition": {**RESPONSE, **change}}
    assert (await admin.post(f"{B}/policies", json=body)).status_code == 422


async def test_new_rules_reach_the_bundle(admin, reviewer, tenant):
    await register(admin)
    rules = {
        "when": [{"claim": "clearance", "at_least": 2}],
        "bind": [{"param": "item_id", "owner_of": "items", "claim": "sub"}],
    }
    for definition in ({**ALLOW, **rules}, RESPONSE):
        assert (await activate(admin, reviewer, definition)).status_code == 200
    entry = next(t for t in (await build())["tenants"] if t["id"] == tenant)
    kinds = {p["definition"]["type"]: p["definition"] for p in entry["policies"]}
    assert kinds["authorization"]["when"][0]["at_least"] == 2
    assert kinds["authorization"]["bind"][0]["owner_of"] == "items"
    assert kinds["response"]["fields"] == ["national_id"]
    assert [u["host"] for u in entry["upstreams"]] == ["backend.test"]
    assert entry["apis"][0]["upstream"] == entry["upstreams"][0]["name"]


async def test_reply_check_needs_get(admin, reviewer):
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "t", "version": "1"},
        "paths": {"/items": {"post": {"responses": {"200": {"description": "ok"}}}}},
    }
    await register(admin, spec)
    bind = [{"response": "owner", "claim": "sub"}]
    reply = await activate(admin, reviewer, {**ALLOW, "match": {"path": "/items"}, "bind": bind})
    assert reply.status_code == 422 and "only GET" in reply.text


@pytest.fixture
def gateway(monkeypatch):
    """Records what the gateway is asked. Its own tests cover the answer."""
    asked = []

    async def ask(body):
        asked.append(json.loads(json.dumps(body)))
        changes = [{"before": "ALLOWED", "after": "ROLE_REQUIRED", "count": 1, "example": 1}]
        return {"requests": 2, "unchanged": 1, "unknown": 0, "changes": changes if body["requests"] else []}

    monkeypatch.setattr(dry_run, "ask_gateway", ask)
    return asked


async def test_dry_run(admin, reviewer, tenant, ingest, gateway):
    await bundle.ensure_partitions()
    await register(admin)
    policy = (await activate(admin, reviewer, ALLOW)).json()
    stricter = {"definition": {**ALLOW, "roles": ["auditor"]}, "reason": "try"}
    url = f"{B}/policies/{policy['id']}/versions"
    await admin.post(url, json=stricter)

    now, me = datetime.now(UTC), UUID(tenant)
    common = {
        "event_type": "REQUEST_ALLOWED", "action": "ALLOWED", "reason_code": "ALLOWED", "route": "/items/{item_id}",
        "path": "/items/1", "principal_kind": "user", "principal_id": "u", "principal_roles": ["customer"],
    }  # fmt: skip
    old, new = (event(me, **common, occurred_at=now - timedelta(minutes=m)) for m in (20, 10))
    ignored = [
        event(UUID(await new_tenant()), **common),
        event(me, **{**common, "event_type": "AUTHENTICATION_FAILURE"}),
        event(me, **{**common, "action": "MONITORED"}),
        event(me, **common, occurred_at=now - timedelta(hours=30)),
    ]
    async with ingest.begin() as c:
        for e in (new, old, *ignored):
            await c.execute(insert(events), [e])

    report = (await admin.post(f"{url}/2/dry-run")).json()
    asked = gateway[0]
    assert [r["at"] for r in asked["requests"]] == [e["occurred_at"].isoformat() for e in (old, new)]
    assert asked["requests"][0]["roles"] == ["customer"]
    for side, role in (("current", "customer"), ("draft", "auditor")):
        assert [p["definition"]["roles"] for p in asked[side]["policies"]] == [[role]]
        assert asked[side]["credentials"] == []
    assert report["changes"][0]["example"] == str(new["event_id"]) and report["complete"]
    # Nothing was activated.
    assert (await admin.get(f"{B}/policies/{policy['id']}")).json()["version"] == 1

    async with as_role("security_admin", await new_tenant()) as other:
        assert (await other.post(f"{url}/2/dry-run")).status_code == 404


async def test_dry_run_of_switching_off(admin, reviewer, gateway):
    await register(admin)
    policy = (await activate(admin, reviewer, ALLOW)).json()
    off = {"definition": ALLOW, "enabled": False, "reason": "try"}
    url = f"{B}/policies/{policy['id']}/versions"
    version = (await admin.post(url, json=off)).json()
    assert (await approve(reviewer, policy["id"], version)).status_code == 200
    await admin.post(f"{url}/2/dry-run")
    assert gateway[0]["draft"]["policies"] == [] and len(gateway[0]["current"]["policies"]) == 1


@pytest.mark.parametrize(("status", "wanted"), [(422, 422), (429, 503), (401, 503), (500, 503), (None, 503)])
async def test_gateway_failures(monkeypatch, status, wanted):
    def answer(_):
        if status is None:
            raise httpx.ConnectError("down")
        return httpx.Response(status, text="policy draft: wrong")

    real = httpx.AsyncClient
    monkeypatch.setattr(dry_run.httpx, "AsyncClient", lambda **_: real(transport=httpx.MockTransport(answer)))
    with pytest.raises(HTTPException) as caught:
        await dry_run.ask_gateway({"id": str(uuid4())})
    assert caught.value.status_code == wanted


async def test_dry_run_needs_an_existing_version(admin):
    policy = await propose(admin, ALLOW)
    assert (await admin.post(f"{B}/policies/{policy['id']}/versions/9/dry-run")).status_code == 404
