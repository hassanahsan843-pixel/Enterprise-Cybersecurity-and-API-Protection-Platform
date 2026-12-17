"""What is documented, what exists, and the security score."""

import copy
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from app import bundle, db, inventory, posture, sensitive
from app.tables import alerts, apis, events, observed
from sqlalchemy import insert, select, update
from sqlalchemy.exc import DBAPIError

from tests.conftest import ALLOW, SPEC, as_role, client, new_tenant
from tests.test_configuration import B, activate, register
from tests.test_isolation import event

SCANNER = {"Authorization": "Bearer test-scanner-test-scanner-test-scanner"}


@pytest.mark.parametrize(
    ("path", "want"),
    [
        ("/users/123", "/users/{id}"),
        ("/users/acc-1001/x", "/users/{id}/x"),
        ("/api/v1/internal/users", "/api/v1/internal/users"),
        ("/f/0190a6c2-7f00-7abc-8def-001122334455", "/f/{id}"),
        ("/f/d41d8cd98f00b204", "/f/{id}"),
        ("/a//b", None),
        ("/a/../b", None),
        ("/.git/config", None),
        ("/a/%2e", None),
        ("/a\n", None),
        ("/" + "a" * 300, None),
        ("/", None),
    ],
)
def test_template(path, want):
    assert inventory.template(path) == want


@pytest.mark.parametrize(
    ("name", "kind"),
    [
        ("national_id", "government ID"), ("nationalId", "government ID"), ("customer_email", "personal"),
        ("password", "secret"), ("apiKey", "secret"), ("IBAN", "payment"), ("internal_score", "internal"),
        ("id", None), ("name", None), ("emailed", None), ("description", None), ("token_count", None),
    ],
)  # fmt: skip
def test_sensitive_names(name, kind):
    assert sensitive.kind(name) == kind


async def refused(ingest, tenant, *paths):
    await bundle.ensure_partitions()
    rows = [
        event(UUID(tenant), path=p, event_type="UNKNOWN_ENDPOINT", reason_code="UNKNOWN_ENDPOINT")
        for p in paths
    ]
    async with ingest.begin() as c:
        await c.execute(insert(events), rows)


async def work_of(tenant) -> dict[str, dict]:
    async with client(headers=SCANNER) as c:
        reply = await c.post("/internal/v1/scanner/paths")
        assert reply.status_code == 200, reply.text
        return {w["sample_path"]: w for w in reply.json() if w["tenant_id"] == tenant}


async def answer(work, state, allow=()) -> int:
    body = {"tenant_id": work["tenant_id"], "id": work["id"], "state": state, "allow": list(allow)}
    async with client(headers=SCANNER) as c:
        return (await c.post("/internal/v1/scanner/results", json=body)).status_code


async def test_discovery(ingest, tenant, admin):
    api, _ = await register(admin)
    sibling = copy.deepcopy(SPEC)  # a second API on the same backend
    sibling["paths"] = {"/orders": {"get": {"responses": {"200": {"description": "ok"}}}}}
    await register(admin, sibling, name="orders")
    url = f"{B}/apis/{api['id']}"
    await refused(
        ingest, tenant, "/hidden/1", "/hidden/2", "/nothing", "/items/7", "/orders", "/a/../b", "/down"
    )
    await inventory.collect(UUID(tenant))
    assert await work_of(tenant) == {}, "nothing happens until discovery is switched on"
    for days in (-1, 31):
        assert (await admin.put(f"{url}/discovery", json={"days": days})).status_code == 422
    assert (await admin.put(f"{url}/discovery", json={"days": 1})).status_code == 200
    await inventory.collect(UUID(tenant))
    await inventory.collect(UUID(tenant))  # counts the same events, not twice

    work = await work_of(tenant)
    hidden = next(w for p, w in work.items() if p.startswith("/hidden/"))
    assert len(work) == 5 and hidden["host"] == "backend.test"
    assert await answer(hidden, "exists", ["GET", "HEAD", "OPTIONS", "DELETE"]) == 204
    assert await answer(hidden, "absent") == 404, "an answer is final"
    assert await answer(work["/nothing"], "absent") == 204
    assert await answer(work["/items/7"], "exists", ["GET"]) == 204  # documented
    assert await answer(work["/orders"], "exists", ["GET"]) == 204  # documented by the other API
    assert await answer(work["/down"], "unreachable") == 204
    assert await work_of(tenant) == {}, "an unreachable one waits"

    drift = (await admin.get(f"{url}/drift")).json()
    (shadow,) = drift["undocumented"]
    assert (shadow["template"], shadow["methods"], shadow["requests"]) == (
        "/hidden/{id}",
        ["DELETE", "GET"],
        2,
    )
    assert [(d["path"], d["state"]) for d in drift["documented"]] == [("/items/{item_id}", "not_seen_yet")]
    (alert,) = (await admin.get(f"{B}/alerts")).json()
    assert (alert["rule"], alert["entity_id"]) == ("shadow_endpoint", "DELETE, GET /hidden/{id}")

    await admin.put(f"{url}/discovery", json={"days": 0})
    async with db.tenant_tx(UUID(tenant)) as c:
        await c.execute(update(observed).values(checked_at=None))
    assert await work_of(tenant) == {}, "switched off means no more requests"


async def test_invented_paths_are_limited(ingest, tenant, admin, monkeypatch):
    monkeypatch.setattr(inventory, "MAX_CANDIDATES", 5)
    api, _ = await register(admin)
    await admin.put(f"{B}/apis/{api['id']}/discovery", json={"days": 1})
    for letter in "ab":
        await refused(ingest, tenant, *(f"/{letter}{chr(97 + n)}x" for n in range(10)))
        await inventory.collect(UUID(tenant))
    async with db.tenant_tx(UUID(tenant)) as c:
        assert len((await c.execute(select(observed.c.id))).all()) == 5


async def test_only_the_scanner_gets_work(tenant):
    body = {"tenant_id": tenant, "id": str(uuid4()), "state": "exists"}
    for headers in ({}, {"Authorization": "Bearer test-token-test-token-test-token-0000"}):
        async with client(headers=headers) as c:
            assert (await c.post("/internal/v1/scanner/paths")).status_code == 401
            assert (await c.post("/internal/v1/scanner/results", json=body)).status_code == 401
    async with client(headers=SCANNER) as c:
        bad = {**body, "allow": ["<script>"]}
        assert (await c.post("/internal/v1/scanner/results", json=bad)).status_code == 422
        assert (await c.post("/internal/v1/scanner/results", json=body)).status_code == 404


async def test_the_control_plane_can_raise_no_other_alert(tenant):
    now = datetime.now(UTC)
    with pytest.raises(DBAPIError, match="row-level security"):
        async with db.tenant_tx(UUID(tenant)) as c:
            await c.execute(insert(alerts).values(
                tenant_id=UUID(tenant), rule="object_enumeration", rule_version=1, title="x", severity="LOW",
                confidence=1, entity_kind="user", entity_id="x", event_count=1, first_seen=now, last_seen=now,
                routes=[], sample_events=[], evidence={},
            ))  # fmt: skip


async def test_states_of_documented_endpoints(ingest, tenant, admin):
    spec = copy.deepcopy(SPEC)
    ok = {"responses": {"200": {"description": "ok"}}}
    spec["paths"] |= {"/old": {"get": {**ok, "deprecated": True}}, "/idle": {"get": ok}}
    api, _ = await register(admin, spec)
    await bundle.ensure_partitions()
    used = {"api_id": UUID(api["id"]), "action": "ALLOWED", "reason_code": "ALLOWED", "status_code": 200}
    async with ingest.begin() as c:
        await c.execute(insert(events), [
            event(UUID(tenant), route="/items/{item_id}", **used), event(UUID(tenant), route="/old", **used),
            event(UUID(tenant), route="/idle", **{**used, "action": "BLOCKED"}),
        ])  # fmt: skip
    async with db.tenant_tx(UUID(tenant)) as c:
        await c.execute(update(apis).values(created_at=datetime.now(UTC) - timedelta(days=40)))
    drift = (await admin.get(f"{B}/apis/{api['id']}/drift")).json()["documented"]
    states = {d["path"]: d["state"] for d in drift}
    assert states == {"/items/{item_id}": "in_use", "/old": "deprecated_in_use", "/idle": "unused"}


def endpoint(method, path, state="in_use"):
    return {"method": method, "path": path, "state": state}


def test_every_successful_reply_is_searched():
    def reply(*names):
        properties = {n: {"type": "string"} for n in names}
        return {"content": {"application/json": {"schema": {"type": "object", "properties": properties}}}}

    replies = {"200": reply("iban", "email"), "202": reply("email", "id"), "400": reply("password")}
    found = posture.sensitive_fields({"paths": {"/x": {"get": {"responses": replies}}}})
    assert sorted(f["field"] for f in found) == ["email", "iban"]


def test_score_explains_itself():
    person = {"type": "object", "properties": {"email": {"type": "string"}, "id": {"type": "string"}}}
    person["properties"]["friends"] = {"type": "array", "items": {"$ref": "#/components/schemas/Person"}}
    reply = {"200": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Person"}}}}}
    doc = {
        "components": {"schemas": {"Person": person}},  # refers to itself
        "paths": {"/p/{id}": {"get": {"responses": reply}}, "/w": {"post": {"responses": {"204": {}}}}},
    }
    used = [endpoint("GET", "/p/{id}"), endpoint("POST", "/w")]
    every = {"path": "/*", "methods": []}
    grant = {
        "type": "authorization",
        "mode": "enforce",
        "match": every,
        "public": False,
        "bind": [],
        "when": [],
    }
    limit = {"type": "rate_limit", "mode": "enforce", "match": every}
    mask = {"type": "response", "mode": "enforce", "match": every, "fields": ["Email"]}

    def reasons(policies, shadows=()):
        result = posture.score(doc, used, policies, list(shadows))
        assert result["score"] == 100 - sum(d["points"] for d in result["deductions"])
        return {d["reason"]: d["count"] for d in result["deductions"]}

    assert reasons([]) == {}, "closed endpoints cost nothing"
    assert reasons([grant]) == {
        "object in the path, but no ownership rule": 1,
        "no rate limit": 2,
        "sensitive field in a reply without masking": 1,
    }
    owned = {**grant, "bind": [{"param": "id", "claim": "x"}]}
    assert reasons([owned, limit, mask]) == {}
    assert "no rate limit" in reasons([owned, {**limit, "mode": "monitor"}, mask])
    assert "anyone may change data" in reasons([{**grant, "public": True}, limit, mask])
    shadows = [{"template": f"/{n}", "methods": ["GET"]} for n in range(50)]
    found = posture.score(doc, used, [], shadows)["deductions"][0]
    assert (found["points"], found["count"], len(found["where"])) == (30, 50, 20)


async def test_posture_and_history(tenant, admin, reviewer):
    api, _ = await register(admin)
    url = f"{B}/apis/{api['id']}"
    assert (await admin.get(f"{url}/posture")).json()["score"] == 100  # nobody gets in yet
    assert (await activate(admin, reviewer, ALLOW)).status_code == 200
    await inventory.snapshot(UUID(tenant))
    await inventory.snapshot(UUID(tenant))
    result = (await admin.get(f"{url}/posture")).json()
    assert next(d["reason"] for d in result["deductions"]) == "no rate limit"
    assert [h["score"] for h in result["history"]] == [result["score"]]
    empty = (await admin.post(f"{B}/apis", json={"name": "new", "upstream": api["upstream"]})).json()
    assert (await admin.get(f"{B}/apis/{empty['id']}/posture")).json()["score"] == 0
    async with as_role("security_admin", await new_tenant()) as c:
        for part in ("drift", "posture", "sensitive-data"):
            assert (await c.get(f"{url}/{part}")).status_code == 404


async def test_changes_between_versions(admin):
    def spec(limit, **paths):
        link = {"schema": {"$ref": "#/components/schemas/Node"}}
        ok = {"200": {"description": "ok", "content": {"application/json": link}}}
        node = {
            "type": "object",
            "properties": {"next": link["schema"], "n": {"$ref": "#/components/schemas/N"}},
        }
        schemas = {"Node": node, "N": {"type": "integer", "maximum": limit}}
        plain = {"get": {"responses": {"200": {"description": "ok"}}}}
        tree = {"/tree": {"get": {"responses": ok}}, "/same": plain}
        return {
            **SPEC,
            "paths": tree | dict.fromkeys(paths.values(), plain),
            "components": {"schemas": schemas},
        }

    api, first = await register(admin, spec(5, a="/old"))
    assert first.status_code == 201, first.text
    url = f"{B}/apis/{api['id']}"
    again = await admin.post(f"{url}/import-openapi", json=spec(9, a="/new"))
    assert again.json()["version"] == 2, again.text
    changes = (await admin.get(f"{url}/specifications/2/changes")).json()
    # /tree changed only through a schema inside a schema that refers to itself.
    assert changes == {"added": ["GET /new"], "removed": ["GET /old"], "changed": ["GET /tree"]}
    assert len((await admin.get(f"{url}/specifications/1/changes")).json()["added"]) == 3
    same = (await admin.get(f"{url}/specifications/2/changes", params={"since": 2})).json()
    assert same == {"added": [], "removed": [], "changed": []}
    assert (await admin.get(f"{url}/specifications/3/changes")).status_code == 404
    assert (await admin.get(f"{url}/specifications/2/changes", params={"since": 7})).status_code == 404
    assert [v["version"] for v in (await admin.get(f"{url}/specifications")).json()] == [2, 1]
