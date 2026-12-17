"""The database must isolate tenants even if the application forgets to."""

import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from app import bundle, db
from app.tables import apis, events, policies, tenants, upstreams
from jsonschema import Draft202012Validator
from sqlalchemy import insert, select, text, update
from sqlalchemy.exc import DBAPIError

from tests.conftest import as_role, new_tenant


async def test_every_tenant_table_is_protected():
    """Completeness: a new table with tenant_id but no policy fails here."""
    async with db.platform_tx() as c:
        rows = (await c.execute(text("""
            SELECT c.relname, c.relrowsecurity AND c.relforcerowsecurity AS forced, c.relispartition AS part,
                   has_table_privilege('aegis_app', c.oid, 'SELECT') AS readable
            FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'tenant_id'
            WHERE c.relkind IN ('r', 'p') AND c.relnamespace = 'public'::regnamespace"""))).all()  # fmt: skip
    assert len(rows) > 8
    for name, forced, part, readable in rows:
        # Partitions have no policies of their own, so nobody may read them directly.
        assert not readable if part else forced, name


async def test_rows_are_invisible_and_unwritable():
    a, b = UUID(await new_tenant()), UUID(await new_tenant())
    async with db.tenant_tx(b) as c:
        theirs = (await c.execute(select(upstreams.c.name))).scalar_one()
        await c.execute(insert(apis).values(tenant_id=b, name="b", upstream=theirs))
    async with db.tenant_tx(a) as c:
        assert (await c.execute(select(apis))).all() == []
        assert (await c.execute(update(apis).values(name="stolen"))).rowcount == 0
    with pytest.raises(DBAPIError):
        async with db.tenant_tx(a) as c:
            await c.execute(insert(apis).values(tenant_id=b, name="planted", upstream=theirs))
    with pytest.raises(DBAPIError):  # an own API that leads to another tenant's backend
        async with db.tenant_tx(a) as c:
            await c.execute(insert(apis).values(tenant_id=a, name="detour", upstream=theirs))


async def test_tenant_does_not_leak_through_the_pool():
    await new_tenant()
    async with db.tenant_tx(UUID(await new_tenant())):
        pass
    for _ in range(12):
        async with db._app.begin() as c:  # no tenant set
            assert (await c.execute(select(tenants))).all() == []


async def test_history_cannot_be_rewritten(tenant):
    for statement in (
        "UPDATE audit_logs SET actor = 'x'",
        "DELETE FROM audit_logs",
        "DELETE FROM security_events",
    ):
        with pytest.raises(DBAPIError):
            async with db.tenant_tx(UUID(tenant)) as c:
                await c.execute(text(statement))


def event(tenant_id, **changes) -> dict:
    return {
        "schema_version": 1, "event_id": uuid4(), "tenant_id": tenant_id, "occurred_at": datetime.now(UTC),
        "event_type": "AUTHORIZATION_FAILURE", "severity": "HIGH", "action": "BLOCKED",
        "reason_code": "OBJECT_NOT_OWNED", "source_ip": "198.51.100.7", "request_id": str(uuid4()),
        "gateway_id": "test", "latency_us": 5, "http_method": "GET", "path": "/x", "status_code": 403, **changes,
    }  # fmt: skip


async def test_events(ingest, tenant):
    await bundle.ensure_partitions()
    other = await new_tenant()
    mine, theirs = event(UUID(tenant)), event(UUID(other))
    async with ingest.begin() as c:
        await c.execute(insert(events), [mine, theirs])
    for attempt in (select(events), update(events).values(action="ALLOWED")):
        with pytest.raises(DBAPIError):  # ingest can add, never read or change
            async with ingest.begin() as c:
                await c.execute(attempt)
    async with as_role("security_analyst", tenant) as c:
        found = (await c.get("/api/v1/events")).json()
        assert [e["event_id"] for e in found] == [str(mine["event_id"])]
        assert (await c.get(f"/api/v1/events/{theirs['event_id']}")).status_code == 404
        assert (await c.get("/api/v1/events/statistics")).json()["counts"][0]["count"] == 1
        assert (await c.get("/api/v1/events", params={"action": "ALLOWED"})).json() == []
    # The stored form still satisfies the published contract.
    contract = json.loads(Path("/schemas/security-event.v1.json").read_text())
    Draft202012Validator(contract).validate(
        {k: v for k, v in found[0].items() if v is not None or k == "tenant_id"}
    )


async def test_platform_role_cannot_change_policies(tenant):
    """The platform role reads configuration for bundles but cannot change it."""
    with pytest.raises(DBAPIError):
        async with db.platform_tx() as c:
            await c.execute(update(policies).values(active_version=None))
