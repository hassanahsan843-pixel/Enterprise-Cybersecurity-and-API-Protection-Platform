"""Alerts, rules and risk. The detector itself is tested in gateway/internal/detect."""

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from app import db
from app.tables import alerts, audit_logs, risk_scores, rules
from sqlalchemy import insert, select, text
from sqlalchemy.dialects.postgresql import insert as upsert
from sqlalchemy.exc import DBAPIError

from tests.conftest import as_role, new_tenant

RULE = "object_enumeration"


async def found(ingest, tenant, **changes) -> str:
    """Write an alert as the detector does."""
    now = datetime.now(UTC)
    values = {
        "id": uuid4(), "tenant_id": UUID(tenant), "rule": RULE, "rule_version": 1, "title": "t", "severity": "HIGH",
        "confidence": 90, "entity_kind": "user", "entity_id": "eve", "event_count": 3, "first_seen": now,
        "last_seen": now, "routes": ["/x"], "sample_events": [uuid4()], "evidence": {}, "risk_score": 85, **changes,
    }  # fmt: skip
    async with ingest.begin() as c:
        rule = {"id": RULE, "version": 1, "definition": {"threshold": 3}}
        await c.execute(upsert(rules).values(**rule).on_conflict_do_nothing())
        await c.execute(insert(alerts).values(**values))
    return str(values["id"])


async def test_an_alert_is_handled_by_its_own_tenant(ingest, tenant):
    mine, theirs = await found(ingest, tenant), await found(ingest, await new_tenant())
    close = {"status": "closed", "resolution": "false_positive", "comment": "a test by our own team"}
    own, foreign = f"/api/v1/alerts/{mine}/status", f"/api/v1/alerts/{theirs}/status"
    async with as_role("security_analyst", tenant) as c:
        assert [a["id"] for a in (await c.get("/api/v1/alerts")).json()] == [mine]
        assert (await c.get(f"/api/v1/alerts/{theirs}")).status_code == 404
        assert (await c.put(foreign, json=close)).status_code == 404
        wrong = (
            {"status": "closed"},
            {"status": "open", "resolution": "harmless"},
            {**close, "severity": "LOW"},
        )
        for bad in wrong:
            assert (await c.put(own, json=bad)).status_code == 422
        assert (await c.put(own, json=close)).json()["handled_by"].startswith("security_analyst")
        assert (await c.get("/api/v1/alerts", params={"status": "open"})).json() == []
        assert (await c.put(own, json={"status": "open"})).json()["resolution"] is None
    async with db.tenant_tx(UUID(tenant)) as c:
        logged = select(audit_logs.c.target_id).where(audit_logs.c.action == "alert.status")
        assert (await c.execute(logged)).scalars().all() == [mine, mine]


async def test_pages_do_not_skip_alerts_of_the_same_moment(ingest, tenant, admin):
    now = datetime.now(UTC)
    made = {await found(ingest, tenant, last_seen=now) for _ in range(5)}
    seen, page = [], {}
    while rows := (await admin.get("/api/v1/alerts", params={"limit": 2, **page})).json():
        seen += [r["id"] for r in rows]
        page = {"before": rows[-1]["last_seen"], "before_id": rows[-1]["id"]}
    assert sorted(seen) == sorted(made)


async def test_findings_cannot_be_changed_by_the_control_plane(ingest, tenant):
    await found(ingest, tenant)
    for statement in (
        "UPDATE alerts SET severity = 'LOW'",
        "DELETE FROM alerts",
        "UPDATE risk_scores SET score = 0",
        "UPDATE detection_rules SET version = 2",
        "SELECT * FROM behaviour_profiles",
    ):
        with pytest.raises(DBAPIError, match="permission denied"):
            async with db.tenant_tx(UUID(tenant)) as c:
                await c.execute(text(statement))


async def test_the_detector_can_do_nothing_else(ingest):
    for statement in (
        "SELECT * FROM api_credentials",
        "SELECT slug FROM tenants",
        "SELECT api_id FROM api_endpoints",
        "SELECT * FROM security_events",
        "UPDATE security_policies SET name = 'x'",
        "INSERT INTO suppressions SELECT * FROM suppressions",
        "DELETE FROM alerts",
    ):
        with pytest.raises(DBAPIError, match="permission denied"):
            async with ingest.begin() as c:
                await c.execute(text(statement))


async def test_rule_settings(ingest, tenant, admin):
    await found(ingest, tenant)
    body = {"enabled": False, "reason": "replaced by our own tool"}
    assert (await admin.put("/api/v1/rules/unknown", json=body)).status_code == 404
    assert (await admin.put(f"/api/v1/rules/{RULE}", json={**body, "threshold": 0})).status_code == 422
    for enabled in (False, True):
        change = {**body, "enabled": enabled, "threshold": 7}
        assert (await admin.put(f"/api/v1/rules/{RULE}", json=change)).status_code == 200
        listed = {r["id"]: r for r in (await admin.get("/api/v1/rules")).json()}
        assert (listed[RULE]["enabled"], listed[RULE]["threshold"]) == (enabled, 7)
    async with as_role("security_admin", await new_tenant()) as other:
        theirs = {r["id"]: r for r in (await other.get("/api/v1/rules")).json()}
        assert (theirs[RULE]["enabled"], theirs[RULE]["threshold"]) == (True, None)


async def test_suppressions_end(ingest, tenant, admin):
    await found(ingest, tenant)
    body = {"rule": RULE, "entity_kind": "user", "entity_id": "eve", "hours": 24}
    body["reason"] = "weekly security test"
    for bad in ({"hours": 721}, {"hours": 0}, {"reason": "short"}, {"entity_id": "a\x00b"}):
        assert (await admin.post("/api/v1/suppressions", json=body | bad)).status_code == 422
    made = (await admin.post("/api/v1/suppressions", json=body)).json()
    async with as_role("security_admin", await new_tenant()) as other:
        assert (await other.post(f"/api/v1/suppressions/{made['id']}/end")).status_code == 404
    assert len((await admin.get("/api/v1/suppressions")).json()) == 1
    with pytest.raises(DBAPIError, match="thirty_days"):  # not by extending one either
        async with db.tenant_tx(UUID(tenant)) as c:
            await c.execute(text("UPDATE suppressions SET expires_at = now() + interval '1 year'"))
    assert (await admin.post(f"/api/v1/suppressions/{made['id']}/end")).status_code == 200
    assert (await admin.get("/api/v1/suppressions")).json() == []


async def test_risk_reset(tenant):
    body = {"entity_kind": "user", "entity_id": "eve", "reason": "a test by our own team"}
    async with as_role("security_analyst", tenant) as c:
        assert (await c.post("/api/v1/risk/resets", json={**body, "reason": "x"})).status_code == 422
        assert (
            await c.post("/api/v1/risk/resets", json={**body, "created_at": "2099-01-01"})
        ).status_code == 422
        assert (await c.post("/api/v1/risk/resets", json=body)).status_code == 201
    async with db.tenant_tx(UUID(tenant)) as c:
        row = (
            (await c.execute(select(audit_logs).where(audit_logs.c.action == "risk.reset"))).mappings().one()
        )
        assert row["target_id"] == "eve" and row["detail"]["reason"] == body["reason"]
    with pytest.raises(DBAPIError, match="permission denied"):
        async with db.tenant_tx(UUID(tenant)) as c:
            await c.execute(text("INSERT INTO risk_resets (created_at) VALUES ('2099-01-01')"))


async def test_risk_decays(ingest, tenant, admin):
    now = datetime.now(UTC)
    async with ingest.begin() as c:
        for name, minutes in {"fresh": 0, "older": 15, "gone": 600}.items():
            values = {"entity_id": name, "score": 80, "scored_at": now - timedelta(minutes=minutes)}
            row = {"tenant_id": UUID(tenant), "entity_kind": "user", "signals": {}, **values}
            await c.execute(insert(risk_scores).values(**row))
    listed = {r["entity_id"]: r["score"] for r in (await admin.get("/api/v1/risk")).json()}
    assert listed == {"fresh": 80, "older": 40}
