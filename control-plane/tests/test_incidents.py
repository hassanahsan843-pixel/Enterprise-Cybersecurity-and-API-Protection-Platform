"""Incidents: evidence only ever added and chained, responses that a second
person approves and that then take effect in the bundle, all within a tenant."""

import json
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from uuid import UUID, uuid4

import pytest
from app import bundle, db
from app.tables import events, evidence, ip_blocks
from sqlalchemy import delete, insert, select, text, update
from sqlalchemy.exc import DBAPIError

from tests.conftest import as_role, new_tenant
from tests.test_detection import found
from tests.test_isolation import event

I = "/api/v1/incidents"


async def opened(c, **change) -> dict:
    body = {"title": "Account walking from one address", "severity": "HIGH", **change}
    reply = await c.post(I, json=body)
    assert reply.status_code == 201, reply.text
    return reply.json()


async def proposal(c, incident: str, **change) -> dict:
    body = {
        "kind": "block_ip",
        "target": "198.51.100.23",
        "minutes": 30,
        "reason": "walks through accounts",
        **change,
    }
    reply = await c.post(f"{I}/{incident}/responses", json=body)
    assert reply.status_code == 201, reply.text
    return reply.json()


def tenant_entry(content: dict, tenant: str) -> dict:
    return next(t for t in content["tenants"] if t["id"] == tenant)


async def test_an_incident_gathers_alerts_and_keeps_its_evidence(ingest, tenant, admin):
    alert = await found(ingest, tenant, title='<img src=x onerror="alert(1)">')
    await bundle.ensure_partitions()
    seen = event(UUID(tenant), path="/api/v1/accounts/9")
    async with ingest.begin() as c:
        await c.execute(insert(events), [seen])
    async with as_role("security_analyst", tenant) as analyst:
        made = await opened(analyst, alert_ids=[alert, alert])
        i = made["id"]
        note = {"kind": "note", "note": "The address also tried the admin API."}
        assert (await analyst.post(f"{I}/{i}/evidence", json=note)).status_code == 201
        copied = await analyst.post(
            f"{I}/{i}/evidence", json={"kind": "event", "event_id": str(seen["event_id"])}
        )
        assert copied.status_code == 201 and copied.json()["body"]["path"] == "/api/v1/accounts/9"
        missing = {"kind": "event", "event_id": str(uuid4())}
        assert (await analyst.post(f"{I}/{i}/evidence", json=missing)).status_code == 404
        detail = (await analyst.get(f"{I}/{i}")).json()
        assert [a["id"] for a in detail["alerts"]] == [alert]  # linked once
        assert [e["kind"] for e in detail["evidence"]] == ["status", "alert", "note", "event"]
        chain = detail["evidence"]
        assert chain[0]["previous"] is None and all(b["previous"] == a["hash"] for a, b in pairwise(chain))
        assert (await analyst.get(f"{I}/{i}/evidence/verify")).json() == {
            "intact": True, "entries": 4, "head": chain[-1]["hash"],
        }  # fmt: skip
        assert (await analyst.get(I)).json()[0]["alert_count"] == 1
    # Evidence cannot be changed or removed, even by a mistake in our code.
    for statement in (update(evidence).values(body={"note": "nothing happened"}), delete(evidence)):
        with pytest.raises(DBAPIError):
            async with db.tenant_tx(UUID(tenant)) as c:
                await c.execute(statement.where(evidence.c.incident_id == UUID(i)))
    # A changed entry no longer matches its hash.
    async with db.tenant_tx(UUID(tenant)) as c:
        row = (
            (
                await c.execute(
                    select(evidence).where(evidence.c.incident_id == UUID(i)).order_by(evidence.c.seq)
                )
            )
            .mappings()
            .all()[2]
        )
        again = text("SELECT evidence_hash(:p, :k, CAST(:b AS jsonb), :a, :t)")
        changed = {
            "p": row["previous"],
            "k": row["kind"],
            "b": '{"note": "nothing"}',
            "a": row["added_by"],
            "t": row["added_at"],
        }
        same = changed | {"b": json.dumps(row["body"])}
        assert (await c.execute(again, changed)).scalar() != row["hash"]
        assert (await c.execute(again, same)).scalar() == row["hash"]


async def test_status_changes(tenant, admin):
    i = (await opened(admin))["id"]
    assert (await admin.put(f"{I}/{i}", json={"status": "closed"})).status_code == 422  # needs a result
    closed = await admin.put(
        f"{I}/{i}", json={"status": "closed", "resolution": "true_positive", "comment": "blocked"}
    )
    assert closed.status_code == 200 and closed.json()["closed_at"]
    assert (await admin.put(f"{I}/{i}", json={"severity": "LOW"})).status_code == 409
    reopened = (await admin.put(f"{I}/{i}", json={"status": "investigating"})).json()
    assert reopened["closed_at"] is None and reopened["resolution"] is None
    kinds = [e["body"].get("status") for e in (await admin.get(f"{I}/{i}")).json()["evidence"]]
    assert kinds == ["open", "closed", "investigating"]


async def test_a_response_needs_a_second_person(tenant, admin, reviewer):
    i = (await opened(admin))["id"]
    action = await proposal(admin, i)
    approve = f"{I}/{i}/responses/{action['id']}/approve"
    # Not the person who proposed it, and not an analyst.
    assert (await admin.post(approve, json={})).status_code == 403
    async with as_role("security_analyst", tenant) as analyst:
        assert (await analyst.post(approve, json={})).status_code == 403
    # Nothing is enforced before approval.
    assert not any(
        p["name"] == "incident block" for p in tenant_entry(await bundle.build(), tenant)["policies"]
    )
    done = await reviewer.post(approve, json={"comment": "confirmed in the events"})
    assert done.status_code == 200 and done.json()["state"] == "executed", done.text
    assert (await reviewer.post(approve, json={})).status_code == 409
    block = next(
        p for p in tenant_entry(await bundle.build(), tenant)["policies"] if p["name"] == "incident block"
    )
    assert block["definition"] == {
        "type": "ip", "mode": "enforce", "match": {"path": "/*"}, "effect": "deny", "cidrs": ["198.51.100.23/32"],
    }  # fmt: skip
    assert block["id"] == done.json()["result"]["block_id"]
    blocks = (await admin.get("/api/v1/ip-blocks")).json()
    assert [b["cidr"] for b in blocks] == ["198.51.100.23/32"] and blocks[0]["approved_by"] != blocks[0][
        "created_by"
    ]
    # Ending it early takes it out of the next bundle.
    assert (await reviewer.post(f"/api/v1/ip-blocks/{block['id']}/end")).status_code == 200
    assert not any(
        p["name"] == "incident block" for p in tenant_entry(await bundle.build(), tenant)["policies"]
    )
    assert (await reviewer.post(f"/api/v1/ip-blocks/{block['id']}/end")).status_code == 404
    # The database insists on a second person too.
    with pytest.raises(DBAPIError):
        async with db.tenant_tx(UUID(tenant)) as c:
            await c.execute(ip_blocks.insert().values(
                tenant_id=UUID(tenant), cidr="198.51.100.0/24", reason="x", created_by="a", approved_by="a",
                expires_at=datetime.now(UTC) + timedelta(hours=1),
            ))  # fmt: skip


async def test_revocations_rejections_and_withdrawals(tenant, admin, reviewer):
    i = (await opened(admin))["id"]
    revoke = await proposal(admin, i, kind="revoke_subject", target="user-7f3", minutes=None)
    done = (await reviewer.post(f"{I}/{i}/responses/{revoke['id']}/approve", json={})).json()
    assert done["state"] == "executed"
    revoked = tenant_entry(await bundle.build(), tenant)["revocations"]
    assert {"kind": "subject", "value": "user-7f3"}.items() <= revoked[-1].items()
    rejected = await proposal(admin, i, target="198.51.100.24")
    reply = await reviewer.post(
        f"{I}/{i}/responses/{rejected['id']}/reject", json={"comment": "a shared office"}
    )
    assert reply.json()["state"] == "rejected"
    withdrawn = await proposal(admin, i, target="198.51.100.25")
    assert (await reviewer.post(f"{I}/{i}/responses/{withdrawn['id']}/cancel")).status_code == 403
    assert (await admin.post(f"{I}/{i}/responses/{withdrawn['id']}/cancel")).json()["state"] == "cancelled"
    states = [r["state"] for r in (await admin.get(f"{I}/{i}")).json()["responses"]]
    assert states == ["executed", "rejected", "cancelled"]
    assert len((await admin.get("/api/v1/ip-blocks")).json()) == 0


@pytest.mark.parametrize(
    ("change", "status"),
    [
        ({"target": "198.51.0.0/16"}, 422),  # a whole network is a policy, not a response
        ({"target": "0.0.0.0/0"}, 422),
        ({"minutes": None}, 422),
        ({"minutes": 60 * 24 * 8}, 422),
        ({"kind": "revoke_credential", "target": str(uuid4()), "minutes": None}, 404),
        ({"kind": "revoke_subject", "target": "u", "minutes": 30}, 422),
        ({"reason": "short"}, 422),
    ],
)
async def test_proposals_are_checked(tenant, admin, change, status):
    i = (await opened(admin))["id"]
    body = {"kind": "block_ip", "target": "198.51.100.23", "minutes": 30, "reason": "walks through accounts"}
    assert (await admin.post(f"{I}/{i}/responses", json=body | change)).status_code == status


async def test_approval_needs_a_fresh_login(tenant, admin):
    i = (await opened(admin))["id"]
    action = await proposal(admin, i)
    old = datetime.now(UTC) - timedelta(hours=1)
    async with as_role("security_admin", tenant, name="stale", auth_time=old) as stale:
        assert (await stale.post(f"{I}/{i}/responses/{action['id']}/approve", json={})).status_code == 401


async def test_incidents_stay_in_their_tenant(ingest, tenant, admin):
    i = (await opened(admin))["id"]
    action = await proposal(admin, i)
    theirs = await found(ingest, tenant)
    other = await new_tenant()
    async with as_role("security_admin", other) as stranger:
        assert (await stranger.get(f"{I}/{i}")).status_code == 404
        assert (await stranger.get(I)).json() == []
        assert (await stranger.post(f"{I}/{i}/responses/{action['id']}/approve", json={})).status_code == 404
        assert (
            await stranger.post(f"{I}/{i}/evidence", json={"kind": "note", "note": "x"})
        ).status_code == 404
        # Their own incident cannot take another tenant's alert.
        own = (await opened(stranger))["id"]
        assert (await stranger.post(f"{I}/{own}/alerts", json={"alert_id": theirs})).status_code == 404
    async with as_role("super_admin") as platform:
        assert (await platform.get(I)).status_code == 403


async def test_the_attack_graph_connects_what_the_incident_touches(ingest, tenant, admin):
    from app import graph

    alert = await found(ingest, tenant, entity_kind="user", entity_id="eve", title="<script>x</script>")
    await bundle.ensure_partitions()
    t, other = UUID(tenant), UUID(await new_tenant())
    e = {"principal_kind": "user", "route": "/api/v1/accounts/{account_id}"}
    rows = [
        event(t, principal_id="eve", source_ip="198.51.100.7", **e),
        event(t, principal_id="eve", source_ip="198.51.100.7", action="ALLOWED", **e),
        # Someone else from the same address: shown, one hop out.
        event(t, principal_id="mallory", source_ip="198.51.100.7", **e),
        # Eve elsewhere, long before: outside the window.
        event(
            t,
            principal_id="eve",
            source_ip="203.0.113.9",
            occurred_at=datetime.now(UTC) - timedelta(days=3),
            **e,
        ),
        # Another tenant's eve, at the same time and address.
        event(other, principal_id="eve", source_ip="198.51.100.7", path="/theirs", **e),
    ]
    async with ingest.begin() as c:
        await c.execute(insert(events), rows)
    async with as_role("security_analyst", tenant) as analyst:
        i = (await opened(analyst, alert_ids=[alert]))["id"]
        shown = (await analyst.get(f"{I}/{i}/graph")).json()
    ids = {n["id"] for n in shown["nodes"]}
    assert {f"incident:{i}", f"alert:{alert}", "identity:user:eve", "address:198.51.100.7"} <= ids
    assert "identity:user:mallory" in ids and "address:203.0.113.9" not in ids
    called = next(
        x for x in shown["edges"] if x["source"] == "identity:user:eve" and x["relation"] == "called"
    )
    assert (called["requests"], called["refused"]) == (2, 1)  # the other tenant's request is not counted
    assert next(n for n in shown["nodes"] if n["kind"] == "alert")["label"] == "<script>x</script>"  # as data
    async with as_role("security_analyst", str(other)) as stranger:
        assert (await stranger.get(f"{I}/{i}/graph")).status_code == 404

    # A busy incident stops at the cap and says so.
    crowd = [
        event(t, principal_id=f"bot-{n}", source_ip="198.51.100.7", **e)
        for n in range(graph.MAX_NODES)
        for _ in range(3)  # each busier than eve
    ]
    async with ingest.begin() as c:
        await c.execute(insert(events), crowd)
    async with as_role("security_analyst", tenant) as analyst:
        busy = (await analyst.get(f"{I}/{i}/graph")).json()
    assert len(busy["nodes"]) == graph.MAX_NODES and busy["truncated"] is True
    # Eve's own requests survive, however busy the neighbours are.
    own = [x for x in busy["edges"] if x["source"] == "identity:user:eve" and x["relation"] == "called"]
    assert own and own[0]["requests"] == 2
