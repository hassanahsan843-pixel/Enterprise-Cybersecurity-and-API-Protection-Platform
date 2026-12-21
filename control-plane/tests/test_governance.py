"""Two people per policy change, immutable history, revocation, audit chain."""

import os
from uuid import UUID

import pytest
from app import db, tls
from app.bundle import build
from app.tables import approvals, policies, versions
from sqlalchemy import NullPool, func, insert, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import create_async_engine

from tests.conftest import ALLOW, as_role
from tests.test_configuration import B, activate, approve, propose, register

STRICTER = {**ALLOW, "roles": ["auditor"]}


async def propose_version(admin, policy_id, definition=STRICTER, **extra):
    body = {"definition": definition, "reason": "a change", **extra}
    reply = await admin.post(f"{B}/policies/{policy_id}/versions", json=body)
    assert reply.status_code == 201, reply.text
    return reply.json()


async def test_author_cannot_approve(admin, reviewer):
    policy = await propose(admin, ALLOW)
    assert (await approve(admin, policy["id"], policy["proposed"])).status_code == 409
    assert (await admin.post(f"{B}/policies/{policy['id']}/versions/1/activate")).status_code == 409
    wrong = {**policy["proposed"], "content_hash": "0" * 64}
    assert (await approve(reviewer, policy["id"], wrong)).status_code == 409
    assert (await approve(reviewer, policy["id"], policy["proposed"])).status_code == 200
    # A decision is final.
    assert (await approve(reviewer, policy["id"], policy["proposed"], "reject")).status_code == 409


async def test_database_enforces_two_people(admin, tenant):
    """The same rules with the application out of the way."""
    policy = await propose(admin, ALLOW)
    version = policy["proposed"]
    author = version["created_by"]
    row = {"tenant_id": UUID(tenant), "version_id": UUID(version["id"]), "content_hash": version["content_hash"],
           "author": author, "approver": author, "decision": "approved"}  # fmt: skip
    bad = {
        "own change": row,
        "another author named": {**row, "author": "someone"},
        "other content": {**row, "approver": "reviewer", "content_hash": "0" * 64},
    }
    statements = {name: insert(approvals).values(**values) for name, values in bad.items()}
    active = (
        update(policies).where(policies.c.id == UUID(policy["id"])).values(active_version=UUID(version["id"]))
    )
    statements["activate without approval"] = active
    statements["change a version"] = update(versions).values(reason="rewritten")
    for name, statement in statements.items():
        with pytest.raises(DBAPIError):
            async with db.tenant_tx(UUID(tenant)) as c:
                await c.execute(statement)
            pytest.fail(f"{name} was possible")


async def test_version_of_another_policy_cannot_be_active(admin, reviewer, tenant):
    await register(admin)
    mine, other = await propose(admin, ALLOW), await propose(admin, ALLOW)
    await approve(reviewer, other["id"], other["proposed"])
    change = update(policies).where(policies.c.id == UUID(mine["id"]))
    with pytest.raises(DBAPIError):
        async with db.tenant_tx(UUID(tenant)) as c:
            await c.execute(change.values(active_version=UUID(other["proposed"]["id"])))


async def test_rollback_is_a_new_version_that_needs_approval(admin, reviewer):
    await register(admin)
    policy = (await activate(admin, reviewer, ALLOW)).json()
    url = f"{B}/policies/{policy['id']}"
    second = await propose_version(admin, policy["id"])
    await approve(reviewer, policy["id"], second)
    assert (await admin.post(f"{url}/versions/2/activate")).json()["definition"]["roles"] == ["auditor"]

    # The old approval cannot be used again by one person.
    assert (await admin.post(f"{url}/versions/1/activate")).status_code == 409
    back = (await admin.post(f"{url}/rollback", json={"to_version": 1, "reason": "too strict"})).json()
    assert back["version"] == 3
    assert (await admin.post(f"{url}/versions/3/activate")).status_code == 409
    await approve(reviewer, policy["id"], back)
    assert (await admin.post(f"{url}/versions/3/activate")).json()["definition"]["roles"] == ["customer"]
    history = (await admin.get(f"{url}/versions")).json()
    assert [(v["version"], v["decision"]) for v in history] == [
        (3, "approved"),
        (2, "approved"),
        (1, "approved"),
    ]


async def test_rejected_version_stays_out(admin, reviewer):
    policy = await propose(admin, ALLOW)
    await approve(reviewer, policy["id"], policy["proposed"], "reject")
    assert (await admin.post(f"{B}/policies/{policy['id']}/versions/1/activate")).status_code == 409


async def test_revocations_reach_the_bundle(admin, tenant):
    body = {"kind": "token", "value": "abc", "reason": "stolen"}
    assert (await admin.post(f"{B}/revocations", json=body)).status_code == 201
    entry = next(t for t in (await build())["tenants"] if t["id"] == tenant)
    assert [(r["kind"], r["value"]) for r in entry["revocations"]] == [("token", "abc")]
    async with as_role("security_analyst", tenant) as c:
        assert (await c.post(f"{B}/revocations", json=body)).status_code == 403


async def test_bundle_numbers_only_grow(admin):
    first, same = await build(), await build()
    assert first["seq"] == same["seq"]
    await admin.post(f"{B}/revocations", json={"kind": "token", "value": "x", "reason": "stolen"})
    assert (await build())["seq"] > first["seq"]


@pytest.fixture
async def owner():
    """The most powerful database account, as an intruder might have."""
    url = os.environ["AEGIS_MIGRATION_URL"].replace("+psycopg", "+asyncpg")
    engine = create_async_engine(url, poolclass=NullPool, connect_args={"ssl": tls.context()})
    async with engine.begin() as c:
        await c.execute(text("ALTER TABLE audit_logs NO FORCE ROW LEVEL SECURITY"))
    yield engine
    async with engine.begin() as c:
        await c.execute(text("ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY"))
    await engine.dispose()


@pytest.mark.parametrize(
    ("statement", "broken_at"),
    [
        ("UPDATE audit_logs SET actor = 'nobody' WHERE tenant_id = :t AND seq = 2", 2),
        ("DELETE FROM audit_logs WHERE tenant_id = :t AND seq = 2", 2),
        ("DELETE FROM audit_logs WHERE tenant_id = :t AND seq = 3", 3),  # the newest entry
    ],
)
async def test_audit_tampering_is_found(admin, tenant, owner, statement, broken_at):
    # Entries 1 and 2 are the creation of the tenant and its backend.
    await admin.post(f"{B}/revocations", json={"kind": "token", "value": "a", "reason": "stolen"})
    assert (await admin.get(f"{B}/audit-logs/verify")).json() == {"entries": 3, "first_broken": None}
    async with owner.begin() as c:
        assert (await c.execute(text(statement), {"t": UUID(tenant)})).rowcount == 1
    assert (await admin.get(f"{B}/audit-logs/verify")).json()["first_broken"] == broken_at


async def test_tenant_role_cannot_reach_chain_heads(tenant):
    for statement in (select(func.count()).select_from(text("audit_heads")), select(func.bundle_seq("x"))):
        with pytest.raises(DBAPIError):
            async with db.tenant_tx(UUID(tenant)) as c:
                await c.execute(statement)
