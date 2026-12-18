"""The model registry: shadow first, a second person to activate, one active model,
nothing changed after registration; predictions stay within their tenant."""

import base64
import hashlib
import os
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from app import db
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from tests.conftest import as_role

FEATURES = ["request_frequency", "denied_ratio", "unique_endpoints"]


def entry(content: bytes | None = None, **change) -> dict:
    content = content or os.urandom(64)
    body = {
        "name": f"m_{uuid4().hex[:10]}", "version": 1, "sha256": hashlib.sha256(content).hexdigest(),
        "content": base64.b64encode(content).decode(), "output": "probabilities", "inputs": FEATURES,
        "preprocessing": "log1p", "classes": ["normal", "scanning"], "threshold": 0.5, "dataset": "b4157fa5f0d8",
        "code_commit": "test", "metrics": {"test_macro_f1": 0.95}, "reference": {},
    }  # fmt: skip
    return body | change


@pytest.fixture
async def platform():
    async with as_role("super_admin", name="registrar") as c:
        yield c


@pytest.fixture
async def approver():
    async with as_role("super_admin", name="approver") as c:
        yield c


@pytest.fixture(autouse=True)
async def nothing_active():
    """Tests share one database, and only one model may be active."""
    async with db.platform_tx() as c:
        await c.execute(
            text("UPDATE model_registry SET state = 'retired', reason = 'test' WHERE state = 'active'")
        )


async def registered(platform, **change) -> dict:
    reply = await platform.post("/api/v1/ml/models", json=entry(**change))
    assert reply.status_code == 201, reply.text
    return reply.json()


async def move(c, model, state, reason="watched for a week in shadow"):
    return await c.put(f"/api/v1/ml/models/{model['id']}/state", json={"state": state, "reason": reason})


async def test_registration_checks_the_file(platform):
    content = os.urandom(100)
    wrong = entry(content) | {"sha256": hashlib.sha256(b"other").hexdigest()}
    assert (await platform.post("/api/v1/ml/models", json=wrong)).status_code == 422
    model = await registered(platform, content=content)
    assert model["state"] == "candidate" and "content" not in model and model["approved_by"] is None
    async with db.platform_tx() as c:
        stored = (
            await c.execute(text("SELECT content FROM model_registry WHERE id = :id"), {"id": model["id"]})
        ).scalar_one()
    assert stored == content, "the file is stored as sent, not as base64 text"
    again = entry() | {"name": model["name"]}
    assert (await platform.post("/api/v1/ml/models", json=again)).status_code == 409, "same name and version"
    listed = (await platform.get("/api/v1/ml/models")).json()
    assert any(m["id"] == model["id"] for m in listed) and all("content" not in m for m in listed)


@pytest.mark.parametrize(
    "change",
    [
        {"inputs": ["password"]}, {"inputs": ["denied_ratio", "denied_ratio"]}, {"inputs": []},
        {"classes": ["attack"]}, {"preprocessing": "none"}, {"name": "Robert'); DROP"}, {"threshold": "nan"},
        {"output": "pickle"}, {"code_commit": "$(reboot)"}, {"extra": 1},
    ],
)  # fmt: skip
async def test_registration_refuses_what_the_worker_could_not_use(platform, change):
    assert (await platform.post("/api/v1/ml/models", json=entry(**change))).status_code == 422


async def test_size_is_limited_before_reading(platform):
    reply = await platform.post(
        "/api/v1/ml/models",
        content=b"{}",
        headers={"Content-Type": "application/json", "Content-Length": str(40 << 20)},
    )
    assert reply.status_code == 413


async def test_only_the_platform_registers(tenant):
    for role in ("security_admin", "security_analyst"):
        async with as_role(role, tenant) as c:
            assert (await c.post("/api/v1/ml/models", json=entry())).status_code == 403
            assert (await c.get("/api/v1/ml/models")).status_code == 403


async def test_shadow_first_and_a_second_person_to_activate(platform, approver):
    model = await registered(platform)
    assert (await move(platform, model, "active")).status_code == 409, "a candidate cannot skip shadow"
    assert (await move(platform, model, "shadow", "short")).status_code == 422, "a reason is required"
    assert (await move(platform, model, "shadow")).json()["state"] == "shadow"
    assert (await move(platform, model, "active")).status_code == 409, "the registrar cannot approve"
    active = (await move(approver, model, "active")).json()
    assert active["state"] == "active" and active["approved_by"].startswith("super_admin.approver")

    other = await registered(platform)
    await move(platform, other, "shadow")
    assert (await move(approver, other, "active")).status_code == 409, "one active model at a time"
    assert (await move(approver, model, "shadow")).json()["state"] == "shadow"
    assert (await move(approver, other, "active")).json()["state"] == "active"
    assert (await move(platform, model, "retired")).json()["state"] == "retired"
    assert (await move(platform, model, "shadow")).status_code == 409, "nothing comes back from retirement"

    async with db.platform_tx() as c:
        actions = (await c.execute(text(
            "SELECT action FROM audit_logs WHERE target_id = :id ORDER BY seq"), {"id": model["id"]})).scalars().all()  # fmt: skip
    assert actions == ["model.register", "model.shadow", "model.active", "model.shadow", "model.retired"]


async def test_changes_need_a_recent_login():
    async with as_role("super_admin", name="stale", auth_time=datetime.now(UTC) - timedelta(hours=1)) as c:
        assert (await c.post("/api/v1/ml/models", json=entry())).status_code == 401


async def test_the_database_enforces_the_rules_as_well(platform):
    """No path around the API, such as a mistaken script, skips shadow or edits a model."""
    model = await registered(platform)
    for sql in (
        "UPDATE model_registry SET state = 'active', approved_by = 'x' WHERE id = :id",
        "UPDATE model_registry SET threshold = 0.01 WHERE id = :id",
        "UPDATE model_registry SET content = 'x' WHERE id = :id",
    ):
        with pytest.raises(DBAPIError):
            async with db.platform_tx() as c:
                await c.execute(text(sql), {"id": model["id"]})
    async with db.platform_tx() as c:
        await c.execute(
            text("UPDATE model_registry SET state = 'shadow' WHERE id = :id"), {"id": model["id"]}
        )
    with pytest.raises(DBAPIError):  # active, approved by the person who registered it
        async with db.platform_tx() as c:
            await c.execute(
                text("UPDATE model_registry SET state = 'active', approved_by = uploaded_by WHERE id = :id"),
                {"id": model["id"]},
            )


async def test_the_worker_sees_only_models_in_use(platform, ingest):
    model = await registered(platform)
    async with ingest.connect() as c:
        seen = (
            await c.execute(text("SELECT id FROM model_registry WHERE id = :id"), {"id": model["id"]})
        ).all()
    assert seen == [], "a candidate is not scored"
    await move(platform, model, "shadow")
    async with ingest.connect() as c:
        seen = (
            (await c.execute(text("SELECT sha256 FROM model_registry WHERE id = :id"), {"id": model["id"]}))
            .scalars()
            .all()
        )
        with pytest.raises(DBAPIError):
            await c.execute(
                text("UPDATE model_registry SET state = 'active' WHERE id = :id"), {"id": model["id"]}
            )
    assert seen == [model["sha256"]]


async def test_predictions_stay_in_their_tenant(platform, ingest, tenant):
    from tests.conftest import new_tenant

    other = await new_tenant()
    model = await registered(platform)
    await move(platform, model, "shadow")
    window = datetime.now(UTC).replace(second=0, microsecond=0)
    async with ingest.begin() as c:
        for t, who, flagged in ((tenant, "alice", True), (tenant, "bob", False), (other, "mallory", True)):
            await c.execute(
                text("""INSERT INTO model_predictions (tenant_id, model_id, entity_kind, entity_id, window_start, score, label, flagged, active)
                        VALUES (:t, :m, 'user', :who, :w, 0.9, 'scanning', :f, false)"""),
                {"t": t, "m": model["id"], "who": who, "w": window, "f": flagged},
            )  # fmt: skip
    async with as_role("security_analyst", tenant) as c:
        rows = (await c.get("/api/v1/ml/predictions")).json()
        assert {r["entity_id"] for r in rows} == {"alice", "bob"}
        assert rows[0]["model"] == model["name"] and "content" not in rows[0]
        assert [r["entity_id"] for r in (await c.get("/api/v1/ml/predictions?flagged=true")).json()] == [
            "alice"
        ]
        assert (await c.get("/api/v1/ml/predictions?entity_id=mallory")).json() == []
        [summary] = [s for s in (await c.get("/api/v1/ml/shadow")).json() if s["name"] == model["name"]]
        assert (summary["windows"], summary["flagged"], summary["state"]) == (2, 1, "shadow")
        assert (await c.get("/api/v1/ml/models")).status_code == 403, "tenants do not see the registry"


async def test_tenants_cannot_read_model_files(tenant):
    async with db.tenant_tx(tenant) as c:
        with pytest.raises(DBAPIError):
            await c.execute(text("SELECT content FROM model_registry LIMIT 1"))
    async with db.tenant_tx(tenant) as c:
        assert (await c.execute(select(text("count(*)")).select_from(text("model_registry")).where(
            text("state = 'candidate'")))).scalar_one() == 0  # fmt: skip
