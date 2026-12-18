"""The model registry, for the platform; what the models said, for each tenant.

A model is registered as a candidate, watched in shadow, and only then, with a
second person's approval, adds to risk scores. It can never let a request
through: the gateway only refuses on risk (ADR 0018).
"""

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from sqlalchemy import and_, exists, func, insert, select, update
from sqlalchemy.exc import DBAPIError, IntegrityError

from app.db import platform_tx, tenant_tx
from app.models import MODEL_BYTES, ModelIn, ModelStateIn
from app.security import Operator, audit, require
from app.tables import alerts, drift, models, predictions

router = APIRouter(tags=["machine learning"])
Reader = Annotated[Operator, Depends(require("models:read"))]
Writer = Annotated[Operator, Depends(require("models:write", recent=True))]
Analyst = Annotated[Operator, Depends(require("predictions:read"))]

SUMMARY = [c for c in models.c if c.name != "content"]
MOVES = {"candidate": {"shadow", "retired"}, "shadow": {"active", "retired"}, "active": {"shadow", "retired"}}


def small(content_length: Annotated[int | None, Header()] = None) -> None:
    """Refuses a body far larger than any model before reading it."""
    if content_length is None or content_length > MODEL_BYTES * 3 // 2 + 300_000:
        raise HTTPException(413, "A model may be at most 16 MiB, and its size must be stated")


@router.post("/ml/models", status_code=201, dependencies=[Depends(small)])
async def register(body: ModelIn, op: Writer):
    if hashlib.sha256(body.content).hexdigest() != body.sha256:
        raise HTTPException(422, "The file does not match its SHA-256")
    # model_dump would turn the file back into base64 text.
    values = body.model_dump(exclude={"preprocessing", "content"}) | {
        "content": body.content,
        "uploaded_by": op.subject,
    }
    async with platform_tx() as c:
        try:
            row = (await c.execute(insert(models).values(**values).returning(*SUMMARY))).mappings().one()
        except IntegrityError as e:
            raise HTTPException(409, "This model, or this name and version, is registered already") from e
        await audit(
            c,
            op,
            "model.register",
            "model",
            row["id"],
            name=body.name,
            version=body.version,
            sha256=body.sha256,
        )
    return row


@router.get("/ml/models")
async def list_models(op: Reader):
    async with platform_tx() as c:
        return (await c.execute(select(*SUMMARY).order_by(models.c.created_at.desc()))).mappings().all()


@router.get("/ml/models/{model_id}/drift")
async def model_drift(model_id: UUID, op: Reader):
    """Population stability of each input against training: under 0.1 is stable,
    over 0.25 a shift worth acting on."""
    async with platform_tx() as c:
        q = select(drift).where(drift.c.model_id == model_id).order_by(drift.c.computed_at.desc()).limit(50)
        return (await c.execute(q)).mappings().all()


@router.put("/ml/models/{model_id}/state")
async def set_state(model_id: UUID, body: ModelStateIn, op: Writer):
    async with platform_tx() as c:
        row = (
            (await c.execute(select(*SUMMARY).where(models.c.id == model_id).with_for_update()))
            .mappings()
            .first()
        )
        if not row:
            raise HTTPException(404, "Not found")
        if body.state not in MOVES.get(row["state"], set()):
            raise HTTPException(409, f"A {row['state']} model cannot become {body.state}; shadow comes first")
        values = {"state": body.state, "reason": body.reason}
        if body.state == "active":
            if "models:approve" not in op.permissions:
                raise HTTPException(403, "Not permitted")
            if row["uploaded_by"] == op.subject:
                raise HTTPException(409, "Someone other than the person who registered it must approve it")
            values |= {"approved_by": op.subject, "approved_at": datetime.now(UTC)}
        try:
            new = (
                (
                    await c.execute(
                        update(models).where(models.c.id == model_id).values(**values).returning(*SUMMARY)
                    )
                )
                .mappings()
                .one()
            )
        except (IntegrityError, DBAPIError) as e:
            raise HTTPException(409, "Another model is active; move it back to shadow first") from e
        await audit(
            c,
            op,
            f"model.{body.state}",
            "model",
            model_id,
            name=row["name"],
            before=row["state"],
            reason=body.reason,
        )
    return new


@router.get("/ml/predictions")
async def list_predictions(
    op: Analyst,
    entity_kind: Annotated[str | None, Query(pattern="^(user|api_key|ip)$")] = None,
    entity_id: Annotated[str | None, Query(max_length=300)] = None,
    flagged: bool | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
):
    """What the models said about this tenant's clients, newest first."""
    q = (
        select(predictions, models.c.name.label("model"), models.c.version.label("model_version"))
        .join(models, models.c.id == predictions.c.model_id)
        .order_by(predictions.c.window_start.desc())
        .limit(limit)
    )
    for column, value in (
        (predictions.c.entity_kind, entity_kind),
        (predictions.c.entity_id, entity_id),
        (predictions.c.flagged, flagged),
    ):
        if value is not None:
            q = q.where(column == value)
    async with tenant_tx(op.tenant_id) as c:
        return (await c.execute(q)).mappings().all()


@router.get("/ml/shadow")
async def shadow_report(op: Analyst, hours: Annotated[int, Query(ge=1, le=168)] = 24):
    """For each model, how often it flagged a client in this tenant, and how often
    our rules raised an alert about the same client in the same minute."""
    since = datetime.now(UTC) - timedelta(hours=hours)
    alerted = exists().where(
        and_(
            alerts.c.tenant_id == predictions.c.tenant_id, alerts.c.entity_kind == predictions.c.entity_kind,
            alerts.c.entity_id == predictions.c.entity_id, alerts.c.first_seen < predictions.c.window_start + timedelta(minutes=1),
            alerts.c.last_seen >= predictions.c.window_start,
        )
    )  # fmt: skip
    q = (
        select(
            models.c.name,
            models.c.version,
            models.c.state,
            func.count().label("windows"),
            func.count().filter(predictions.c.flagged).label("flagged"),
            func.count().filter(predictions.c.flagged & alerted).label("flagged_with_alert"),
            func.count().filter(~predictions.c.flagged & alerted).label("alert_not_flagged"),
        )
        .join(models, models.c.id == predictions.c.model_id)
        .where(predictions.c.window_start >= since)
        .group_by(models.c.name, models.c.version, models.c.state)
    )
    async with tenant_tx(op.tenant_id) as c:
        return (await c.execute(q)).mappings().all()
