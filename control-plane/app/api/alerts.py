"""Findings of the detector, and what people decided about them."""

from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import Float, cast, func, insert, select, tuple_, update

from app.db import tenant_tx
from app.models import AlertUpdate, RiskResetIn
from app.security import Operator, audit, require
from app.tables import alerts, risk_resets, risk_scores

router = APIRouter(tags=["alerts"])
Reader = Annotated[Operator, Depends(require("alerts:read"))]
Analyst = Annotated[Operator, Depends(require("alerts:write"))]
HALF_LIFE_S = 900  # the same as in gateway/internal/risk/risk.go


@router.get("/alerts")
async def list_alerts(
    op: Reader,
    status: Literal["open", "acknowledged", "closed"] | None = None,
    rule: str | None = None,
    severity: str | None = None,
    entity_id: str | None = None,
    before: datetime | None = None,
    before_id: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
):
    """Most recently active first. Page with the last alert's last_seen and id."""
    q = select(alerts).order_by(alerts.c.last_seen.desc(), alerts.c.id.desc()).limit(limit)
    filters = {"status": status, "rule": rule, "severity": severity, "entity_id": entity_id}
    for column, value in filters.items():
        if value is not None:
            q = q.where(alerts.c[column] == value)
    if before and before_id:
        q = q.where(tuple_(alerts.c.last_seen, alerts.c.id) < tuple_(before, before_id))
    elif before:
        q = q.where(alerts.c.last_seen < before)
    async with tenant_tx(op.tenant_id) as c:
        return (await c.execute(q)).mappings().all()


@router.get("/alerts/{alert_id}")
async def get_alert(alert_id: UUID, op: Reader):
    async with tenant_tx(op.tenant_id) as c:
        row = (await c.execute(select(alerts).where(alerts.c.id == alert_id))).mappings().first()
    if not row:
        raise HTTPException(404, "Not found")
    return row


@router.put("/alerts/{alert_id}/status")
async def set_status(alert_id: UUID, body: AlertUpdate, op: Analyst):
    """Closed alerts can be reopened. What the detector found cannot be changed."""
    values = {**body.model_dump(), "handled_by": op.subject, "handled_at": datetime.now(UTC)}
    change = update(alerts).where(alerts.c.id == alert_id).values(**values).returning(alerts)
    async with tenant_tx(op.tenant_id) as c:
        row = (await c.execute(change)).mappings().first()
        if not row:
            raise HTTPException(404, "Not found")
        detail = {"status": body.status, "resolution": body.resolution}
        await audit(c, op, "alert.status", "alert", alert_id, **detail)
    return row


@router.get("/risk")
async def list_risk(op: Reader, limit: Annotated[int, Query(ge=1, le=200)] = 50):
    """Highest risk first, as it is now. `signals` tells which rules caused it."""
    age = func.greatest(func.extract("epoch", func.now() - risk_scores.c.scored_at), 0)
    score = func.round(risk_scores.c.score * func.power(0.5, cast(age, Float) / HALF_LIFE_S)).label("current")
    q = select(risk_scores, score).where(score >= 1).order_by(score.desc()).limit(limit)
    async with tenant_tx(op.tenant_id) as c:
        rows = (await c.execute(q)).mappings().all()
    hidden = {"tenant_id", "score", "current"}
    return [{"score": int(r["current"])} | {k: v for k, v in r.items() if k not in hidden} for r in rows]


@router.post("/risk/resets", status_code=201)
async def reset_risk(body: RiskResetIn, op: Analyst):
    """The findings so far were wrong, so stop holding them against someone. Works
    within seconds. New findings count again, and authorization never changes."""
    async with tenant_tx(op.tenant_id) as c:
        new = insert(risk_resets).values(tenant_id=op.tenant_id, created_by=op.subject, **body.model_dump())
        row = (await c.execute(new.returning(risk_resets))).mappings().one()
        await audit(c, op, "risk.reset", body.entity_kind, body.entity_id, reason=body.reason)
    return row
