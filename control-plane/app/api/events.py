from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select

from app.db import tenant_tx
from app.security import Operator, require
from app.tables import audit_logs, events

router = APIRouter(tags=["events"])
Reader = Annotated[Operator, Depends(require("events:read"))]


@router.get("/events")
async def list_events(
    op: Reader,
    event_type: str | None = None,
    action: str | None = None,
    reason_code: str | None = None,
    principal_id: str | None = None,
    request_id: str | None = None,
    before: datetime | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
):
    """Newest first. Page with `before`, set to the last event's occurred_at."""
    q = select(events).order_by(events.c.occurred_at.desc(), events.c.event_id.desc()).limit(limit)
    filters = {"event_type": event_type, "action": action, "reason_code": reason_code,
               "principal_id": principal_id, "request_id": request_id}  # fmt: skip
    for column, value in filters.items():
        if value is not None:
            q = q.where(events.c[column] == value)
    if before:
        q = q.where(events.c.occurred_at < before)
    async with tenant_tx(op.tenant_id) as c:
        return (await c.execute(q)).mappings().all()


@router.get("/events/statistics")  # before /events/{event_id}, or "statistics" would be read as an ID
async def statistics(op: Reader, hours: Annotated[int, Query(ge=1, le=168)] = 24):
    since = datetime.now(UTC) - timedelta(hours=hours)
    q = (
        select(events.c.action, events.c.reason_code, func.count().label("count"))
        .where(events.c.occurred_at >= since)
        .group_by(events.c.action, events.c.reason_code)
        .order_by(func.count().desc())
    )
    async with tenant_tx(op.tenant_id) as c:
        return {"since": since, "counts": (await c.execute(q)).mappings().all()}


@router.get("/events/{event_id}")
async def get_event(event_id: UUID, op: Reader):
    async with tenant_tx(op.tenant_id) as c:
        row = (await c.execute(select(events).where(events.c.event_id == event_id))).mappings().first()
    if not row:
        raise HTTPException(404, "Not found")
    return row


@router.get("/audit-logs")
async def list_audit(
    op: Annotated[Operator, Depends(require("audit:read"))], limit: Annotated[int, Query(ge=1, le=200)] = 50
):
    async with tenant_tx(op.tenant_id) as c:
        return (
            (await c.execute(select(audit_logs).order_by(audit_logs.c.occurred_at.desc()).limit(limit)))
            .mappings()
            .all()
        )


@router.get("/audit-logs/verify")
async def verify_audit(op: Annotated[Operator, Depends(require("audit:read"))]):
    """Recompute the hash chain. `first_broken` is null when nothing was altered."""
    result = func.audit_verify().table_valued("entries", "first_broken")
    async with tenant_tx(op.tenant_id) as c:
        return (await c.execute(select(result))).mappings().one()
