"""Traffic for the dashboard: per minute, and live.

The live view sends counts taken from the database each second and a small
sample of events, shared by everyone watching the same tenant. A browser cannot show 1,000 rows a second, and counts taken
from a sample would be wrong. Each stream checks the login again regularly and
ends when it is no longer valid.
"""

import asyncio
import json
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import func, select

from app.db import tenant_tx
from app.security import Operator, current_operator, require
from app.tables import events

router = APIRouter(tags=["traffic"])
Reader = Annotated[Operator, Depends(require("events:read"))]

TICK_S = 1.0
WINDOW = timedelta(seconds=10)  # a rate over the last ten seconds
LAG = timedelta(seconds=1)  # events take a moment to be stored
RECHECK_S = 15
SAMPLE = 10
STREAMS_PER_SESSION = 3
LIFETIME_S = 3600  # the browser reconnects; the login is checked again then
SAMPLE_FIELDS = ("event_id", "occurred_at", "event_type", "action", "reason_code", "http_method", "route",
                 "status_code", "principal_kind", "principal_id", "source_ip", "latency_us")  # fmt: skip

open_streams: Counter[str] = Counter()


@router.get("/traffic")
async def per_minute(op: Reader, minutes: Annotated[int, Query(ge=5, le=1440)] = 60):
    """Requests per minute and decision, oldest first."""
    since = datetime.now(UTC).replace(second=0, microsecond=0) - timedelta(minutes=minutes - 1)
    minute = func.date_trunc("minute", events.c.occurred_at).label("minute")
    q = (
        select(minute, events.c.action, func.count().label("count"))
        .where(events.c.occurred_at >= since)
        .group_by(minute, events.c.action)
        .order_by(minute)
    )
    async with tenant_tx(op.tenant_id) as c:
        rows = (await c.execute(q)).mappings().all()
    return {"since": since, "minutes": minutes, "rows": rows}


async def snapshot(tenant) -> dict:
    """Counts over the last ten seconds and the newest events. One query a second
    per tenant, however many people are watching it."""
    now = datetime.now(UTC)
    window = (events.c.occurred_at >= now - LAG - WINDOW) & (events.c.occurred_at < now - LAG)
    counts = select(events.c.action, func.count().label("count")).where(window).group_by(events.c.action)
    latency = select(func.percentile_cont(0.95).within_group(events.c.latency_us)).where(window)
    recent = events.c.occurred_at >= now - timedelta(seconds=3)
    sample = select(*(events.c[f] for f in SAMPLE_FIELDS)).where(recent)
    sample = sample.order_by(events.c.occurred_at.desc()).limit(SAMPLE)
    async with tenant_tx(tenant) as c:
        by_action = {r["action"]: r["count"] for r in (await c.execute(counts)).mappings()}
        p95 = (await c.execute(latency)).scalar()
        rows = [dict(r) for r in (await c.execute(sample)).mappings()]
    seconds = WINDOW.total_seconds()
    return {
        "at": now.isoformat(),
        "per_second": {k: round(v / seconds, 2) for k, v in by_action.items()},
        "p95_latency_ms": None if p95 is None else round(p95 / 1000, 2),
        "sample": rows[::-1],  # the browser drops events it already shows
    }


shared: dict = {}  # tenant -> (taken at, snapshot)
locks: dict = defaultdict(asyncio.Lock)


async def latest(tenant) -> dict:
    async with locks[tenant]:
        taken, data = shared.get(tenant, (0.0, None))
        now = asyncio.get_running_loop().time()
        if data is None or now - taken >= TICK_S * 0.9:
            data = await snapshot(tenant)
            shared[tenant] = (now, data)
        return data


def message(kind: str, data: dict) -> str:
    # json.dumps escapes newlines, so event text cannot start a message of its own.
    return f"event: {kind}\ndata: {json.dumps(data, default=str)}\n\n"


@router.get("/stream/traffic")
async def live(request: Request, op: Reader):
    if open_streams[op.session] >= STREAMS_PER_SESSION:
        raise HTTPException(429, "Too many live views open in this session")

    async def stream():
        open_streams[op.session] += 1
        started = checked = asyncio.get_running_loop().time()
        try:
            yield "retry: 3000\n\n"
            while not await request.is_disconnected():
                now = asyncio.get_running_loop().time()
                if now - checked > RECHECK_S:
                    try:
                        again = await current_operator(request)
                    except HTTPException:
                        again = None
                    if again is None or "events:read" not in again.permissions:
                        yield message("end", {"reason": "login no longer valid"})
                        return
                    checked = now
                if now - started > LIFETIME_S:
                    return  # the browser reconnects, and the login is checked then
                yield message("traffic", await latest(op.tenant_id))
                await asyncio.sleep(TICK_S)
        finally:
            open_streams[op.session] -= 1
            if open_streams[op.session] <= 0:
                del open_streams[op.session]

    return StreamingResponse(
        stream(),
        media_type="text/event-stream",
        headers={"X-Accel-Buffering": "no", "Cache-Control": "no-store"},
    )
