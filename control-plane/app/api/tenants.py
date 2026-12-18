from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID

import httpx
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import insert, select, text, update

from app.config import settings
from app.db import platform_tx
from app.models import TenantIn
from app.security import Operator, audit, require
from app.tables import events, gateway_nodes, tenant_hosts, tenant_issuers, tenants

router = APIRouter(tags=["platform"])
Writer = Annotated[Operator, Depends(require("tenants:write", recent=True))]


@router.post("/tenants", status_code=201)
async def create_tenant(body: TenantIn, op: Writer):
    async with platform_tx() as c:
        tenant = (
            (await c.execute(insert(tenants).values(slug=body.slug, name=body.name).returning(tenants)))
            .mappings()
            .one()
        )
        await c.execute(insert(tenant_hosts), [{"host": h, "tenant_id": tenant["id"]} for h in body.hosts])
        await c.execute(
            insert(tenant_issuers), [{**i.model_dump(), "tenant_id": tenant["id"]} for i in body.issuers]
        )
        await audit(c, op, "tenant.create", "tenant", tenant["id"], tenant=tenant["id"], slug=body.slug)
    return tenant


@router.get("/tenants")
async def list_tenants(op: Annotated[Operator, Depends(require("tenants:read"))]):
    async with platform_tx() as c:
        return (await c.execute(select(tenants).order_by(tenants.c.slug))).mappings().all()


@router.post("/tenants/{tenant_id}/{state}")
async def set_tenant_state(
    tenant_id: UUID,
    state: Literal["suspend", "resume"],
    op: Writer,
):
    status = "suspended" if state == "suspend" else "active"
    async with platform_tx() as c:
        change = update(tenants).where(tenants.c.id == tenant_id).values(status=status).returning(tenants)
        row = (await c.execute(change)).mappings().first()
        if not row:
            raise HTTPException(404, "Not found")
        await audit(c, op, f"tenant.{state}", "tenant", tenant_id, tenant=tenant_id)
    return row


@router.get("/platform/events")
async def platform_events(op: Annotated[Operator, Depends(require("platform-events:read"))]):
    """Events that matched no tenant, such as requests for an unknown host."""
    async with platform_tx() as c:
        q = (
            select(events)
            .where(events.c.tenant_id.is_(None))
            .order_by(events.c.occurred_at.desc())
            .limit(100)
        )
        return (await c.execute(q)).mappings().all()


@router.get("/platform/gateways")
async def list_gateways(op: Annotated[Operator, Depends(require("gateways:read"))]):
    """Which policy bundle each gateway enforces, and when it last asked."""
    async with platform_tx() as c:
        query = select(gateway_nodes).order_by(gateway_nodes.c.last_seen.desc()).limit(100)
        return (await c.execute(query)).mappings().all()


STALE_S = 30  # gateways ask every few seconds; a minute of silence means trouble


@router.get("/platform/health")
async def health(op: Annotated[Operator, Depends(require("gateways:read"))]):
    """Whether gateways enforce the newest bundle, and whether search is up. Counts only, no tenant data."""
    async with platform_tx() as c:
        newest = (await c.execute(text("SELECT max(seq) FROM policy_bundles"))).scalar()
        nodes = (await c.execute(select(gateway_nodes).order_by(gateway_nodes.c.node_id))).mappings().all()
    now = datetime.now(UTC)
    gateways = [
        dict(n)
        | {"current": n["bundle_seq"] == newest, "silent_s": int((now - n["last_seen"]).total_seconds())}
        for n in nodes
        if now - n["last_seen"] < timedelta(hours=1)  # replaced containers drop out
    ]
    found = {"status": "not configured"}
    if settings.opensearch_url:
        try:
            async with httpx.AsyncClient(timeout=3) as http:
                cluster = (await http.get(f"{settings.opensearch_url}/_cluster/health")).json()
                counted = await http.get(f"{settings.opensearch_url}/{settings.search_prefix}-*/_count")
            found = {"status": cluster["status"], "documents": counted.json().get("count", 0)}
        except (httpx.HTTPError, ValueError, KeyError):
            found = {"status": "unavailable"}
    healthy = bool(gateways) and all(g["current"] and g["silent_s"] < STALE_S for g in gateways)
    return {
        "bundle_seq": newest,
        "gateways": gateways,
        "gateways_ok": healthy,
        "search": found,
        "database": "ok",
    }
