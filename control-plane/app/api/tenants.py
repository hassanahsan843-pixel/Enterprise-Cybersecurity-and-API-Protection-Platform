from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import insert, select, update

from app.db import platform_tx
from app.models import TenantIn
from app.security import Operator, audit, require
from app.tables import events, gateway_nodes, tenant_hosts, tenant_issuers, tenants

router = APIRouter(tags=["platform"])


@router.post("/tenants", status_code=201)
async def create_tenant(body: TenantIn, op: Annotated[Operator, Depends(require("tenants:write"))]):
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
    op: Annotated[Operator, Depends(require("tenants:write"))],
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
