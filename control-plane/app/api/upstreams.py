"""Backends. The platform registers each one for a single tenant.

A tenant that could name any address would turn the gateway into an SSRF tool,
and one that could name another tenant's backend would reach its data. The
route server checks the addresses again every time it resolves them.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import delete, insert, select

from app.db import platform_tx, tenant_tx
from app.models import UpstreamIn
from app.security import Operator, audit, require
from app.tables import upstreams

router = APIRouter(tags=["upstreams"])
Writer = Annotated[Operator, Depends(require("upstreams:write", recent=True))]


@router.get("/upstreams")
async def list_mine(op: Annotated[Operator, Depends(require("apis:read"))]):
    """The backends this tenant's APIs may use."""
    async with tenant_tx(op.tenant_id) as c:
        return (await c.execute(select(upstreams).order_by(upstreams.c.name))).mappings().all()


@router.get("/platform/upstreams")
async def list_all(op: Annotated[Operator, Depends(require("upstreams:read"))]):
    async with platform_tx() as c:
        return (await c.execute(select(upstreams).order_by(upstreams.c.name))).mappings().all()


@router.post("/platform/upstreams", status_code=201)
async def register(body: UpstreamIn, op: Writer):
    async with platform_tx() as c:
        new = insert(upstreams).values(created_by=op.subject, **body.model_dump()).returning(upstreams)
        row = (await c.execute(new)).mappings().one()
        detail = {"host": body.host, "port": body.port}
        await audit(c, op, "upstream.create", "upstream", body.name, tenant=body.tenant_id, **detail)
    return row


@router.delete("/platform/upstreams/{name}", status_code=204)
async def remove(name: str, op: Writer):
    """Refused while an API still uses it."""
    async with platform_tx() as c:
        gone = delete(upstreams).where(upstreams.c.name == name).returning(upstreams.c.tenant_id)
        tenant = (await c.execute(gone)).scalar()
        if not tenant:
            raise HTTPException(404, "Not found")
        await audit(c, op, "upstream.delete", "upstream", name, tenant=tenant)
    return Response(status_code=204)
