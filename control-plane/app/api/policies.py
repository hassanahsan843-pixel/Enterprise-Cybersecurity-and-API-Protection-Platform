from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, insert, select, update

from app import compatibility
from app.db import tenant_tx
from app.models import PolicyIn
from app.security import Operator, audit, require
from app.tables import policies

router = APIRouter(prefix="/policies", tags=["policies"])
Reader = Annotated[Operator, Depends(require("policies:read"))]
Writer = Annotated[Operator, Depends(require("policies:write"))]


@router.post("", status_code=201)
async def create_policy(body: PolicyIn, op: Writer):
    """New policies are drafts and have no effect until activated."""
    values = {"name": body.name, "definition": body.definition.model_dump(mode="json")}
    async with tenant_tx(op.tenant_id) as c:
        row = (
            await c.execute(insert(policies).values(tenant_id=op.tenant_id, created_by=op.subject, **values).returning(policies))
        ).mappings().one()  # fmt: skip
        await audit(c, op, "policy.create", "policy", row["id"], **values)
    return row


@router.get("")
async def list_policies(op: Reader):
    async with tenant_tx(op.tenant_id) as c:
        return (await c.execute(select(policies).order_by(policies.c.name))).mappings().all()


@router.get("/{policy_id}")
async def get_policy(policy_id: UUID, op: Reader):
    async with tenant_tx(op.tenant_id) as c:
        row = (await c.execute(select(policies).where(policies.c.id == policy_id))).mappings().first()
    if not row:
        raise HTTPException(404, "Not found")
    return row


@router.post("/{policy_id}/{action}")
async def change_state(policy_id: UUID, action: Literal["activate", "disable"], op: Writer):
    status = "active" if action == "activate" else "disabled"
    async with tenant_tx(op.tenant_id) as c:
        row = (
            await c.execute(
                update(policies).where(policies.c.id == policy_id).values(status=status, updated_at=func.now()).returning(policies)
            )
        ).mappings().first()  # fmt: skip
        if not row:
            raise HTTPException(404, "Not found")
        if status == "active":
            await compatibility.check(c, activating=policy_id)
        await audit(c, op, f"policy.{action}", "policy", policy_id, name=row["name"])
    return row
