"""Who may use the platform. Accounts and passwords live in the identity provider.

A tenant administrator manages analysts. Only the platform appoints
administrators; otherwise one person could approve changes with a second account.
"""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import delete, insert, select

from app.api.auth import end_logins, end_sessions
from app.config import settings
from app.db import platform_tx, tenant_tx
from app.models import AnalystIn, MemberIn
from app.security import Operator, audit, require
from app.tables import members, sessions

router = APIRouter(tags=["members"])
COLUMNS = [members.c[n] for n in ("id", "tenant_id", "email", "role", "subject", "created_by", "created_at")]
TenantWriter = Annotated[Operator, Depends(require("members:write", recent=True))]
PlatformWriter = Annotated[Operator, Depends(require("platform-members:write", recent=True))]


@router.get("/members")
async def list_members(op: Annotated[Operator, Depends(require("members:read"))]):
    async with tenant_tx(op.tenant_id) as c:
        return (await c.execute(select(*COLUMNS).order_by(members.c.email))).mappings().all()


@router.post("/members", status_code=201)
async def add_analyst(body: AnalystIn, op: TenantWriter):
    """Invite an analyst. Access starts when this verified address first logs in."""
    values = {"tenant_id": op.tenant_id, "role": "security_analyst", "email": body.email}
    async with tenant_tx(op.tenant_id) as c:
        new = insert(members).values(created_by=op.subject, **values).returning(*COLUMNS)
        row = (await c.execute(new)).mappings().one()
        await audit(c, op, "member.add", "member", row["id"], email=body.email, role=row["role"])
    return row


@router.delete("/members/{member_id}", status_code=204)
async def remove_analyst(member_id: UUID, op: TenantWriter):
    """Remove an analyst and end their sessions."""
    async with tenant_tx(op.tenant_id) as c:
        gone = delete(members).where(members.c.id == member_id).returning(members.c.email)
        email = (await c.execute(gone)).scalar()
        if not email:
            raise HTTPException(404, "Not found, or not an analyst")
        await audit(c, op, "member.remove", "member", member_id, email=email)
    return Response(status_code=204)


async def log_out(op: Operator, member) -> dict:
    """End every session of a member, here and at the provider."""
    which = sessions.c.member_id == member.id
    async with platform_tx() as c:
        count = len((await c.execute(select(sessions.c.id).where(which))).all())
        tokens = await end_sessions(c, which)
        await audit(
            c,
            op,
            "member.log_out",
            "member",
            member.id,
            tenant=member.tenant_id,
            email=member.email,
            ended=count,
        )
    await end_logins(tokens)
    return {"ended": count}


@router.post("/members/{member_id}/log-out")
async def log_member_out(member_id: UUID, op: TenantWriter):
    async with tenant_tx(op.tenant_id) as c:  # sees this tenant's members only
        member = (await c.execute(select(*COLUMNS).where(members.c.id == member_id))).first()
    if not member:
        raise HTTPException(404, "Not found")
    return await log_out(op, member)


@router.post("/platform/members/{member_id}/log-out")
async def log_anyone_out(member_id: UUID, op: PlatformWriter):
    async with platform_tx() as c:
        member = (await c.execute(select(*COLUMNS).where(members.c.id == member_id))).first()
    if not member:
        raise HTTPException(404, "Not found")
    return await log_out(op, member)


@router.get("/platform/members")
async def list_all(op: Annotated[Operator, Depends(require("platform-members:read"))]):
    async with platform_tx() as c:
        return (await c.execute(select(*COLUMNS).order_by(members.c.email))).mappings().all()


@router.post("/platform/members", status_code=201)
async def appoint(body: MemberIn, op: PlatformWriter):
    async with platform_tx() as c:
        new = insert(members).values(created_by=op.subject, **body.model_dump()).returning(*COLUMNS)
        row = (await c.execute(new)).mappings().one()
        detail = {"email": body.email, "role": body.role}
        await audit(c, op, "member.add", "member", row["id"], tenant=body.tenant_id, **detail)
    return row


@router.delete("/platform/members/{member_id}", status_code=204)
async def dismiss(member_id: UUID, op: PlatformWriter):
    # Nobody removes their own account, so the last administrator stays.
    which = (members.c.id == member_id) & members.c.subject.is_distinct_from(op.subject)
    async with platform_tx() as c:
        gone = delete(members).where(which).returning(members.c.email, members.c.tenant_id)
        row = (await c.execute(gone)).first()
        if not row:
            raise HTTPException(404, "Not found, or your own account")
        await audit(c, op, "member.remove", "member", member_id, tenant=row.tenant_id, email=row.email)
    return Response(status_code=204)


async def bootstrap() -> None:
    """Appoint the first platform administrator, once, from the configuration."""
    if not settings.bootstrap_admin:
        return
    async with platform_tx() as c:
        if (await c.execute(select(members.c.id).where(members.c.role == "super_admin"))).first():
            return
        values = {"email": settings.bootstrap_admin, "role": "super_admin", "created_by": "system:bootstrap"}
        await c.execute(insert(members).values(**values))
