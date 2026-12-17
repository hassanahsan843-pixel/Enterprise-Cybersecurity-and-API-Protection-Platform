from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import func, insert, select

from app.db import tenant_tx
from app.models import RevocationIn
from app.security import Operator, audit, require
from app.tables import revocations

router = APIRouter(prefix="/revocations", tags=["credentials"])


@router.post("", status_code=201)
async def revoke(body: RevocationIn, op: Annotated[Operator, Depends(require("tokens:revoke"))]):
    """Refuse a token, a session, or all tokens a user holds now. Cannot be undone."""
    async with tenant_tx(op.tenant_id) as c:
        values = {"tenant_id": op.tenant_id, "created_by": op.subject, **body.model_dump()}
        row = (await c.execute(insert(revocations).values(**values).returning(revocations))).mappings().one()
        await audit(c, op, "token.revoke", body.kind, body.value, reason=body.reason)
    return row


@router.get("")
async def list_revocations(op: Annotated[Operator, Depends(require("credentials:read"))]):
    """Revocations still in force. Older ones cover only expired tokens."""
    live = select(revocations).where(revocations.c.expires_at > func.now())
    async with tenant_tx(op.tenant_id) as c:
        return (await c.execute(live.order_by(revocations.c.revoked_at.desc()))).mappings().all()
