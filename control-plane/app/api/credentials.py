import hashlib
import hmac
import secrets
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, insert, select, update

from app.config import settings
from app.db import tenant_tx
from app.models import CredentialIn
from app.security import Operator, audit, require
from app.tables import credentials

router = APIRouter(prefix="/credentials", tags=["credentials"])
VISIBLE = [c for c in credentials.c if c.name != "secret_hash"]


def hash_key(key: str) -> str:
    """Must match HashKey in gateway/internal/auth."""
    return hmac.new(settings.key_pepper.encode(), key.encode(), hashlib.sha256).hexdigest()


@router.post("", status_code=201)
async def create_credential(
    body: CredentialIn, op: Annotated[Operator, Depends(require("credentials:write"))]
):
    """The key is returned once and cannot be recovered."""
    key_id = secrets.token_hex(8)
    key = f"aegis_live_{key_id}_{secrets.token_hex(32)}"
    async with tenant_tx(op.tenant_id) as c:
        values = {
            "tenant_id": op.tenant_id,
            "key_id": key_id,
            "secret_hash": hash_key(key),
            "created_by": op.subject,
        }
        row = (
            (await c.execute(insert(credentials).values(**values, **body.model_dump()).returning(*VISIBLE)))
            .mappings()
            .one()
        )
        await audit(c, op, "credential.create", "credential", row["id"], name=body.name, roles=body.roles)
    return {**row, "key": key}


@router.get("")
async def list_credentials(op: Annotated[Operator, Depends(require("credentials:read"))]):
    async with tenant_tx(op.tenant_id) as c:
        return (await c.execute(select(*VISIBLE).order_by(credentials.c.created_at))).mappings().all()


@router.post("/{credential_id}/revoke")
async def revoke_credential(
    credential_id: UUID, op: Annotated[Operator, Depends(require("credentials:write"))]
):
    async with tenant_tx(op.tenant_id) as c:
        row = (
            await c.execute(
                update(credentials)
                .where(credentials.c.id == credential_id)
                .values(revoked_at=func.coalesce(credentials.c.revoked_at, func.now()))
                .returning(*VISIBLE)
            )
        ).mappings().first()  # fmt: skip
        if not row:
            raise HTTPException(404, "Not found")
        await audit(c, op, "credential.revoke", "credential", credential_id, name=row["name"])
    return row
