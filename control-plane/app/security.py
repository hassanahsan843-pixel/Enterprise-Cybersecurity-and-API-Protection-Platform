"""Operator sessions and permissions.

The browser holds only a random session ID, never a token. Every route declares
a permission with `require`. A test fails if one does not.
"""

import hashlib
import hmac
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID

from fastapi import Depends, HTTPException, Request
from sqlalchemy import delete, insert, select, update

from app import oidc
from app.config import settings
from app.db import platform_tx
from app.tables import audit_logs, members, sessions, tenants

SECURE = settings.public_url.startswith("https://")
COOKIE = "__Host-aegis" if SECURE else "aegis_session"
IDLE, ABSOLUTE = timedelta(minutes=30), timedelta(hours=8)
# Per person. One login more ends the session that was idle longest.
MAX_SESSIONS = 5
RECENT = timedelta(minutes=10)
# How often the provider is asked whether a login still stands, and how long
# a session survives without an answer.
RECHECK, UNANSWERED = timedelta(minutes=5), timedelta(minutes=15)

READ = {
    "apis:read",
    "policies:read",
    "events:read",
    "credentials:read",
    "alerts:read",
    "rules:read",
    "scans:read",
    "predictions:read",
    "incidents:read",
}
ANALYSE = READ | {"alerts:write", "incidents:write"}
ROLE_PERMISSIONS: dict[str, set[str]] = {
    "security_analyst": ANALYSE,
    "security_admin": ANALYSE
    | {
        "apis:write",
        "policies:write",
        "policies:approve",
        "policies:override",
        "rules:write",
        "scans:write",
        "credentials:write",
        "audit:read",
        "tokens:revoke",
        "members:read",
        "members:write",
        "responses:approve",
    },
    # Runs the platform, not a tenant. It has no access to tenant data.
    "super_admin": {
        "tenants:read",
        "tenants:write",
        "platform-events:read",
        "gateways:read",
        "scanning:write",
        "upstreams:read",
        "upstreams:write",
        "platform-members:read",
        "platform-members:write",
        "models:read",
        "models:write",
        "models:approve",
    },
}


@dataclass(frozen=True)
class Operator:
    subject: str
    email: str
    role: str
    permissions: frozenset[str]
    tenant: UUID | None
    auth_time: datetime
    csrf: str
    session: str  # hash of the session ID
    member: UUID

    @property
    def tenant_id(self) -> UUID:
        if self.tenant is None:
            raise HTTPException(403, "This account belongs to no tenant")
        return self.tenant


def session_hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


async def recheck(c, row) -> str:
    """Ask the provider again when it is time to. Return what to do with the session."""
    now = datetime.now(UTC)
    if now - row["refreshed_at"] < RECHECK:
        return "keep"
    # Refresh tokens work once, so only one request may do this.
    locked = select(sessions).where(sessions.c.id_hash == row["id_hash"]).with_for_update()
    current = (await c.execute(locked)).mappings().first()
    if not current:
        return "end"
    if now - current["refreshed_at"] < RECHECK:
        return "keep"
    try:
        token = await oidc.refresh(oidc.unseal(current["refresh_token"]))
    except oidc.Refused:
        return "end"
    except oidc.Unavailable:
        return "keep" if now - current["refreshed_at"] < UNANSWERED else "unknown"
    change = update(sessions).where(sessions.c.id_hash == row["id_hash"])
    await c.execute(change.values(refresh_token=oidc.seal(token), refreshed_at=now))
    return "keep"


async def current_operator(request: Request) -> Operator:
    denied = HTTPException(401, "Not authenticated")
    value = request.cookies.get(COOKIE)
    if not value:
        raise denied
    now = datetime.now(UTC)
    who = (members.c.subject, members.c.email, members.c.role, members.c.tenant_id)
    query = (
        select(sessions, *who, tenants.c.status)
        .join(members, members.c.id == sessions.c.member_id)
        .outerjoin(tenants, tenants.c.id == members.c.tenant_id)
        .where(sessions.c.id_hash == session_hash(value))
    )
    async with platform_tx() as c:
        row = (await c.execute(query)).mappings().first()
        if not row:
            raise denied
        this = sessions.c.id_hash == row["id_hash"]
        if now - row["last_seen"] > IDLE or now - row["created_at"] > ABSOLUTE:
            verdict = "end"
        else:
            verdict = await recheck(c, row)
        if verdict == "end":
            await c.execute(delete(sessions).where(this))
        elif now - row["last_seen"] > timedelta(minutes=1):
            await c.execute(update(sessions).where(this).values(last_seen=now))
    # Raised only now, so that the deletion above is not undone.
    if verdict == "end":
        raise denied
    if verdict == "unknown":
        raise HTTPException(503, "The login could not be confirmed")
    if row["status"] == "suspended":
        raise HTTPException(403, "This tenant is suspended")
    if request.method not in ("GET", "HEAD"):
        # The browser sends the cookie on its own, but not this header.
        sent = request.headers.get("x-csrf-token", "")
        origin = request.headers.get("origin", settings.public_url)
        if origin != settings.public_url or not hmac.compare_digest(sent.encode(), row["csrf"].encode()):
            raise HTTPException(403, "CSRF check failed")
    return Operator(
        subject=row["subject"], email=row["email"], role=row["role"], tenant=row["tenant_id"],
        permissions=frozenset(ROLE_PERMISSIONS[row["role"]]), auth_time=row["auth_time"],
        csrf=row["csrf"], session=row["id_hash"], member=row["member_id"],
    )  # fmt: skip


def require(permission: str | None, recent: bool = False):
    """Depend on a permission; None means any operator. `recent` demands that the
    operator entered password and code within the last ten minutes."""

    async def check(operator: Annotated[Operator, Depends(current_operator)]) -> Operator:
        if permission and permission not in operator.permissions:
            raise HTTPException(403, "Not permitted")
        if recent and datetime.now(UTC) - operator.auth_time > RECENT:
            raise HTTPException(401, "Log in again to confirm", {"WWW-Authenticate": "StepUp"})
        return operator

    check.permission = permission
    check.recent = recent
    return check


async def audit(
    c, operator: Operator, action: str, target_type: str, target_id, tenant=None, **detail
) -> None:
    """Record an administrative change in the same transaction as the change."""
    await c.execute(
        insert(audit_logs).values(
            tenant_id=tenant or operator.tenant, actor=operator.subject, action=action,
            target_type=target_type, target_id=str(target_id), detail=detail,
        )
    )  # fmt: skip
