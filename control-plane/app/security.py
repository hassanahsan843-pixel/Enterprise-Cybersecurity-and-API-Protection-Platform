"""Operator authentication and permissions.

Every route declares a permission with `require`. A test fails if one does not.
"""

import asyncio
import time
from dataclasses import dataclass
from typing import Annotated
from uuid import UUID

import httpx
import jwt
from fastapi import Depends, HTTPException, Request
from sqlalchemy import insert

from app.config import settings
from app.tables import audit_logs

READ = {"apis:read", "policies:read", "events:read", "credentials:read"}
ROLE_PERMISSIONS: dict[str, set[str]] = {
    "security_analyst": READ,
    "security_admin": READ
    | {
        "apis:write",
        "policies:write",
        "credentials:write",
        "audit:read",
        "policies:approve",
        "tokens:revoke",
    },
    # Runs the platform, not a tenant. It has no access to tenant data.
    "super_admin": {"tenants:read", "tenants:write", "platform-events:read", "gateways:read"},
}


@dataclass(frozen=True)
class Operator:
    subject: str
    roles: frozenset[str]
    permissions: frozenset[str]
    tenant: UUID | None

    @property
    def tenant_id(self) -> UUID:
        if self.tenant is None:
            raise HTTPException(403, "This account belongs to no tenant")
        return self.tenant


class SigningKeys:
    """Caches the issuer's keys. Unknown key IDs refresh at most every 5 seconds."""

    def __init__(self) -> None:
        self._keys: dict[str, jwt.PyJWK] = {}
        self._fetched = self._tried = float("-inf")
        self._lock = asyncio.Lock()

    async def get(self, kid: str) -> jwt.PyJWK:
        async with self._lock:
            now = time.monotonic()
            stale = kid not in self._keys or now - self._fetched > 300
            if stale and now - self._tried > 5:
                self._tried = now
                try:
                    async with httpx.AsyncClient(timeout=2) as client:
                        reply = (await client.get(settings.jwks_url)).raise_for_status()
                    self._keys = {k.key_id: k for k in jwt.PyJWKSet.from_dict(reply.json()).keys if k.key_id}
                    self._fetched = now
                except (httpx.HTTPError, jwt.PyJWTError, ValueError):
                    pass  # known keys keep working
        if kid not in self._keys:
            raise HTTPException(401 if self._keys else 503, "Not authenticated")
        return self._keys[kid]


keys = SigningKeys()


async def current_operator(request: Request) -> Operator:
    denied = HTTPException(401, "Not authenticated", {"WWW-Authenticate": "Bearer"})
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer":
        raise denied
    try:
        header = jwt.get_unverified_header(token)
        if str(header.get("typ", "")).lower() != "at+jwt":
            raise denied
        claims = jwt.decode(
            token, await keys.get(str(header.get("kid"))), algorithms=["RS256", "PS256", "ES256"],
            audience=settings.audience, issuer=settings.issuer, leeway=30, options={"require": ["exp", "sub"]},
        )  # fmt: skip
        tenant = UUID(claims["tenant_id"]) if claims.get("tenant_id") else None
    except (jwt.PyJWTError, ValueError, TypeError, AttributeError):
        raise denied from None
    roles = frozenset(r for r in claims.get("roles", []) if isinstance(r, str)) & ROLE_PERMISSIONS.keys()
    permissions = frozenset().union(*(ROLE_PERMISSIONS[r] for r in roles))
    return Operator(claims["sub"], roles, permissions, tenant)


def require(permission: str | None):
    """Depend on a permission; None means any authenticated operator."""

    async def check(operator: Annotated[Operator, Depends(current_operator)]) -> Operator:
        if permission and permission not in operator.permissions:
            raise HTTPException(403, "Not permitted")
        return operator

    check.permission = permission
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
