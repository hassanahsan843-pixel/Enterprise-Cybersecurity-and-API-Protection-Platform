"""Login through the identity provider. Tokens never reach the browser."""

import logging
import secrets
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from sqlalchemy import delete, insert, select, update

from app import oidc
from app.db import platform_tx
from app.security import ABSOLUTE, COOKIE, SECURE, Operator, require, session_hash
from app.tables import audit_logs, members, sessions

log = logging.getLogger("aegis.auth")
router = APIRouter(prefix="/auth", tags=["auth"])
LOGIN_COOKIE = "__Host-aegis-login" if SECURE else "aegis_login"
COOKIE_OPTIONS = {"httponly": True, "samesite": "lax", "secure": SECURE, "path": "/"}


@router.get("/login")
async def login():
    """Start a login. Also used to confirm a sensitive action with a new login."""
    address, cookie = oidc.begin()
    reply = RedirectResponse(address, 303)
    reply.set_cookie(LOGIN_COOKIE, cookie, max_age=600, **COOKIE_OPTIONS)
    return reply


async def member_for(c, claims: dict):
    """Find the member for a verified identity. A first login claims the invitation."""
    known = await c.execute(select(members).where(members.c.subject == claims["sub"]))
    if row := known.mappings().first():
        return row
    invited = (members.c.email == claims["email"].lower()) & members.c.subject.is_(None)
    claim = update(members).where(invited).values(subject=claims["sub"]).returning(members)
    return (await c.execute(claim)).mappings().first()


@router.get("/callback")
async def callback(request: Request, state: str = "", code: str = "", error: str = ""):
    try:
        if error or not code:
            raise oidc.Refused(error[:64] or "no code")
        claims, refresh_token = await oidc.finish(code, state, request.cookies.get(LOGIN_COOKIE, ""))
    except oidc.Unavailable:
        raise HTTPException(503, "The identity provider is not available") from None
    except oidc.Refused as e:
        log.warning("login refused: %r", str(e))
        again = isinstance(e, oidc.NoSecondFactor)
        detail = "Log in again with your one-time code" if again else "Login failed"
        raise HTTPException(401, detail) from None

    value = secrets.token_urlsafe(32)
    async with platform_tx() as c:
        member = await member_for(c, claims)
        if member:
            old = session_hash(request.cookies.get(COOKIE, ""))
            await c.execute(delete(sessions).where(sessions.c.id_hash == old))
            await c.execute(insert(sessions).values(
                id_hash=session_hash(value), member_id=member["id"], idp_session=claims["sid"],
                csrf=secrets.token_urlsafe(32), refresh_token=oidc.seal(refresh_token),
                auth_time=datetime.fromtimestamp(claims["auth_time"], UTC),
            ))  # fmt: skip
            await c.execute(insert(audit_logs).values(
                tenant_id=member["tenant_id"], actor=claims["sub"], action="auth.login",
                target_type="operator", target_id=claims["sub"], detail={"methods": claims["amr"]},
            ))  # fmt: skip
    if not member:
        raise HTTPException(403, "This account has no access to the platform")
    reply = RedirectResponse("/", 303)  # the dashboard
    reply.delete_cookie(LOGIN_COOKIE, **COOKIE_OPTIONS)
    reply.set_cookie(COOKIE, value, max_age=int(ABSOLUTE.total_seconds()), **COOKIE_OPTIONS)
    return reply


@router.get("/me")
async def me(op: Annotated[Operator, Depends(require(None))]):
    """Who is logged in. `csrf_token` must accompany every change."""
    return {
        "subject": op.subject,
        "email": op.email,
        "role": op.role,
        "permissions": sorted(op.permissions),
        "tenant_id": op.tenant,
        "auth_time": op.auth_time,
        "csrf_token": op.csrf,
    }


@router.post("/logout", status_code=204)
async def logout(op: Annotated[Operator, Depends(require(None))]):
    async with platform_tx() as c:
        gone = delete(sessions).where(sessions.c.id_hash == op.session).returning(sessions.c.refresh_token)
        token = (await c.execute(gone)).scalar()
    try:
        if token:
            await oidc.post("logout", {"refresh_token": oidc.unseal(token)})
    except (oidc.Refused, oidc.Unavailable):
        log.warning("the provider did not confirm a logout; the local session is gone")
    reply = Response(status_code=204)
    reply.delete_cookie(COOKIE, **COOKIE_OPTIONS)
    return reply


@router.post("/backchannel-logout", include_in_schema=False)
async def backchannel_logout(logout_token: Annotated[str, Form(max_length=8192)]):
    """The provider reports that a login ended. Authenticated by its signature."""
    try:
        session = await oidc.logged_out_session(logout_token)
    except (oidc.Refused, oidc.Unavailable):
        raise HTTPException(400, "Invalid logout token") from None
    async with platform_tx() as c:
        await c.execute(delete(sessions).where(sessions.c.idp_session == session))
    return Response()
