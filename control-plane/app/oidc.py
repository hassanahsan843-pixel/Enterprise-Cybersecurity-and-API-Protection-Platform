"""Talks to the identity provider. Nothing here decides what anyone may do."""

import asyncio
import base64
import hashlib
import secrets
import time
from urllib.parse import urlencode

import httpx
import jwt
from cryptography.fernet import Fernet, InvalidToken

from app import tls
from app.config import settings

ENDPOINT = "/protocol/openid-connect"
CALLBACK = f"{settings.public_url}/api/v1/auth/callback"
LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"
_box = Fernet(base64.urlsafe_b64encode(hashlib.sha256(settings.session_key.encode()).digest()))


class Refused(Exception):
    """The provider, or a check of what it sent, said no."""


class NoSecondFactor(Refused):
    """Also right after someone set up their one-time code."""


class Unavailable(Exception):
    """The provider did not answer. Nothing is known about the user."""


def seal(value: str) -> str:
    return _box.encrypt(value.encode()).decode()


def unseal(value: str, max_age: int | None = None) -> str:
    try:
        return _box.decrypt(value.encode(), ttl=max_age).decode()
    except InvalidToken:
        raise Refused("sealed value is invalid or expired") from None


class SigningKeys:
    """Caches the provider's keys. Unknown key IDs refresh at most every 5 seconds."""

    def __init__(self) -> None:
        self._keys: dict[str, jwt.PyJWK] = {}
        self._fetched = self._tried = float("-inf")
        self._lock = asyncio.Lock()

    async def get(self, kid: str) -> jwt.PyJWK:
        async with self._lock:
            now = time.monotonic()
            if (kid not in self._keys or now - self._fetched > 300) and now - self._tried > 5:
                self._tried = now
                try:
                    async with httpx.AsyncClient(timeout=3, verify=tls.context()) as client:
                        reply = await client.get(f"{settings.oidc_internal}{ENDPOINT}/certs")
                    found = jwt.PyJWKSet.from_dict(reply.raise_for_status().json()).keys
                    self._keys = {k.key_id: k for k in found if k.key_id}
                    self._fetched = now
                except (httpx.HTTPError, jwt.PyJWTError, ValueError):
                    pass  # known keys keep working
        if not self._keys:
            raise Unavailable
        if kid not in self._keys:
            raise Refused("unknown signing key")
        return self._keys[kid]


keys = SigningKeys()


async def verify(token: str, kind: str) -> dict:
    """Check a token the provider sent to this client. `kind` is its typ."""
    try:
        header = jwt.get_unverified_header(token)
        claims = jwt.decode(
            token,
            await keys.get(str(header.get("kid"))),
            algorithms=["RS256", "ES256"],
            audience=settings.oidc_client,
            issuer=settings.oidc_issuer,
            leeway=30,
            options={"require": ["exp", "iat"]},
        )
    except (jwt.PyJWTError, ValueError, TypeError, AttributeError) as e:
        raise Refused(type(e).__name__) from None
    if kind not in (claims.get("typ"), str(header.get("typ", "")).lower()):
        raise Refused("wrong kind of token")
    return claims


async def post(path: str, data: dict) -> httpx.Response:
    data = {"client_id": settings.oidc_client, "client_secret": settings.oidc_client_secret, **data}
    try:
        async with httpx.AsyncClient(timeout=5, verify=tls.context()) as client:
            reply = await client.post(f"{settings.oidc_internal}{ENDPOINT}/{path}", data=data)
    except httpx.HTTPError:
        raise Unavailable from None
    if reply.status_code >= 500:
        raise Unavailable
    if reply.is_error:
        raise Refused(f"provider answered {reply.status_code}")
    return reply


def begin() -> tuple[str, str]:
    """Return the provider's login address and the value for the login cookie."""
    state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    query = {
        "client_id": settings.oidc_client,
        "response_type": "code",
        "scope": "openid email",
        "redirect_uri": CALLBACK,
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "prompt": "login",
    }
    return f"{settings.oidc_issuer}{ENDPOINT}/auth?{urlencode(query)}", seal(f"{state} {nonce} {verifier}")


async def finish(code: str, state: str, cookie: str) -> tuple[dict, str]:
    """Exchange the code. Return verified identity claims and the refresh token."""
    wanted, nonce, verifier = unseal(cookie, max_age=600).split(" ")
    if not secrets.compare_digest(state.encode(), wanted.encode()):
        raise Refused("state does not match this browser")
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": CALLBACK,
        "code_verifier": verifier,
    }
    tokens = (await post("token", data)).json()
    claims = await verify(tokens["id_token"], "ID")
    if not secrets.compare_digest(str(claims.get("nonce")).encode(), nonce.encode()):
        raise Refused("nonce does not match")
    # The realm already demands both. Checked again, in case it is changed.
    if not {"pwd", "otp"} <= set(claims.get("amr", [])):
        raise NoSecondFactor(f"second factor missing: {claims.get('amr')}")
    if claims.get("email_verified") is not True or not claims.get("email") or not claims.get("sid"):
        raise Refused("email not verified")
    if abs(time.time() - claims.get("auth_time", 0)) > 600:
        raise Refused("not a fresh login")
    return claims, tokens["refresh_token"]


async def refresh(token: str) -> str:
    """Ask whether the login still stands. Fails if the user was disabled."""
    reply = await post("token", {"grant_type": "refresh_token", "refresh_token": token})
    return reply.json()["refresh_token"]


async def logged_out_session(logout_token: str) -> str:
    claims = await verify(logout_token, "logout+jwt")
    if LOGOUT_EVENT not in claims.get("events", {}) or "nonce" in claims or not claims.get("sid"):
        raise Refused("not a logout token")
    return claims["sid"]
