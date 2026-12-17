"""Accepts only requests that the gateway approved (docs/architecture.md).

A valid customer token is not enough: whoever holds one could otherwise call
this API directly and skip every gateway check.
"""

import hashlib
import os
import time

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import HTTPException, Request

KEY = Ed25519PublicKey.from_public_bytes(bytes.fromhex(os.environ["AEGIS_ASSERTION_PUBLIC_KEY"]))
NAME = os.environ["BANK_NAME"]
used: dict[str, float] = {}


async def approved_by_gateway(request: Request) -> None:
    if request.url.path.startswith(("/_lab/", "/.well-known/")):
        return
    try:
        claims = jwt.decode(
            request.headers.get("x-aegis-assertion", ""),
            KEY,
            algorithms=["EdDSA"],
            audience=NAME,
            issuer="aegis-gateway",
            options={"require": ["exp", "jti", "req"]},
        )
    except jwt.PyJWTError:
        raise HTTPException(401) from None
    path = request.scope["raw_path"].decode("latin-1")
    if query := request.scope["query_string"].decode("latin-1"):
        path += f"?{query}"
    if claims["req"] != hashlib.sha256(f"{request.method} {path}".encode("latin-1")).hexdigest():
        raise HTTPException(401)
    # Only the gateway itself may ask who owns something. The approval of a
    # customer's request never carries this purpose.
    asking = request.url.path.startswith("/_aegis/")
    if asking != (claims.get("purpose") == "owner-lookup"):
        raise HTTPException(401)
    now = time.time()
    for old in [k for k, expires in used.items() if expires < now]:
        del used[old]
    if claims["jti"] in used:  # each approval is good for one request
        raise HTTPException(401)
    used[claims["jti"]] = claims["exp"]
