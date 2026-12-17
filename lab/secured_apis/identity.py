"""Independent token checks: the backend does not trust the gateway alone."""

import os
from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, Request

ISSUER = os.environ["BANK_ISSUER"]
keys = jwt.PyJWKClient(f"{ISSUER}/jwks")


def verified(request: Request) -> dict:
    token = request.headers.get("authorization", "").removeprefix("Bearer ")
    try:
        key = keys.get_signing_key_from_jwt(token)
        return jwt.decode(
            token,
            key,
            algorithms=["RS256"],
            audience="bank-api",
            issuer=ISSUER,
            options={"require": ["exp", "sub"]},
        )
    except jwt.PyJWTError:
        raise HTTPException(401) from None


Claims = Annotated[dict, Depends(verified)]


def admin(claims: Claims) -> dict:
    if "bank_admin" not in claims.get("roles", []):
        raise HTTPException(403)
    return claims
