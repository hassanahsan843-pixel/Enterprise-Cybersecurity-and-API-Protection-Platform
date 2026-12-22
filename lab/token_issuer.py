"""LAB ONLY. Signs any token it is asked to, so tests can create every case.

Each realm has its own keys. A `rogue` key is never published, which lets
tests forge tokens that look right but are not.
"""

import time

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, HTTPException
from jwt.algorithms import RSAAlgorithm
from pydantic import BaseModel

BASE = "https://issuer:8000"
REALMS = ("platform", "bank-a", "bank-b")
KEYS = {r: rsa.generate_private_key(public_exponent=65537, key_size=3072) for r in (*REALMS, "rogue")}

app = FastAPI()


class TokenRequest(BaseModel):
    sub: str
    aud: str = "bank-api"
    ttl: int = 300
    typ: str = "at+jwt"
    signing: str = "normal"  # normal | rogue | none | hmac
    claims: dict = {}


def known(realm: str) -> None:
    if realm not in REALMS:
        raise HTTPException(404)


@app.get("/{realm}/.well-known/openid-configuration")
async def discovery(realm: str):
    known(realm)
    return {"issuer": f"{BASE}/{realm}", "jwks_uri": f"{BASE}/{realm}/jwks"}


@app.get("/{realm}/jwks")
async def jwks(realm: str):
    known(realm)
    key = RSAAlgorithm.to_jwk(KEYS[realm].public_key(), as_dict=True)
    return {"keys": [{**key, "kid": f"{realm}-1", "use": "sig", "alg": "RS256"}]}


@app.post("/{realm}/token")
async def token(realm: str, req: TokenRequest):
    known(realm)
    now = int(time.time())
    claims = {
        "iss": f"{BASE}/{realm}",
        "sub": req.sub,
        "aud": req.aud,
        "iat": now,
        "exp": now + req.ttl,
        **req.claims,
    }
    if req.ttl < 0:
        claims["iat"] = now + req.ttl - 300
    key, alg = KEYS[realm], "RS256"
    if req.signing == "rogue":
        key = KEYS["rogue"]
    elif req.signing == "none":
        key, alg = None, "none"
    elif req.signing == "hmac":
        key, alg = "guessable-shared-secret-of-sufficient-length", "HS256"
    return {
        "access_token": jwt.encode(claims, key, algorithm=alg, headers={"kid": f"{realm}-1", "typ": req.typ})
    }
