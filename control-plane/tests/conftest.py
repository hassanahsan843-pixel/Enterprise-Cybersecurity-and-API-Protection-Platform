import os
import subprocess
import time
from uuid import uuid4

import httpx
import jwt
import pytest
from app import security
from app.config import settings
from app.main import app
from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import NullPool
from sqlalchemy.ext.asyncio import create_async_engine

# P-256 is the curve ES256 requires.
# nosemgrep: python.cryptography.security.insufficient-ec-key-size.insufficient-ec-key-size
KEY = ec.generate_private_key(ec.SECP256R1())
SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "t", "version": "1"},
    "paths": {
        "/items/{item_id}": {
            "parameters": [{"name": "item_id", "in": "path", "required": True, "schema": {"type": "string"}}],
            "get": {"responses": {"200": {"description": "ok"}}},
        }
    },
}
ALLOW = {
    "type": "authorization",
    "match": {"path": "/items/{item_id}", "methods": ["GET"]},
    "roles": ["customer"],
    "bind": [{"param": "item_id", "claim": "items"}],
}


@pytest.fixture(scope="session", autouse=True)
def schema():
    subprocess.run(["alembic", "-c", "/database/alembic.ini", "upgrade", "head"], check=True, timeout=60)


@pytest.fixture(scope="session", autouse=True)
def signing_key():
    public = jwt.algorithms.ECAlgorithm.to_jwk(KEY.public_key(), as_dict=True)
    security.keys._keys = {"1": jwt.PyJWK({**public, "kid": "1", "alg": "ES256"})}
    security.keys._fetched = float("inf")


def token(roles, tenant=None, *, key=KEY, header=None, **claims) -> str:
    payload = {
        "iss": settings.issuer, "aud": settings.audience, "sub": "operator", "exp": time.time() + 300,
        "roles": roles, **({"tenant_id": str(tenant)} if tenant else {}), **claims,
    }  # fmt: skip
    return jwt.encode(payload, key, "ES256", headers={"kid": "1", "typ": "at+jwt", **(header or {})})


def client(bearer: str | None = None) -> httpx.AsyncClient:
    headers = {"Authorization": f"Bearer {bearer}"} if bearer else {}
    return httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://test", headers=headers)


def as_role(role: str, tenant=None, **claims) -> httpx.AsyncClient:
    return client(token([role], tenant, **claims))


async def new_tenant() -> str:
    slug = f"t-{uuid4().hex[:12]}"
    issuer = {"issuer": f"https://{slug}.test", "audience": "api", "jwks_url": f"https://{slug}.test/jwks"}
    body = {"slug": slug, "name": slug, "hosts": [f"{slug}.test"], "issuers": [issuer]}
    async with as_role("super_admin") as c:
        reply = await c.post("/api/v1/tenants", json=body)
    assert reply.status_code == 201, reply.text
    return reply.json()["id"]


@pytest.fixture
async def tenant() -> str:
    return await new_tenant()


@pytest.fixture
async def admin(tenant):
    async with as_role("security_admin", tenant) as c:
        yield c


@pytest.fixture
async def reviewer(tenant):
    """A second administrator of the same tenant."""
    async with as_role("security_admin", tenant, sub="reviewer") as c:
        yield c


@pytest.fixture
async def ingest():
    engine = create_async_engine(os.environ["TEST_INGEST_URL"], poolclass=NullPool)
    yield engine
    await engine.dispose()
