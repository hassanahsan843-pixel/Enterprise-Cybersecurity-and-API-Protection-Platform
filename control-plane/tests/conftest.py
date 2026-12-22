import os
import subprocess
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from secrets import token_urlsafe
from uuid import UUID, uuid4

import httpx
import jwt
import pytest
from app import db, oidc, security, tls
from app.config import settings
from app.main import app
from app.tables import members, sessions
from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import NullPool, insert, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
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


def pytest_collection_modifyitems(config, items):
    """TEST_PART=1/4 runs a quarter of the suite; dev.py runs all parts, each with its own database.

    Files stay whole, because their tests may share state. The table of routes and
    roles is spread over the parts: its cases are independent, and most of the time.
    """
    part, parts = (int(n) for n in os.environ.get("TEST_PART", "0/1").split("/"))
    files = sorted({i.path.name for i in items})
    keep, skip = [], []
    for n, item in enumerate(items):
        at = n if item.path.name == "test_authorization.py" else files.index(item.path.name)
        (keep if at % parts == part else skip).append(item)
    if skip:
        config.hook.pytest_deselected(items=skip)
        items[:] = keep


@pytest.fixture(scope="session", autouse=True)
def schema():
    subprocess.run(["alembic", "-c", "/database/alembic.ini", "upgrade", "head"], check=True, timeout=60)


@pytest.fixture(scope="session", autouse=True)
def signing_key():
    public = jwt.algorithms.ECAlgorithm.to_jwk(KEY.public_key(), as_dict=True)
    oidc.keys._keys = {"1": jwt.PyJWK({**public, "kid": "1", "alg": "ES256"})}
    oidc.keys._fetched = float("inf")


def client(**options) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url=settings.public_url, **options)


async def log_in(role: str, tenant=None, name="operator", **session) -> tuple[str, str]:
    """Create a member and a session as the login does. Return both cookie and CSRF token."""
    subject, cookie, csrf = f"{name}-{tenant or uuid4().hex}", token_urlsafe(32), token_urlsafe(32)
    values = {
        "tenant_id": UUID(str(tenant)) if tenant else None, "email": f"{role}.{subject}@aegis.test",
        "subject": f"{role}.{subject}", "role": role, "created_by": "test",
    }  # fmt: skip
    async with db.platform_tx() as c:
        await c.execute(pg_insert(members).values(**values).on_conflict_do_nothing())
        member = select(members.c.id).where(members.c.subject == values["subject"])
        await c.execute(insert(sessions).values(**{
            "id_hash": security.session_hash(cookie), "member_id": (await c.execute(member)).scalar_one(),
            "idp_session": token_urlsafe(16), "csrf": csrf, "refresh_token": oidc.seal("refresh"),
            "auth_time": datetime.now(UTC), **session,
        }))  # fmt: skip
    return cookie, csrf


@asynccontextmanager
async def as_role(role: str, tenant=None, name="operator", **session):
    cookie, csrf = await log_in(role, tenant, name, **session)
    async with client(cookies={security.COOKIE: cookie}, headers={"X-CSRF-Token": csrf}) as c:
        yield c


async def new_tenant() -> str:
    slug = f"t-{uuid4().hex[:12]}"
    issuer = {"issuer": f"https://{slug}.test", "audience": "api", "jwks_url": f"https://{slug}.test/jwks"}
    body = {"slug": slug, "name": slug, "hosts": [f"{slug}.test"], "issuers": [issuer]}
    async with as_role("super_admin") as c:
        reply = await c.post("/api/v1/tenants", json=body)
        assert reply.status_code == 201, reply.text
        tenant = reply.json()["id"]
        backend = {"tenant_id": tenant, "name": f"{slug}-backend", "host": "backend.test", "port": 8000}
        assert (await c.post("/api/v1/platform/upstreams", json=backend)).status_code == 201
    return tenant


async def backend(c) -> str:
    """The name of the tenant's backend."""
    return (await c.get("/api/v1/upstreams")).json()[0]["name"]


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
    async with as_role("security_admin", tenant, name="reviewer") as c:
        yield c


@pytest.fixture
async def ingest():
    engine = create_async_engine(
        os.environ["TEST_INGEST_URL"], poolclass=NullPool, connect_args={"ssl": tls.context()}
    )
    yield engine
    await engine.dispose()
