"""Database access. `tenant_tx` is the only way to reach tenant data (ADR 0002)."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncConnection, create_async_engine

from app import tls
from app.config import settings

# TLS to the database, checking its certificate and name; no plaintext fallback.
_app = create_async_engine(
    settings.app_url, pool_size=10, max_overflow=5, pool_pre_ping=True, connect_args={"ssl": tls.context()}
)
_platform = create_async_engine(
    settings.platform_url,
    pool_size=10,
    max_overflow=5,
    pool_pre_ping=True,
    connect_args={"ssl": tls.context()},
)


@asynccontextmanager
async def tenant_tx(tenant_id: UUID) -> AsyncIterator[AsyncConnection]:
    async with _app.begin() as c:
        # `true` limits the setting to this transaction.
        await c.execute(select(func.set_config("app.tenant_id", str(tenant_id), True)))
        yield c


@asynccontextmanager
async def platform_tx() -> AsyncIterator[AsyncConnection]:
    """Cross-tenant work: tenant administration and bundles only."""
    async with _platform.begin() as c:
        yield c


async def dispose() -> None:
    await _app.dispose()
    await _platform.dispose()
