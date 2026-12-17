"""Experiment S3: does tenant context stay isolated across pooled connections?

Tests named `trap` demonstrate a way isolation breaks, so the platform can
avoid it. They pass when the trap is real.
"""

import asyncio
import random
from contextlib import asynccontextmanager
from uuid import UUID

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import create_async_engine

URL = "postgresql+asyncpg://app:local-experiment-only@postgres:5432/postgres"


def tenant(n: int) -> str:
    return str(UUID(int=n))


@pytest.fixture
async def engine():
    # A small pool forces heavy connection reuse between tenants.
    e = create_async_engine(URL, pool_size=4, max_overflow=0, pool_timeout=60)
    yield e
    await e.dispose()


@asynccontextmanager
async def tenant_tx(engine, tenant_id):
    """The only approved way to reach the database."""
    async with engine.begin() as c:
        await c.execute(text("SELECT set_config('app.tenant_id', :t, true)"), {"t": tenant_id})
        yield c


async def visible(c, relation="events"):
    return {str(r[0]) for r in await c.execute(text(f"SELECT DISTINCT tenant_id FROM {relation}"))}


async def test_concurrent_tenants_never_mix(engine):
    async def one(i):
        me = tenant(i % 20 + 1)
        try:
            async with tenant_tx(engine, me) as c:
                assert await visible(c) == {me}
                await asyncio.sleep(random.random() / 200)
                assert await visible(c) == {me}
                if i % 5 == 0:
                    raise RuntimeError("simulated crash inside a request")
        except RuntimeError:
            pass
        if i % 3 == 0:  # a caller that forgot the tenant, on a reused connection
            async with engine.begin() as c:
                assert await visible(c) == set()

    await asyncio.gather(*(one(i) for i in range(3000)))


async def test_cancelled_requests_do_not_leak(engine):
    async def slow(i):
        async with tenant_tx(engine, tenant(i % 20 + 1)) as c:
            await c.execute(text("SELECT pg_sleep(5)"))

    tasks = [asyncio.create_task(slow(i)) for i in range(4)]
    await asyncio.sleep(0.3)
    for t in tasks:
        t.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)

    async def check():
        async with engine.begin() as c:
            assert await visible(c) == set()

    await asyncio.gather(*(check() for _ in range(20)))


async def test_cannot_write_or_move_rows_to_another_tenant(engine):
    with pytest.raises(DBAPIError, match="row-level security"):
        async with tenant_tx(engine, tenant(1)) as c:
            await c.execute(text("INSERT INTO events(tenant_id, note) VALUES (:t, 'x')"), {"t": tenant(2)})
    with pytest.raises(DBAPIError, match="row-level security"):
        async with tenant_tx(engine, tenant(1)) as c:
            await c.execute(text("UPDATE events SET tenant_id = :t"), {"t": tenant(2)})
    async with tenant_tx(engine, tenant(1)) as c:
        r = await c.execute(text("DELETE FROM events WHERE tenant_id = :t"), {"t": tenant(2)})
        assert r.rowcount == 0


async def test_partitions_are_not_directly_readable(engine):
    with pytest.raises(DBAPIError, match="permission denied"):
        async with tenant_tx(engine, tenant(1)) as c:
            await visible(c, "events_2026_12")


async def test_invoker_view_is_isolated(engine):
    async with tenant_tx(engine, tenant(1)) as c:
        assert await visible(c, "v_safe") == {tenant(1)}


async def test_trap_session_level_set_leaks_through_the_pool(engine):
    async with engine.begin() as c:
        await c.execute(text("SELECT set_config('app.tenant_id', :t, false)"), {"t": tenant(7)})
    async with engine.begin() as c:  # a different request, no tenant set
        assert await visible(c) == {tenant(7)}


async def test_trap_default_view_ignores_rls(engine):
    async with tenant_tx(engine, tenant(1)) as c:
        assert len(await visible(c, "v_unsafe")) == 20


async def test_trap_granted_partition_ignores_rls(engine):
    async with tenant_tx(engine, tenant(1)) as c:
        assert await visible(c, "exposed") == {tenant(1)}
        assert len(await visible(c, "exposed_p")) == 20
