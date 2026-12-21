"""The dashboard's page and its live data: a strict page policy, the API never
answered with the page, counts per tenant, and a stream that ends with the login."""

import asyncio
import json
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from app import bundle, dashboard, db, security
from app.api import traffic
from app.config import settings
from app.tables import events, sessions
from fastapi import HTTPException
from sqlalchemy import delete, insert
from starlette.requests import Request

from tests.conftest import as_role, client, log_in, new_tenant
from tests.test_isolation import event

needs_page = pytest.mark.skipif(not (dashboard.STATIC / "index.html").exists(), reason="dashboard not built")


@needs_page
async def test_the_page_has_a_strict_policy():
    async with client() as c:
        for path in ("/", "/traffic", "/events/deep/link"):
            reply = await c.get(path)
            assert reply.status_code == 200 and reply.headers["content-type"].startswith("text/html")
            policy = reply.headers["content-security-policy"]
            assert "script-src 'self'" in policy and "frame-ancestors 'none'" in policy
            assert "unsafe-inline" not in policy and "unsafe-eval" not in policy
            assert reply.headers["cache-control"] == "no-store"
        # The page carries no inline script for the policy to allow.
        assert (
            "<script>" not in reply.text and '<script type="module" crossorigin src="/assets/' in reply.text
        )
        asset = reply.text.split('src="')[1].split('"')[0]
        built = await c.get(asset)
        assert built.status_code == 200 and "immutable" in built.headers["cache-control"]


async def test_browsers_are_told_to_use_https_only():
    # The tests run with the lab's public address, which is HTTPS.
    assert settings.public_url.startswith("https://") and security.COOKIE.startswith("__Host-")
    async with client() as c:
        for path in ("/healthz", "/api/v1/nothing", "/"):
            assert (await c.get(path)).headers["strict-transport-security"] == "max-age=31536000"


async def test_the_api_is_never_answered_with_the_page():
    async with client() as c:
        for path in ("/api/v1/nothing", "/internal/v1/nothing", "/assets/missing.js", "/api/v2/x"):
            reply = await c.get(path)
            assert reply.status_code == 404 and not reply.headers["content-type"].startswith("text/html"), (
                path
            )


async def stored(ingest, tenant, **change):
    await bundle.ensure_partitions()
    row = event(UUID(tenant), **change)
    async with ingest.begin() as c:
        await c.execute(insert(events), [row])
    return row


async def test_traffic_per_minute_stays_in_its_tenant(ingest, tenant):
    other = await new_tenant()
    await stored(ingest, tenant, action="ALLOWED")
    await stored(ingest, tenant, action="BLOCKED")
    await stored(ingest, other, action="BLOCKED")
    async with as_role("security_analyst", tenant) as c:
        rows = (await c.get("/api/v1/traffic", params={"minutes": 5})).json()["rows"]
    assert sorted((r["action"], r["count"]) for r in rows) == [("ALLOWED", 1), ("BLOCKED", 1)]
    async with as_role("super_admin") as c:
        assert (await c.get("/api/v1/traffic")).status_code == 403


async def test_live_counts_and_sample(ingest, tenant):
    other = await new_tenant()
    hostile = '<img src=x onerror="alert(1)">\n\nevent: end\ndata: {}'
    when = datetime.now(UTC) - timedelta(seconds=1.5)
    for _ in range(4):
        await stored(ingest, tenant, occurred_at=when, action="BLOCKED", path=hostile)
    await stored(ingest, other, occurred_at=when)
    data = await traffic.snapshot(UUID(tenant))
    assert data["per_second"] == {"BLOCKED": 0.4}
    assert len(data["sample"]) == 4 and "path" not in data["sample"][0]
    assert data["p95_latency_ms"] == 0.01
    # Everyone watching a tenant shares one snapshot a second.
    traffic.shared.clear()
    first = await traffic.latest(UUID(tenant))
    assert await traffic.latest(UUID(tenant)) is first
    # Text from events cannot start a message of its own.
    sent = traffic.message("traffic", {"x": hostile})
    assert (
        sent.count("\n\n") == 1
        and sent.endswith("\n\n")
        and json.loads(sent.split("data: ", 1)[1])["x"] == hostile
    )


def request(cookie: str) -> Request:
    """A browser's request for the stream that never disconnects."""

    async def receive():
        await asyncio.sleep(3600)

    header = f"{security.COOKIE}={cookie}".encode()
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/api/v1/stream/traffic",
        "headers": [(b"cookie", header)],
    }
    return Request(scope, receive)


async def test_streams_per_session_are_limited(tenant):
    cookie, _ = await log_in("security_analyst", tenant)
    op = await security.current_operator(request(cookie))
    traffic.open_streams[op.session] = traffic.STREAMS_PER_SESSION
    try:
        with pytest.raises(HTTPException) as refused:
            await traffic.live(request(cookie), op)
        assert refused.value.status_code == 429
    finally:
        traffic.open_streams.clear()


async def test_stream_ends_when_the_login_does(monkeypatch, tenant):
    monkeypatch.setattr(traffic, "RECHECK_S", 0.05)
    monkeypatch.setattr(traffic, "TICK_S", 0.01)
    cookie, _ = await log_in("security_analyst", tenant)
    op = await security.current_operator(request(cookie))
    reply = await traffic.live(request(cookie), op)
    assert reply.media_type == "text/event-stream"
    body = reply.body_iterator
    assert await anext(body) == "retry: 3000\n\n"
    assert (await anext(body)).startswith("event: traffic\n")
    assert traffic.open_streams[op.session] == 1
    async with db.platform_tx() as c:
        await c.execute(delete(sessions).where(sessions.c.id_hash == op.session))
    rest = [m async for m in body]
    assert rest[-1].startswith("event: end\n") and "login no longer valid" in rest[-1]
    assert op.session not in traffic.open_streams


async def test_platform_health_shows_counts_only():
    from app import bundle as bundles

    await bundles.build()  # a bundle exists
    async with as_role("super_admin") as c:
        health = (await c.get("/api/v1/platform/health")).json()
    assert health["database"] == "ok" and isinstance(health["bundle_seq"], int)
    assert set(health["search"]) <= {"status", "documents"}
    assert all(
        set(g)
        == {
            "node_id",
            "bundle_seq",
            "last_seen",
            "current",
            "silent_s",
            "clock_offset_ms",
            "spool_pct",
            "gone",
        }
        for g in health["gateways"]
    )


async def test_clock_drift_is_reported():
    import time

    from app import bundle as bundles

    await bundles.build()
    headers = {"Authorization": f"Bearer {settings.gateway_token}", "X-Aegis-Node": "drifting-gateway"}
    async with client() as c:
        # The gateway's clock is 10 seconds behind.
        headers["X-Aegis-Clock"] = str(int(time.time() * 1000) - 10_000)
        assert (await c.get("/internal/v1/bundle", headers=headers)).status_code == 200
    async with as_role("super_admin") as c:
        health = (await c.get("/api/v1/platform/health")).json()
    node = next(g for g in health["gateways"] if g["node_id"] == "drifting-gateway")
    assert 9_900 <= node["clock_offset_ms"] <= 12_000
    assert health["clock_ok"] is False and abs(health["database_clock_offset_ms"]) < 1000
    async with client() as c:
        headers["X-Aegis-Clock"] = str(int(time.time() * 1000))
        await c.get("/internal/v1/bundle", headers=headers)
        headers["X-Aegis-Clock"] = "-5"  # nonsense is refused, not stored
        assert (await c.get("/internal/v1/bundle", headers=headers)).status_code == 422
    async with as_role("super_admin") as c:
        health = (await c.get("/api/v1/platform/health")).json()
    node = next(g for g in health["gateways"] if g["node_id"] == "drifting-gateway")
    assert abs(node["clock_offset_ms"]) < 1000


async def test_a_filling_event_directory_is_reported():
    from app import bundle as bundles

    await bundles.build()
    headers = {"Authorization": f"Bearer {settings.gateway_token}", "X-Aegis-Node": "filling-gateway"}
    async with client() as c:
        for pct, ok in (("12", True), ("85", False), ("101", None)):
            reply = await c.get("/internal/v1/bundle", headers=headers | {"X-Aegis-Spool": pct})
            if ok is None:
                assert reply.status_code == 422  # not a percentage
                continue
            async with as_role("super_admin") as admin:
                health = (await admin.get("/api/v1/platform/health")).json()
            node = next(g for g in health["gateways"] if g["node_id"] == "filling-gateway")
            assert node["spool_pct"] == int(pct) and health["disk_ok"] is ok
        await c.get("/internal/v1/bundle", headers=headers | {"X-Aegis-Spool": "0"})
