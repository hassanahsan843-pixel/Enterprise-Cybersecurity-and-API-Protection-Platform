import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI, Request
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.exc import DBAPIError, IntegrityError, InterfaceError, OperationalError

from app import bundle, dashboard, inventory, scan_jobs
from app.api import (
    alerts,
    apis,
    auth,
    credentials,
    events,
    incidents,
    issues,
    members,
    ml,
    policies,
    revocations,
    rules,
    scans,
    search,
    tenants,
    traffic,
    upstreams,
)
from app.db import dispose, platform_tx
from app.security import SECURE

log = logging.getLogger("aegis")


async def keep_partitions() -> None:
    while True:
        try:
            await bundle.ensure_partitions()
            await members.bootstrap()
            await asyncio.sleep(3600)
        except (DBAPIError, OSError):
            log.exception("could not prepare the database; retrying")
            await asyncio.sleep(10)


@asynccontextmanager
async def lifespan(_: FastAPI):
    tasks = [asyncio.create_task(keep_partitions()), asyncio.create_task(inventory.run())]
    yield
    for task in tasks:
        task.cancel()
    await dispose()


app = FastAPI(title="Aegis control plane", version="0.1.0", lifespan=lifespan)


@app.middleware("http")
async def headers(request: Request, call_next):
    reply = await call_next(request)
    reply.headers.setdefault("Cache-Control", "no-store")
    reply.headers["X-Content-Type-Options"] = "nosniff"
    reply.headers["X-Frame-Options"] = "DENY"
    reply.headers["Referrer-Policy"] = "no-referrer"  # login addresses carry codes
    if SECURE:
        # Browsers come back over HTTPS only, for a year.
        reply.headers["Strict-Transport-Security"] = "max-age=31536000"
    return reply


@app.exception_handler(OperationalError)
@app.exception_handler(InterfaceError)
@app.exception_handler(OSError)
async def unavailable(_: Request, e: Exception):
    # The database or another dependency did not answer: a temporary state, not a fault.
    log.warning("a dependency is unavailable: %s", type(e).__name__)
    return JSONResponse({"detail": "Temporarily unavailable"}, 503, headers={"Retry-After": "5"})


@app.exception_handler(IntegrityError)
async def conflict(_: Request, __: IntegrityError):
    # Database messages can reveal other tenants' values, so say little.
    return JSONResponse({"detail": "Conflicts with an existing record"}, 409)


@app.get("/healthz", include_in_schema=False)
async def healthz():
    return {"status": "ok"}


@app.get("/readyz", include_in_schema=False)
async def readyz():
    async with platform_tx() as c:
        await c.execute(select(1))
    return {"status": "ok"}


v1 = APIRouter(prefix="/api/v1")


for module in (
    alerts,
    apis,
    auth,
    credentials,
    events,
    incidents,
    issues,
    members,
    ml,
    policies,
    revocations,
    rules,
    scans,
    search,
    tenants,
    traffic,
    upstreams,
):
    v1.include_router(module.router)
app.include_router(v1)
app.include_router(bundle.router)
app.include_router(inventory.router)
app.include_router(scan_jobs.router)
dashboard.mount(app)
