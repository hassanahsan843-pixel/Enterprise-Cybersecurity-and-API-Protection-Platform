import asyncio
import logging
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.exc import DBAPIError, IntegrityError

from app import bundle
from app.api import apis, credentials, events, policies, revocations, tenants
from app.db import dispose, platform_tx
from app.security import Operator, require

log = logging.getLogger("aegis")


async def keep_partitions() -> None:
    while True:
        try:
            await bundle.ensure_partitions()
            await asyncio.sleep(3600)
        except (DBAPIError, OSError):
            log.exception("could not create event partitions; retrying")
            await asyncio.sleep(10)


@asynccontextmanager
async def lifespan(_: FastAPI):
    task = asyncio.create_task(keep_partitions())
    yield
    task.cancel()
    await dispose()


app = FastAPI(title="Aegis control plane", version="0.1.0", lifespan=lifespan)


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


@v1.get("/auth/me", tags=["auth"])
async def me(op: Annotated[Operator, Depends(require(None))]):
    return {
        "subject": op.subject,
        "roles": sorted(op.roles),
        "permissions": sorted(op.permissions),
        "tenant_id": op.tenant,
    }


for module in (apis, credentials, events, policies, revocations, tenants):
    v1.include_router(module.router)
app.include_router(v1)
app.include_router(bundle.router)
