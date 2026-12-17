import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import delete, func, insert, select, update

from app import compatibility, differences, inventory, openapi_import, posture
from app.db import tenant_tx
from app.models import ApiIn, DiscoveryIn
from app.security import Operator, audit, require
from app.tables import apis, endpoints, snapshots, specifications, upstreams

router = APIRouter(prefix="/apis", tags=["apis"])
Reader = Annotated[Operator, Depends(require("apis:read"))]
Writer = Annotated[Operator, Depends(require("apis:write"))]


async def known_upstream(c, body: ApiIn) -> None:
    # The database enforces this too. Here it gets a helpful message.
    if not (await c.execute(select(upstreams.c.name).where(upstreams.c.name == body.upstream))).first():
        raise HTTPException(422, "Unknown upstream. The platform must register it for your tenant first")


async def fetch(c, api_id: UUID):
    row = (await c.execute(select(apis).where(apis.c.id == api_id))).mappings().first()
    if not row:  # the same answer whether it does not exist or is another tenant's
        raise HTTPException(404, "Not found")
    return row


@router.post("", status_code=201)
async def create_api(body: ApiIn, op: Writer):
    async with tenant_tx(op.tenant_id) as c:
        await known_upstream(c, body)
        row = (
            (
                await c.execute(
                    insert(apis).values(tenant_id=op.tenant_id, **body.model_dump()).returning(apis)
                )
            )
            .mappings()
            .one()
        )
        await audit(c, op, "api.create", "api", row["id"], **body.model_dump())
    return row


@router.get("")
async def list_apis(op: Reader):
    async with tenant_tx(op.tenant_id) as c:
        return (await c.execute(select(apis).order_by(apis.c.name))).mappings().all()


@router.get("/{api_id}")
async def get_api(api_id: UUID, op: Reader):
    async with tenant_tx(op.tenant_id) as c:
        return await fetch(c, api_id)


@router.put("/{api_id}")
async def update_api(api_id: UUID, body: ApiIn, op: Writer):
    async with tenant_tx(op.tenant_id) as c:
        await known_upstream(c, body)
        before = await fetch(c, api_id)
        row = (
            await c.execute(update(apis).where(apis.c.id == api_id).values(**body.model_dump(), updated_at=func.now()).returning(apis))
        ).mappings().one()  # fmt: skip
        changed = {k: [before[k], v] for k, v in body.model_dump().items() if before[k] != v}
        await audit(c, op, "api.update", "api", api_id, changed=changed)
    return row


@router.delete("/{api_id}", status_code=204)
async def delete_api(api_id: UUID, op: Writer):
    async with tenant_tx(op.tenant_id) as c:
        row = await fetch(c, api_id)
        await c.execute(delete(apis).where(apis.c.id == api_id))
        await audit(c, op, "api.delete", "api", api_id, name=row["name"])
    return Response(status_code=204)


@router.post("/{api_id}/import-openapi", status_code=201)
async def import_openapi(api_id: UUID, request: Request, op: Writer):
    """Send the document itself as the request body, as JSON or YAML."""
    data = bytearray()
    async for chunk in request.stream():
        data += chunk
        if len(data) > openapi_import.MAX_BYTES:
            raise HTTPException(413, "The document is larger than 2 MB")
    doc, found = openapi_import.parse(bytes(data))
    digest = hashlib.sha256(json.dumps(doc, sort_keys=True).encode()).hexdigest()
    async with tenant_tx(op.tenant_id) as c:
        # Lock the API so two imports cannot take the same version number.
        if not (await c.execute(select(apis.c.id).where(apis.c.id == api_id).with_for_update())).first():
            raise HTTPException(404, "Not found")
        latest = select(func.coalesce(func.max(specifications.c.version), 0) + 1).where(
            specifications.c.api_id == api_id
        )
        version = (await c.execute(latest)).scalar_one()
        ids = {"tenant_id": op.tenant_id, "api_id": api_id}
        await c.execute(
            insert(specifications).values(
                **ids, version=version, sha256=digest, document=doc, created_by=op.subject
            )
        )
        await c.execute(delete(endpoints).where(endpoints.c.api_id == api_id))
        await c.execute(insert(endpoints), [{**ids, **e} for e in found])
        await compatibility.check(c)
        await audit(c, op, "api.import", "api", api_id, version=version, sha256=digest, endpoints=len(found))
    return {"version": version, "sha256": digest, "endpoints": len(found)}


@router.get("/{api_id}/endpoints")
async def list_endpoints(api_id: UUID, op: Reader):
    async with tenant_tx(op.tenant_id) as c:
        await fetch(c, api_id)
        q = (
            select(endpoints)
            .where(endpoints.c.api_id == api_id)
            .order_by(endpoints.c.path, endpoints.c.method)
        )
        return (await c.execute(q)).mappings().all()


@router.put("/{api_id}/discovery")
async def set_discovery(api_id: UUID, body: DiscoveryIn, op: Writer):
    """Check unknown paths against the backend for some days. Clients still get 404."""
    until = datetime.now(UTC) + timedelta(days=body.days) if body.days else None
    async with tenant_tx(op.tenant_id) as c:
        await fetch(c, api_id)
        await c.execute(update(apis).where(apis.c.id == api_id).values(discovery_until=until))
        await audit(c, op, "api.discovery", "api", api_id, days=body.days)
    return {"discovery_until": until}


@router.get("/{api_id}/drift")
async def get_drift(api_id: UUID, op: Reader):
    """Which documented endpoints are used, and which undocumented ones exist."""
    async with tenant_tx(op.tenant_id) as c:
        await fetch(c, api_id)
        return await inventory.drift(c, api_id)


@router.get("/{api_id}/sensitive-data")
async def get_sensitive_data(api_id: UUID, op: Reader):
    """Fields that probably hold sensitive data, judged by their names in the specification."""
    async with tenant_tx(op.tenant_id) as c:
        await fetch(c, api_id)
        doc = await inventory.document(c, api_id)
    return posture.sensitive_fields(doc) if doc else []


@router.get("/{api_id}/posture")
async def get_posture(api_id: UUID, op: Reader):
    """The security score now, what lowers it, and the score of the last 90 days."""
    async with tenant_tx(op.tenant_id) as c:
        await fetch(c, api_id)
        history = select(snapshots.c.day, snapshots.c.score).where(snapshots.c.api_id == api_id)
        days = (await c.execute(history.order_by(snapshots.c.day.desc()).limit(90))).mappings().all()
        return await inventory.assess(c, api_id) | {"history": days}


@router.get("/{api_id}/specifications")
async def list_specifications(api_id: UUID, op: Reader):
    """Every imported version, newest first."""
    s = specifications.c
    async with tenant_tx(op.tenant_id) as c:
        await fetch(c, api_id)
        q = (
            select(s.version, s.sha256, s.created_by, s.created_at)
            .where(s.api_id == api_id)
            .order_by(s.version.desc())
        )
        return (await c.execute(q)).mappings().all()


@router.get("/{api_id}/specifications/{version}/changes")
async def get_changes(api_id: UUID, version: int, op: Reader, since: int | None = None):
    """Operations that differ from version `since`, by default the one before."""
    before = version - 1 if since is None else since
    s = specifications.c
    async with tenant_tx(op.tenant_id) as c:
        await fetch(c, api_id)
        q = select(s.version, s.document).where(s.api_id == api_id, s.version.in_([before, version]))
        docs = {v: doc for v, doc in await c.execute(q)}
    if version not in docs or (before not in docs and before != 0):
        raise HTTPException(404, "No such version")
    return differences.between(docs.get(before), docs[version])
