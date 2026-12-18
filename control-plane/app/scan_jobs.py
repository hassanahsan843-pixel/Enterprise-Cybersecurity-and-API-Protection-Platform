"""Hands scans to the scanner and takes its results. Only the scanner may call this."""

import json
from datetime import timedelta
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Header, HTTPException
from sqlalchemy import func, insert, select, update

from app import inventory, oidc, sensitive
from app.compatibility import covers
from app.db import platform_tx, tenant_tx
from app.in_force import IN_FORCE
from app.models import ScanFinish, ScanProgress
from app.scanning import only_scanner, switched_on
from app.tables import apis, endpoints, findings, scan_targets, scans, tenant_hosts, upstreams

router = APIRouter(prefix="/internal/v1/scanner", include_in_schema=False)
Token = Annotated[str, Header()]
SILENCE = timedelta(minutes=2)  # after which a running scan counts as lost
ACTIVE = ("queued", "running")


def ended(state: str, reason: str | None = None) -> dict:
    """Values for a scan that stops. The test logins go with it."""
    return {"state": state, "reason": reason, "identities": None, "finished_at": func.now()}


async def _access(c, document: dict) -> list[dict]:
    """Who may do what, according to the policies. The scanner checks if that is true."""
    policies = [p["definition"] for p in (await c.execute(IN_FORCE)).mappings()]
    found = []
    for path, item in document["paths"].items():
        for method in sorted(item.keys() & {"get", "post", "put", "patch", "delete"}):
            here = [p for p in policies if "match" in p and covers(p["match"], method.upper(), path)]
            grants = [p for p in here if p["type"] == "authorization"]
            limits = [p["requests"] for p in here if p["type"] == "rate_limit" and p["mode"] == "enforce"]
            binds = [b for g in grants for b in g["bind"]]
            found.append({
                "method": method.upper(), "path": path, "public": any(g["public"] for g in grants),
                "roles": sorted({r for g in grants for r in g["roles"]}),
                "owned": sorted({b.get("param") or b.get("body") for b in binds} - {None}),
                "limit": min(limits, default=None),
            })  # fmt: skip
    return found


async def _claim(tenant) -> dict | None:
    async with tenant_tx(tenant) as c:
        lost = scans.c.state == "running", scans.c.heartbeat_at < func.now() - SILENCE
        await c.execute(update(scans).where(*lost).values(**ended("failed", "SCANNER_LOST")))
        waiting = select(scans).where(scans.c.state == "queued").order_by(scans.c.created_at).limit(1)
        scan = (await c.execute(waiting.with_for_update(skip_locked=True))).mappings().first()
        if not scan:
            return None
        this = scans.c.id == scan["id"]
        try:
            # An hour at most: the logins inside expire anyway.
            identities = json.loads(oidc.unseal(scan["identities"], max_age=3600))
        except oidc.Refused:
            await c.execute(update(scans).where(this).values(**ended("failed", "LOGINS_EXPIRED")))
            return None
        document = await inventory.document(c, scan["api_id"])
        target = (
            select(upstreams.c.host, upstreams.c.port, scan_targets.c.token)
            .join(scan_targets, scan_targets.c.upstream == upstreams.c.name)
            .where(upstreams.c.name == scan["upstream"])
        )
        where = (await c.execute(target)).mappings().first()
        if not where:  # withdrawn while the scan was being requested
            await c.execute(update(scans).where(this).values(**ended("cancelled", "WITHDRAWN")))
            return None
        siblings = select(apis.c.id).where(apis.c.upstream == scan["upstream"])
        documented = select(endpoints.c.path).where(endpoints.c.api_id.in_(siblings)).distinct()
        known = sorted({inventory.shape(p) for p in (await c.execute(documented)).scalars()})
        hidden = (await inventory.drift(c, scan["api_id"]))["undocumented"]
        hosts = select(tenant_hosts.c.host).order_by(tenant_hosts.c.host).limit(1)
        virtual_host = (await c.execute(hosts)).scalar_one()
        access = await _access(c, document)
        await c.execute(update(scans).where(this).values(state="running", heartbeat_at=func.now()))
    return {
        **{k: scan[k] for k in ("id", "tenant_id", "tool", "route", "allow_writes", "max_requests")},
        **where, "virtual_host": virtual_host, "identities": identities, "document": document,
        "access": access, "known": known, "sensitive": sensitive.KINDS,
        "undocumented": [{"path": h["sample_path"], "methods": h["methods"]} for h in hidden],
    }  # fmt: skip


@router.post("/scans")
async def next_scan(authorization: Token = "") -> dict | None:
    only_scanner(authorization)
    if not await switched_on():
        return None
    async with platform_tx() as c:
        waiting = select(scans.c.tenant_id).where(scans.c.state.in_(ACTIVE)).distinct()
        busy = (await c.execute(waiting)).scalars().all()
    for tenant in busy:
        if scan := await _claim(tenant):
            return scan
    return None


@router.post("/scans/{scan_id}/progress")
async def progress(scan_id: UUID, body: ScanProgress, authorization: Token = "") -> dict:
    """The scanner stops unless this says otherwise."""
    only_scanner(authorization)
    allowed = await switched_on()
    async with tenant_tx(body.tenant_id) as c:
        values = {"heartbeat_at": func.now(), "requests": body.requests}
        if not allowed:
            values |= ended("cancelled", "SWITCHED_OFF")
        running = update(scans).where(scans.c.id == scan_id, scans.c.state == "running")
        row = (await c.execute(running.values(**values).returning(scans.c.upstream))).first()
        if body.proven and row:
            target = update(scan_targets).where(scan_targets.c.upstream == row.upstream)
            await c.execute(target.values(proven_at=func.now()))
    return {"continue": bool(row) and allowed}


@router.post("/scans/{scan_id}/finish", status_code=204)
async def finish(scan_id: UUID, body: ScanFinish, authorization: Token = "") -> None:
    only_scanner(authorization)
    async with tenant_tx(body.tenant_id) as c:
        running = update(scans).where(scans.c.id == scan_id, scans.c.state == "running")
        values = ended(body.state, body.reason) | {"requests": body.requests}
        values["coverage"] = [r.model_dump() for r in body.coverage]
        if not (await c.execute(running.values(**values).returning(scans.c.id))).first():
            raise HTTPException(404)  # cancelled in the meantime
        rows = {(f.test, f.method, f.path): f for f in body.findings}
        if rows:
            ids = {"tenant_id": body.tenant_id, "scan_id": scan_id}
            await c.execute(insert(findings), [ids | f.model_dump() for f in rows.values()])
