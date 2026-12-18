"""Active tests of a tenant's own backends."""

import json
from secrets import token_hex
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import delete, func, insert, select, update
from sqlalchemy.exc import IntegrityError

from app import catalogue, oidc
from app.api.apis import fetch
from app.db import platform_tx, tenant_tx
from app.models import ScanIn, SwitchIn, TargetIn
from app.scan_jobs import ACTIVE, ended
from app.scanning import switched_on
from app.security import Operator, audit, require
from app.tables import endpoints, findings, scan_targets, scanner_switch, scans, upstreams

router = APIRouter(tags=["scans"])
Reader = Annotated[Operator, Depends(require("scans:read"))]
Writer = Annotated[Operator, Depends(require("scans:write", recent=True))]
# Stopping is always quick: it needs no fresh login.
Stopper = Annotated[Operator, Depends(require("scans:write"))]
Platform = Annotated[Operator, Depends(require("scanning:write"))]
PROOF = "/.well-known/aegis-scan.txt"
VISIBLE = [col for col in scans.c if col.name not in ("identities", "coverage", "tenant_id")]


@router.get("/scan-targets")
async def list_targets(op: Reader):
    async with tenant_tx(op.tenant_id) as c:
        rows = (await c.execute(select(scan_targets).order_by(scan_targets.c.upstream))).mappings().all()
    return [{**r, "proof_path": PROOF} for r in rows]


@router.post("/scan-targets", status_code=201)
async def approve_target(body: TargetIn, op: Writer):
    """Permit tests of a backend. It must then show `token` at `proof_path`,
    which only someone who controls it can arrange. Every scan checks this first."""
    async with tenant_tx(op.tenant_id) as c:
        if not (await c.execute(select(upstreams.c.name).where(upstreams.c.name == body.upstream))).first():
            raise HTTPException(422, "Unknown upstream")
        new = insert(scan_targets).values(
            tenant_id=op.tenant_id, upstream=body.upstream, token=token_hex(16), requested_by=op.subject
        )
        try:
            row = (await c.execute(new.returning(scan_targets))).mappings().one()
        except IntegrityError:
            raise HTTPException(409, "Already permitted") from None
        await audit(c, op, "scan-target.approve", "upstream", body.upstream)
    return {**row, "proof_path": PROOF}


@router.delete("/scan-targets/{name}", status_code=204)
async def withdraw_target(name: str, op: Writer) -> None:
    """Stops this backend's scans. What they found stays."""
    async with tenant_tx(op.tenant_id) as c:
        gone = delete(scan_targets).where(scan_targets.c.upstream == name).returning(scan_targets.c.upstream)
        if not (await c.execute(gone)).first():
            raise HTTPException(404)
        active = update(scans).where(scans.c.upstream == name, scans.c.state.in_(ACTIVE))
        await c.execute(active.values(**ended("cancelled", "WITHDRAWN")))
        await audit(c, op, "scan-target.withdraw", "upstream", name)


@router.post("/scans", status_code=202)
async def start_scan(body: ScanIn, op: Writer):
    """Queue a scan. Logins are kept encrypted until it ends, then deleted. Use
    test accounts: what a test manages to change may stay changed."""
    if not await switched_on():
        raise HTTPException(409, "Scanning is switched off for the whole platform")
    async with tenant_tx(op.tenant_id) as c:
        api = await fetch(c, body.api_id)
        if body.allow_writes and api["environment"] == "production":
            raise HTTPException(422, "Tests that change data are not permitted in production")
        approved = select(scan_targets.c.upstream).where(scan_targets.c.upstream == api["upstream"])
        if not (await c.execute(approved)).first():
            raise HTTPException(409, "This backend is not an approved scan target")
        imported = select(endpoints.c.id).where(endpoints.c.api_id == body.api_id).limit(1)
        if not (await c.execute(imported)).first():
            raise HTTPException(409, "Import a specification first")
        logins = {name: who.model_dump() for name, who in body.identities.items()}
        new = insert(scans).values(
            tenant_id=op.tenant_id,
            upstream=api["upstream"],
            created_by=op.subject,
            identities=oidc.seal(json.dumps(logins)),
            **body.model_dump(exclude={"identities"}),
        )
        try:
            row = (await c.execute(new.returning(scans.c.id, scans.c.state))).mappings().one()
        except IntegrityError:
            raise HTTPException(409, "A scan of this backend is already waiting or running") from None
        about = body.model_dump(mode="json", exclude={"identities"})
        await audit(c, op, "scan.start", "scan", row["id"], **about, identities=sorted(logins))
    return row


@router.get("/scans")
async def list_scans(op: Reader):
    async with tenant_tx(op.tenant_id) as c:
        return (await c.execute(select(*VISIBLE).order_by(scans.c.id.desc()).limit(100))).mappings().all()


async def _findings(c, scan_id: UUID) -> list[dict]:
    rows = (await c.execute(select(findings).where(findings.c.scan_id == scan_id))).mappings()
    found = [catalogue.describe(dict(r)) for r in rows]
    return sorted(
        found,
        key=lambda f: (
            -f["confirmed"],
            catalogue.SEVERITIES.index(f["severity"]),
            -(f["score"] or 0),
            f["path"],
            f["method"],
            f["test"],
        ),
    )


async def _scan(c, scan_id: UUID) -> dict:
    one = select(*VISIBLE, scans.c.coverage).where(scans.c.id == scan_id)
    row = (await c.execute(one)).mappings().first()
    if not row:
        raise HTTPException(404)
    return dict(row)


@router.get("/scans/{scan_id}")
async def get_scan(scan_id: UUID, op: Reader):
    """The findings, and under `coverage` what was tested and what was not."""
    async with tenant_tx(op.tenant_id) as c:
        return await _scan(c, scan_id) | {"findings": await _findings(c, scan_id)}


@router.get("/scans/{scan_id}/comparison")
async def compare(scan_id: UUID, other: UUID, op: Reader):
    """Findings of two scans of one API, such as direct and through the gateway, or by
    our scanner and ZAP. Our guesses are left out; ZAP confirms almost nothing, so its are not."""
    async with tenant_tx(op.tenant_id) as c:
        a, b = await _scan(c, scan_id), await _scan(c, other)
        if a["api_id"] != b["api_id"] or {a["state"], b["state"]} != {"done"}:
            raise HTTPException(409, "Compare two finished scans of the same API")
        first, second = [
            {
                (f["test"], f["method"], f["path"]): f
                for f in await _findings(c, s["id"])
                if f["confirmed"] or s["tool"] == "zap"
            }
            for s in (a, b)
        ]
    return {
        "only_first": [f for k, f in first.items() if k not in second],
        "both": [f for k, f in first.items() if k in second],
        "only_second": [f for k, f in second.items() if k not in first],
    }


@router.post("/scans/{scan_id}/cancel")
async def cancel(scan_id: UUID, op: Stopper):
    """The scanner stops within seconds."""
    async with tenant_tx(op.tenant_id) as c:
        active = update(scans).where(scans.c.id == scan_id, scans.c.state.in_(ACTIVE))
        stopped = active.values(**ended("cancelled", "BY_OPERATOR")).returning(scans.c.id)
        if not (await c.execute(stopped)).first():
            raise HTTPException(409, "Not waiting or running")
        await audit(c, op, "scan.cancel", "scan", scan_id)
    return {"state": "cancelled"}


@router.get("/platform/scanning")
async def get_switch(op: Platform):
    async with platform_tx() as c:
        s = scanner_switch.c
        return (await c.execute(select(s.enabled, s.changed_by, s.changed_at))).mappings().one()


@router.put("/platform/scanning")
async def set_switch(body: SwitchIn, op: Platform):
    """Emergency stop for every tenant, discovery included."""
    async with platform_tx() as c:
        values = {"enabled": body.enabled, "changed_by": op.subject, "changed_at": func.now()}
        await c.execute(update(scanner_switch).values(**values))
        await audit(c, op, "scanning.switch", "platform", "scanner", enabled=body.enabled)
    return body
