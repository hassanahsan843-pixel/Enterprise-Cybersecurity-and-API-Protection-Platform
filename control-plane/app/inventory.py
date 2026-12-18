"""Compares what is documented with what exists and what is used.

Unknown paths come from refused requests. The client keeps getting 404; only a
separate worker asks the backend whether there is something (ADR 0013).
"""

import asyncio
import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Header, HTTPException
from sqlalchemy import func, insert, select, update
from sqlalchemy.dialects.postgresql import insert as upsert
from sqlalchemy.exc import DBAPIError

from app import issues, posture
from app.db import platform_tx, tenant_tx
from app.in_force import IN_FORCE
from app.models import ScanResult
from app.scanning import only_scanner, switched_on
from app.tables import (
    alerts,
    apis,
    endpoints,
    events,
    observed,
    rule_settings,
    snapshots,
    specifications,
    tenants,
    upstreams,
)

log = logging.getLogger("aegis")
router = APIRouter()
MAX_CANDIDATES = 500  # per API, because attackers can invent paths without end
WINDOW = 30  # days without use after which an endpoint counts as unused
# Only plain paths. Anything else is an attack or a typing error.
PLAIN = re.compile(r"(/[A-Za-z0-9_~][A-Za-z0-9._~-]*){1,20}")
VARIABLE = re.compile(
    r"\d+|[0-9a-f]{16,}|[0-9a-f]{8}-[0-9a-f-]{27}|(?!v\d+$)[a-z]{1,20}[-_]?\d+", re.IGNORECASE
)


def template(path: str) -> str | None:
    """`/users/123` becomes `/users/{id}`, so that objects do not count as endpoints."""
    if len(path) > 200 or not PLAIN.fullmatch(path):
        return None
    return "/".join("{id}" if VARIABLE.fullmatch(part) else part for part in path.split("/"))


def shape(path: str) -> str:
    return re.sub(r"\{[^}]+\}", "{}", path)


async def collect(tenant_id) -> None:
    """Turn refused requests into candidates, for APIs with discovery switched on."""
    async with tenant_tx(tenant_id) as c:
        active = (
            (await c.execute(select(apis.c.id).where(apis.c.discovery_until > func.now()))).scalars().all()
        )
        if not active:
            return
        refused = (
            select(
                events.c.path, func.count(), func.min(events.c.occurred_at), func.max(events.c.occurred_at)
            )
            .where(events.c.event_type == "UNKNOWN_ENDPOINT")
            .where(events.c.occurred_at > func.now() - timedelta(days=1))
            .group_by(events.c.path)
            .order_by(func.count().desc())
            .limit(2000)
        )
        merged: dict[str, list] = {}
        for path, count, first, last in await c.execute(refused):
            if not (name := template(path)):
                continue
            if known := merged.get(name):
                known[1:] = known[1] + count, min(known[2], first), max(known[3], last)
            else:
                merged[name] = [path, count, first, last]
        for api in active:
            have = set(
                (await c.execute(select(observed.c.template).where(observed.c.api_id == api))).scalars()
            )
            room = MAX_CANDIDATES - len(have)
            for name, (path, count, first, last) in merged.items():
                if name not in have:
                    if room <= 0:
                        continue
                    room -= 1
                row = upsert(observed).values(
                    tenant_id=tenant_id, api_id=api, template=name, sample_path=path, requests=count,
                    first_seen=first, last_seen=last,
                )  # fmt: skip
                newer = {"requests": func.greatest(observed.c.requests, count), "last_seen": last}
                await c.execute(
                    row.on_conflict_do_update(index_elements=["tenant_id", "api_id", "template"], set_=newer)
                )


async def drift(c, api_id) -> dict:
    """Documented endpoints with their use, and undocumented ones that exist."""
    used = (
        select(
            events.c.http_method,
            events.c.route,
            func.count().label("requests"),
            func.max(events.c.occurred_at).label("last_used"),
        )
        .where(events.c.api_id == api_id, events.c.action == "ALLOWED", events.c.status_code < 500)
        .where(events.c.occurred_at > func.now() - timedelta(days=WINDOW))
        .group_by(events.c.http_method, events.c.route)
    )
    use = {(u["http_method"], u["route"]): u for u in (await c.execute(used)).mappings()}
    created = (await c.execute(select(apis.c.created_at).where(apis.c.id == api_id))).scalar_one()
    old_enough = created < datetime.now(UTC) - timedelta(days=WINDOW)
    listed = (
        select(endpoints).where(endpoints.c.api_id == api_id).order_by(endpoints.c.path, endpoints.c.method)
    )
    documented = []
    for e in (await c.execute(listed)).mappings():
        u = use.get((e["method"], e["path"]))
        if u:
            state = "deprecated_in_use" if e["deprecated"] else "in_use"
        else:
            state = "unused" if old_enough else "not_seen_yet"
        documented.append({
            **{k: e[k] for k in ("method", "path", "route_class", "deprecated")}, "state": state,
            "requests": u["requests"] if u else 0, "last_used": u["last_used"] if u else None,
        })  # fmt: skip
    exists = select(observed).where(observed.c.api_id == api_id, observed.c.state == "exists")
    shadows = (await c.execute(exists.order_by(observed.c.template))).mappings().all()
    return {"documented": documented, "undocumented": [dict(s) for s in shadows]}


async def document(c, api_id) -> dict | None:
    latest = select(specifications.c.document).where(specifications.c.api_id == api_id)
    return (await c.execute(latest.order_by(specifications.c.version.desc()).limit(1))).scalar()


async def assess(c, api_id, found_issues: list[dict] | None = None) -> dict:
    doc = await document(c, api_id)
    if not doc:
        reason = {
            "reason": "no specification",
            "points": 100,
            "where": [],
            "count": 1,
            "remedy": "Import one",
        }
        return {"score": 0, "deductions": [reason]}
    found = await drift(c, api_id)
    policies = [p["definition"] for p in (await c.execute(IN_FORCE)).mappings()]
    if found_issues is None:
        found_issues = await issues.of_api(c, api_id)
    # Accepting a risk does not make it smaller, so it still counts.
    proven = [i for i in found_issues if i["confirmed"] and i["status"] in ("open", "accepted")]
    serious = [i for i in proven if i["severity"] in ("CRITICAL", "HIGH") and i["owasp"] != "API9"]
    return posture.score(doc, found["documented"], policies, found["undocumented"], serious)


async def snapshot(tenant_id) -> None:
    """Keep one score per API and day."""
    async with tenant_tx(tenant_id) as c:
        for api in (await c.execute(select(apis.c.id))).scalars().all():
            result = await assess(c, api)
            row = upsert(snapshots).values(tenant_id=tenant_id, api_id=api, **result)
            await c.execute(
                row.on_conflict_do_update(index_elements=["tenant_id", "api_id", "day"], set_=result)
            )


async def run() -> None:
    """Runs beside the API for as long as it lives."""
    next_snapshot = datetime.min.replace(tzinfo=UTC)
    while True:
        try:
            async with platform_tx() as c:
                active = (
                    (await c.execute(select(tenants.c.id).where(tenants.c.status == "active")))
                    .scalars()
                    .all()
                )
            for tenant in active:
                await collect(tenant)
            if datetime.now(UTC) > next_snapshot:
                for tenant in active:
                    await snapshot(tenant)
                next_snapshot = datetime.now(UTC) + timedelta(hours=1)
        except (DBAPIError, OSError, HTTPException):
            log.exception("the inventory was not updated; trying again")
        await asyncio.sleep(5)


@router.post("/internal/v1/scanner/paths", include_in_schema=False)
async def next_paths(authorization: Annotated[str, Header()] = "") -> list[dict]:
    """Paths that the worker should check. It has no access to the database."""
    only_scanner(authorization)
    if not await switched_on():
        return []
    async with platform_tx() as c:
        running = select(apis.c.tenant_id).where(apis.c.discovery_until > func.now()).distinct()
        waiting = (await c.execute(running)).scalars().all()
    work: list[dict] = []
    for tenant in waiting:
        async with tenant_tx(tenant) as c:
            q = (
                select(
                    observed.c.tenant_id,
                    observed.c.id,
                    observed.c.sample_path,
                    upstreams.c.host,
                    upstreams.c.port,
                )
                .join(apis, apis.c.id == observed.c.api_id)
                .join(upstreams, upstreams.c.name == apis.c.upstream)
                .where(observed.c.state == "pending", apis.c.discovery_until > func.now())
                # Unreachable ones wait a minute and go to the end.
                .where(
                    func.coalesce(observed.c.checked_at, func.to_timestamp(0))
                    < func.now() - timedelta(minutes=1)
                )
                .order_by(observed.c.checked_at.nulls_first(), observed.c.id)
                .limit(20)
            )
            work += [dict(r) for r in (await c.execute(q)).mappings()]
    return work


@router.post("/internal/v1/scanner/results", include_in_schema=False, status_code=204)
async def result(body: ScanResult, authorization: Annotated[str, Header()] = "") -> None:
    only_scanner(authorization)
    async with tenant_tx(body.tenant_id) as c:
        pending = observed.c.id == body.id, observed.c.state == "pending"
        row = (await c.execute(select(observed).where(*pending).with_for_update())).mappings().first()
        if not row:
            raise HTTPException(404)
        change = {"checked_at": func.now()}
        if body.state != "unreachable":
            change["state"] = body.state
        if body.state == "exists":
            # Several APIs can share a backend, so any of their specifications counts.
            upstream = select(apis.c.upstream).where(apis.c.id == row["api_id"]).scalar_subquery()
            siblings = select(apis.c.id).where(apis.c.upstream == upstream)
            listed = select(endpoints.c.method, endpoints.c.path).where(endpoints.c.api_id.in_(siblings))
            known = {m for m, p in await c.execute(listed) if shape(p) == shape(row["template"])}
            change["methods"] = sorted(set(body.allow) - known - {"OPTIONS", "HEAD"})
            if known and not change["methods"]:
                change["state"] = "absent"  # only the documented methods exist
        await c.execute(update(observed).where(*pending).values(**change))
        if change.get("state") == "exists":
            await _alert(c, row, change["methods"])


async def _alert(c, row, methods: list[str]) -> None:
    rule = rule_settings.c
    if (await c.execute(select(rule.enabled).where(rule.rule == "shadow_endpoint"))).scalar() is False:
        return
    name = f"{', '.join(methods) or 'ANY'} {row['template']}"
    await c.execute(insert(alerts).values(
        tenant_id=row["tenant_id"], rule="shadow_endpoint", rule_version=1, severity="MEDIUM", confidence=80,
        title="Backend has an endpoint that no specification mentions", entity_kind="endpoint", entity_id=name,
        event_count=row["requests"], first_seen=row["first_seen"], last_seen=row["last_seen"],
        routes=[row["template"]], sample_events=[], evidence={"asked_for": row["sample_path"]},
    ))  # fmt: skip
