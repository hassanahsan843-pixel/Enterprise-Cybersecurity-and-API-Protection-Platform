"""Builds the policy bundle that gateways enforce."""

import hashlib
import hmac
import json
from typing import Annotated

from fastapi import APIRouter, Header, HTTPException, Response
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import distinct_on

from app.config import settings
from app.db import platform_tx
from app.tables import (
    apis,
    credentials,
    endpoints,
    policies,
    specifications,
    tenant_hosts,
    tenant_issuers,
    tenants,
)

router = APIRouter()


async def build() -> dict:
    async with platform_tx() as c:

        async def rows(query, tenant_id) -> list[dict]:
            table = query.get_final_froms()[0]
            return [
                dict(r) for r in (await c.execute(query.where(table.c.tenant_id == tenant_id))).mappings()
            ]

        out = []
        active = select(tenants).where(tenants.c.status == "active").order_by(tenants.c.id)
        for t in (await c.execute(active)).mappings().all():
            hosts = await rows(select(tenant_hosts).order_by(tenant_hosts.c.host), t["id"])
            issuers = await rows(select(tenant_issuers).order_by(tenant_issuers.c.issuer), t["id"])
            latest = (
                select(specifications)
                .ext(distinct_on(specifications.c.api_id))
                .order_by(specifications.c.api_id, specifications.c.version.desc())
            )
            specs = {s["api_id"]: s for s in await rows(latest, t["id"])}
            classes: dict = {}
            for e in await rows(select(endpoints).order_by(endpoints.c.path, endpoints.c.method), t["id"]):
                classes.setdefault(e["api_id"], {})[f"{e['method']} {e['path']}"] = e["route_class"]
            live = select(credentials).where(credentials.c.revoked_at.is_(None)).order_by(credentials.c.id)
            out.append({
                "id": str(t["id"]), "slug": t["slug"], "hosts": [h["host"] for h in hosts],
                "issuers": [{k: i[k] for k in ("issuer", "audience", "jwks_url")} for i in issuers],
                "apis": [
                    {"id": str(a["id"]), "name": a["name"], "upstream": a["upstream"],
                     "document": specs[a["id"]]["document"], "classes": classes.get(a["id"], {})}
                    for a in await rows(select(apis).order_by(apis.c.id), t["id"]) if a["id"] in specs
                ],
                "policies": [
                    {"id": str(p["id"]), "name": p["name"], "definition": p["definition"]}
                    for p in await rows(select(policies).where(policies.c.status == "active").order_by(policies.c.id), t["id"])
                ],
                "credentials": [
                    {"id": str(k["id"]), "key_id": k["key_id"], "secret_hash": k["secret_hash"], "roles": k["roles"],
                     "expires_at": k["expires_at"].isoformat() if k["expires_at"] else None}
                    for k in await rows(live, t["id"])
                ],
            })  # fmt: skip
        return {"tenants": out}


@router.get("/internal/v1/bundle", include_in_schema=False)
async def bundle(
    authorization: Annotated[str, Header()] = "", if_none_match: Annotated[str, Header()] = ""
) -> Response:
    if not hmac.compare_digest(authorization.encode(), f"Bearer {settings.gateway_token}".encode()):
        raise HTTPException(401)
    content = await build()
    content["version"] = hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()[:16]
    etag = f'"{content["version"]}"'
    if if_none_match == etag:
        return Response(status_code=304, headers={"ETag": etag})
    return Response(json.dumps(content), media_type="application/json", headers={"ETag": etag})


async def ensure_partitions() -> None:
    async with platform_tx() as c:
        await c.execute(select(func.ensure_event_partitions(7)))
