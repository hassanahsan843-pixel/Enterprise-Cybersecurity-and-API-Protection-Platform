"""Builds and signs the policy bundle that gateways enforce (ADR 0006)."""

import base64
import hashlib
import hmac
import json
import time
from typing import Annotated

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import APIRouter, Header, HTTPException, Response
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import distinct_on, insert

from app.config import settings
from app.db import platform_tx
from app.tables import (
    apis,
    credentials,
    endpoints,
    gateway_nodes,
    policies,
    revocations,
    specifications,
    tenant_hosts,
    tenant_issuers,
    tenants,
    versions,
)

router = APIRouter()
SIGNING_KEY = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(settings.bundle_signing_key))


def sign(purpose: str, message: str) -> str:
    """The purpose keeps one kind of signature from being used as another."""
    return base64.b64encode(SIGNING_KEY.sign(f"{purpose}\n{message}".encode())).decode()


async def build() -> dict:
    async with platform_tx() as c:
        # One at a time, so an older reading can never get a newer number.
        await c.execute(select(func.pg_advisory_xact_lock(func.hashtext("bundle"))))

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
            recent = (
                select(revocations).where(revocations.c.expires_at > func.now()).order_by(revocations.c.id)
            )
            in_force = (
                select(policies.c.id, policies.c.name, versions.c.definition)
                .join(versions, versions.c.id == policies.c.active_version)
                .where(versions.c.enabled)
                .order_by(policies.c.id)
            )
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
                    for p in (await c.execute(in_force.where(policies.c.tenant_id == t["id"]))).mappings()
                ],
                "revocations": [
                    {"kind": r["kind"], "value": r["value"], "at": int(r["revoked_at"].timestamp())}
                    for r in await rows(recent, t["id"])
                ],
                "credentials": [
                    {"id": str(k["id"]), "key_id": k["key_id"], "secret_hash": k["secret_hash"], "roles": k["roles"],
                     "expires_at": k["expires_at"].isoformat() if k["expires_at"] else None}
                    for k in await rows(live, t["id"])
                ],
            })  # fmt: skip
        version = hashlib.sha256(json.dumps(out, sort_keys=True).encode()).hexdigest()
        seq = (await c.execute(select(func.bundle_seq(version)))).scalar_one()
        return {"seq": seq, "version": version, "tenants": out}


@router.get("/internal/v1/bundle", include_in_schema=False)
async def bundle(
    authorization: Annotated[str, Header()] = "",
    if_none_match: Annotated[str, Header()] = "",
    x_aegis_node: Annotated[str, Header(max_length=64)] = "",
    x_aegis_seq: Annotated[int, Header(ge=0, lt=2**62)] = 0,
) -> Response:
    if not hmac.compare_digest(authorization.encode(), f"Bearer {settings.gateway_token}".encode()):
        raise HTTPException(401)
    content = await build()
    if x_aegis_node:
        await report(x_aegis_node, x_aegis_seq)
    # Signed on every reply, also "not modified". Without it, someone in the
    # middle could keep gateways on an old policy forever.
    fresh = f"{content['seq']}.{int(time.time())}"
    etag = f'"{content["seq"]}"'
    headers = {"ETag": etag, "X-Aegis-Fresh": f"{fresh}.{sign('aegis-fresh-v1', fresh)}"}
    if if_none_match == etag:
        return Response(status_code=304, headers=headers)
    payload = json.dumps(content)
    body = {"payload": payload, "signature": sign("aegis-bundle-v1", payload)}
    return Response(json.dumps(body), media_type="application/json", headers=headers)


async def report(node: str, seq: int) -> None:
    row = insert(gateway_nodes).values(node_id=node, bundle_seq=seq, last_seen=func.now())
    changes = {"bundle_seq": row.excluded.bundle_seq, "last_seen": row.excluded.last_seen}
    async with platform_tx() as c:
        await c.execute(row.on_conflict_do_update(index_elements=["node_id"], set_=changes))


async def ensure_partitions() -> None:
    async with platform_tx() as c:
        await c.execute(select(func.ensure_event_partitions(7)))
