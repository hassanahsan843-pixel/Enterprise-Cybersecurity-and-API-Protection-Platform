"""Shows what a draft would have done to recent requests.

The gateway decides, with the code that would enforce the draft. A second
implementation here would sooner or later disagree with it.
"""

import json
from datetime import UTC, datetime, timedelta

import httpx
from fastapi import HTTPException
from sqlalchemy import select

from app import tls
from app.bundle import tenant_entry
from app.config import settings
from app.tables import events, tenants

MAX_REQUESTS = 5000
# These were refused before any policy was looked at, or describe a rule that
# was only watching. Nothing can be learned from them.
SKIPPED = ("AUTHENTICATION_FAILURE", "UNKNOWN_ENDPOINT", "PROTOCOL_VIOLATION", "GATEWAY_ERROR")


async def compare(c, tenant_id, policy_id, version, hours: int) -> dict:
    if version["definition"]["type"] in ("risk", "flow", "egress", "waf"):
        # They depend on more than the recorded request.
        raise HTTPException(422, "Use monitor mode to see what this policy would do")
    tenant = (await c.execute(select(tenants).where(tenants.c.id == tenant_id))).mappings().one()
    current = await tenant_entry(c, tenant)
    current |= {"credentials": [], "revocations": []}  # not needed, so not sent
    others = [p for p in current["policies"] if p["id"] != str(policy_id)]
    draft = {"id": str(policy_id), "name": "draft", "definition": version["definition"]}
    changed = {**current, "policies": [*others, draft] if version["enabled"] else others}

    recent = (
        select(events)
        .where(events.c.occurred_at >= datetime.now(UTC) - timedelta(hours=hours))
        .where(events.c.action != "MONITORED", events.c.route.is_not(None))
        .where(events.c.event_type.not_in(SKIPPED))
        .order_by(events.c.occurred_at.desc())
        .limit(MAX_REQUESTS)
    )
    found = list(reversed((await c.execute(recent)).mappings().all()))
    requests = [
        {
            "at": e["occurred_at"].isoformat(), "method": e["http_method"], "path": e["path"],
            "ip": e["source_ip"] or "", "kind": e["principal_kind"] or "", "id": e["principal_id"] or "",
            "roles": e["principal_roles"],
        }
        for e in found
    ]  # fmt: skip
    report = await ask_gateway({"current": current, "draft": changed, "requests": requests})
    for change in report["changes"]:
        change["example"] = found[change["example"]]["event_id"]
    return {"hours": hours, "complete": len(found) < MAX_REQUESTS, **report}


async def ask_gateway(body: dict) -> dict:
    headers = {"Authorization": f"Bearer {settings.gateway_token}"}
    try:
        async with httpx.AsyncClient(timeout=15, verify=tls.context()) as client:
            url = f"{settings.gateway_admin_url}/replay"
            reply = await client.post(url, content=json.dumps(body), headers=headers)
    except httpx.HTTPError:
        raise HTTPException(503, "No gateway is available to test the draft") from None
    if reply.status_code == 422:
        raise HTTPException(422, f"The gateway would refuse this: {reply.text[:500].strip()}")
    if reply.status_code == 429:
        raise HTTPException(503, "Another dry run is in progress; try again")
    if reply.is_error:
        raise HTTPException(503, "The gateway could not test the draft")
    return reply.json()
