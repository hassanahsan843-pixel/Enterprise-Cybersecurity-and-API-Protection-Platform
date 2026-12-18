"""Incidents: alerts gathered into one case, evidence that is only ever added,
and responses that one person proposes and another approves (ADR 0020)."""

from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, insert, select, tuple_, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app import graph
from app.db import tenant_tx
from app.models import DecisionComment, EvidenceIn, IncidentIn, IncidentUpdate, LinkIn, ResponseIn
from app.security import Operator, audit, require
from app.tables import alerts, credentials, events, evidence, incident_alerts, incidents, ip_blocks, responses
from app.tables import revocations as token_revocations

router = APIRouter(tags=["incidents"])
Reader = Annotated[Operator, Depends(require("incidents:read"))]
Writer = Annotated[Operator, Depends(require("incidents:write"))]
# Approving a response changes what gateways enforce: a fresh login, like a policy approval.
Approver = Annotated[Operator, Depends(require("responses:approve", recent=True))]

ALERT_FIELDS = ("id", "rule", "title", "severity", "confidence", "entity_kind", "entity_id", "event_count",
                "first_seen", "last_seen", "routes", "evidence", "risk_score")  # fmt: skip
EVENT_FIELDS = ("event_id", "occurred_at", "event_type", "severity", "action", "reason_code", "source_ip",
                "principal_kind", "principal_id", "route", "http_method", "path", "status_code", "request_id",
                "gateway_id", "rules")  # fmt: skip
REVOKE_KIND = {"revoke_subject": "subject", "revoke_session": "session", "revoke_token": "token"}


def plain(row) -> dict:
    """A row as JSON-friendly values, for evidence."""
    return {k: (v.isoformat() if isinstance(v, datetime) else str(v) if isinstance(v, UUID) else v)
            for k, v in dict(row).items()}  # fmt: skip


async def add_evidence(c, op: Operator, incident_id: UUID, kind: str, body: dict) -> dict:
    values = {"tenant_id": op.tenant_id, "incident_id": incident_id, "kind": kind, "body": body,
              "added_by": op.subject}  # fmt: skip
    return (await c.execute(insert(evidence).values(**values).returning(evidence))).mappings().one()


async def one_incident(c, incident_id: UUID, lock: bool = False):
    q = select(incidents).where(incidents.c.id == incident_id)
    row = (await c.execute(q.with_for_update() if lock else q)).mappings().first()
    if not row:
        raise HTTPException(404, "Not found")
    return row


async def link_alert(c, op: Operator, incident_id: UUID, alert_id: UUID) -> None:
    alert = await c.execute(select(*(alerts.c[f] for f in ALERT_FIELDS)).where(alerts.c.id == alert_id))
    alert = alert.mappings().first()
    if not alert:
        raise HTTPException(404, "Alert not found")
    values = {
        "tenant_id": op.tenant_id,
        "incident_id": incident_id,
        "alert_id": alert_id,
        "added_by": op.subject,
    }
    added = await c.execute(pg_insert(incident_alerts).values(**values).on_conflict_do_nothing())
    if added.rowcount:
        await add_evidence(c, op, incident_id, "alert", plain(alert))


@router.get("/incidents")
async def list_incidents(
    op: Reader,
    status: str | None = None,
    before: datetime | None = None,
    before_id: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
):
    """Most recently changed first. Page with the last incident's updated_at and id."""
    count = select(func.count()).where(incident_alerts.c.incident_id == incidents.c.id).scalar_subquery()
    q = select(incidents, count.label("alert_count"))
    q = q.order_by(incidents.c.updated_at.desc(), incidents.c.id.desc()).limit(limit)
    if status:
        q = q.where(incidents.c.status == status)
    if before and before_id:
        q = q.where(tuple_(incidents.c.updated_at, incidents.c.id) < tuple_(before, before_id))
    async with tenant_tx(op.tenant_id) as c:
        return (await c.execute(q)).mappings().all()


@router.post("/incidents", status_code=201)
async def create_incident(body: IncidentIn, op: Writer):
    async with tenant_tx(op.tenant_id) as c:
        values = body.model_dump(exclude={"alert_ids"}) | {
            "tenant_id": op.tenant_id,
            "created_by": op.subject,
        }
        row = (await c.execute(insert(incidents).values(**values).returning(incidents))).mappings().one()
        await add_evidence(c, op, row["id"], "status", {"status": "open", "title": body.title})
        for alert_id in dict.fromkeys(body.alert_ids):
            await link_alert(c, op, row["id"], alert_id)
        await audit(c, op, "incident.create", "incident", row["id"], title=body.title)
    return row


@router.get("/incidents/{incident_id}")
async def get_incident(incident_id: UUID, op: Reader):
    async with tenant_tx(op.tenant_id) as c:
        row = await one_incident(c, incident_id)
        linked = (
            select(*(alerts.c[f] for f in ALERT_FIELDS), alerts.c.status)
            .join(incident_alerts, incident_alerts.c.alert_id == alerts.c.id)
            .where(incident_alerts.c.incident_id == incident_id)
            .order_by(alerts.c.last_seen.desc())
        )
        found = (await c.execute(linked)).mappings().all()
        chain = select(evidence).where(evidence.c.incident_id == incident_id).order_by(evidence.c.seq)
        entries = (await c.execute(chain)).mappings().all()
        actions = (
            select(responses).where(responses.c.incident_id == incident_id).order_by(responses.c.proposed_at)
        )
        proposed = (await c.execute(actions)).mappings().all()
    return {**row, "alerts": found, "evidence": entries, "responses": proposed}


@router.put("/incidents/{incident_id}")
async def update_incident(incident_id: UUID, body: IncidentUpdate, op: Writer):
    change = body.model_dump(exclude_unset=True, exclude={"comment"})
    if not change and not body.comment:
        raise HTTPException(422, "Nothing to change")
    async with tenant_tx(op.tenant_id) as c:
        old = await one_incident(c, incident_id, lock=True)
        if old["status"] == "closed" and change.get("status", "closed") == "closed":
            raise HTTPException(409, "The incident is closed: reopen it first")
        if change.get("status") == "closed":
            change["closed_at"] = func.now()
        elif "status" in change:
            change |= {"closed_at": None, "resolution": change.get("resolution")}
        stmt = update(incidents).where(incidents.c.id == incident_id)
        row = (
            (await c.execute(stmt.values(**change, updated_at=func.now()).returning(incidents)))
            .mappings()
            .one()
        )
        record = {k: v for k, v in body.model_dump(exclude_unset=True).items() if k != "comment"}
        record |= {"from": {k: old[k] for k in record if k in old}} if record else {}
        if body.comment:
            record["comment"] = body.comment
        await add_evidence(c, op, incident_id, "status", record)
        await audit(
            c, op, "incident.update", "incident", incident_id, **{k: str(v) for k, v in record.items()}
        )
    return row


@router.post("/incidents/{incident_id}/alerts", status_code=201)
async def add_alert(incident_id: UUID, body: LinkIn, op: Writer):
    async with tenant_tx(op.tenant_id) as c:
        await one_incident(c, incident_id, lock=True)
        await link_alert(c, op, incident_id, body.alert_id)
        await c.execute(update(incidents).where(incidents.c.id == incident_id).values(updated_at=func.now()))
    return {"incident_id": incident_id, "alert_id": body.alert_id}


@router.post("/incidents/{incident_id}/evidence", status_code=201)
async def add_note_or_event(incident_id: UUID, body: EvidenceIn, op: Writer):
    async with tenant_tx(op.tenant_id) as c:
        await one_incident(c, incident_id, lock=True)
        if body.kind == "note":
            content = {"note": body.note}
        else:
            q = select(*(events.c[f] for f in EVENT_FIELDS)).where(events.c.event_id == body.event_id)
            event = (await c.execute(q)).mappings().first()
            if not event:
                raise HTTPException(404, "Event not found")
            content = plain(event)
        entry = await add_evidence(c, op, incident_id, body.kind, content)
        await c.execute(update(incidents).where(incidents.c.id == incident_id).values(updated_at=func.now()))
    return entry


@router.get("/incidents/{incident_id}/graph")
async def attack_graph(incident_id: UUID, op: Reader):
    """Who and what the incident touches, from this tenant's own records."""
    async with tenant_tx(op.tenant_id) as c:
        return await graph.around(c, await one_incident(c, incident_id))


@router.get("/incidents/{incident_id}/evidence/verify")
async def verify_evidence(incident_id: UUID, op: Reader):
    """Recompute the chain. A changed, inserted or missing entry breaks it."""
    async with tenant_tx(op.tenant_id) as c:
        await one_incident(c, incident_id)
        again = func.evidence_hash(evidence.c.previous, evidence.c.kind, evidence.c.body, evidence.c.added_by,
                                   evidence.c.added_at)  # fmt: skip
        q = select(evidence.c.id, evidence.c.previous, evidence.c.hash, again.label("again"))
        rows = (
            await c.execute(q.where(evidence.c.incident_id == incident_id).order_by(evidence.c.seq))
        ).all()
    before = None
    for entry_id, previous, stored, recomputed in rows:
        if previous != before or stored != recomputed:
            return {"intact": False, "entries": len(rows), "first_bad": entry_id}
        before = stored
    return {"intact": True, "entries": len(rows), "head": before}


@router.post("/incidents/{incident_id}/responses", status_code=201)
async def propose(incident_id: UUID, body: ResponseIn, op: Writer):
    """Propose a response. Nothing changes until someone else approves it."""
    async with tenant_tx(op.tenant_id) as c:
        incident = await one_incident(c, incident_id, lock=True)
        if incident["status"] == "closed":
            raise HTTPException(409, "The incident is closed")
        if body.kind == "revoke_credential":
            found = select(credentials.c.id).where(credentials.c.id == UUID(body.target))
            if not (await c.execute(found)).first():
                raise HTTPException(404, "Credential not found")
        values = body.model_dump() | {
            "tenant_id": op.tenant_id,
            "incident_id": incident_id,
            "proposed_by": op.subject,
        }
        row = (await c.execute(insert(responses).values(**values).returning(responses))).mappings().one()
        await add_evidence(c, op, incident_id, "action", {"proposed": plain(row)})
        await audit(c, op, "response.propose", "response", row["id"], kind=body.kind, target=body.target)
    return row


async def pending(c, incident_id: UUID, response_id: UUID):
    q = select(responses).where(responses.c.id == response_id, responses.c.incident_id == incident_id)
    row = (await c.execute(q.with_for_update())).mappings().first()
    if not row:
        raise HTTPException(404, "Not found")
    if row["state"] != "proposed":
        raise HTTPException(409, f"Already {row['state']}")
    return row


async def execute(c, op: Operator, action) -> tuple[str, dict]:
    """Carry out an approved response, in the approval's transaction."""
    reason = f"incident response: {action['reason']}"
    if action["kind"] == "block_ip":
        expires = datetime.now(UTC) + timedelta(minutes=action["minutes"])
        values = {"tenant_id": op.tenant_id, "cidr": action["target"], "reason": reason, "action_id": action["id"],
                  "created_by": action["proposed_by"], "approved_by": op.subject, "expires_at": expires}  # fmt: skip
        block = (await c.execute(insert(ip_blocks).values(**values).returning(ip_blocks.c.id))).scalar_one()
        return "executed", {"block_id": str(block), "expires_at": expires.isoformat()}
    if action["kind"] == "revoke_credential":
        done = await c.execute(
            update(credentials)
            .where(credentials.c.id == UUID(action["target"]), credentials.c.revoked_at.is_(None))
            .values(revoked_at=func.now())
        )
        if not done.rowcount:
            return "failed", {"error": "the credential no longer exists or is already revoked"}
        return "executed", {"credential_id": action["target"]}
    values = {"tenant_id": op.tenant_id, "kind": REVOKE_KIND[action["kind"]], "value": action["target"],
              "reason": reason[:500], "created_by": op.subject}  # fmt: skip
    revoked = await c.execute(insert(token_revocations).values(**values).returning(token_revocations.c.id))
    return "executed", {"revocation_id": str(revoked.scalar_one())}


async def decide(incident_id: UUID, response_id: UUID, op: Operator, approve: bool, comment: str):
    async with tenant_tx(op.tenant_id) as c:
        action = await pending(c, incident_id, response_id)
        if action["proposed_by"] == op.subject:
            raise HTTPException(403, "Someone else must decide on your proposal")
        state, result = await execute(c, op, action) if approve else ("rejected", {})
        stmt = update(responses).where(responses.c.id == response_id)
        values = {"state": state, "decided_by": op.subject, "decided_at": func.now(), "comment": comment or None,
                  "result": result}  # fmt: skip
        row = (await c.execute(stmt.values(**values).returning(responses))).mappings().one()
        await add_evidence(c, op, incident_id, "action", {"decided": plain(row)})
        await c.execute(update(incidents).where(incidents.c.id == incident_id).values(updated_at=func.now()))
        await audit(
            c, op, f"response.{state}", "response", response_id, kind=action["kind"], target=action["target"]
        )
    return row


@router.post("/incidents/{incident_id}/responses/{response_id}/approve")
async def approve(incident_id: UUID, response_id: UUID, body: DecisionComment, op: Approver):
    """Approve and carry out a response proposed by someone else."""
    return await decide(incident_id, response_id, op, True, body.comment)


@router.post("/incidents/{incident_id}/responses/{response_id}/reject")
async def reject(incident_id: UUID, response_id: UUID, body: DecisionComment, op: Approver):
    return await decide(incident_id, response_id, op, False, body.comment)


@router.post("/incidents/{incident_id}/responses/{response_id}/cancel")
async def cancel(incident_id: UUID, response_id: UUID, op: Writer):
    """Withdraw your own proposal."""
    async with tenant_tx(op.tenant_id) as c:
        action = await pending(c, incident_id, response_id)
        if action["proposed_by"] != op.subject:
            raise HTTPException(403, "Only the person who proposed it can withdraw it")
        stmt = update(responses).where(responses.c.id == response_id)
        values = {"state": "cancelled", "decided_by": op.subject, "decided_at": func.now()}
        row = (await c.execute(stmt.values(**values).returning(responses))).mappings().one()
        await add_evidence(c, op, incident_id, "action", {"cancelled": str(response_id)})
    return row


@router.get("/ip-blocks")
async def list_blocks(op: Reader):
    """Blocks in force."""
    async with tenant_tx(op.tenant_id) as c:
        q = select(ip_blocks).where(ip_blocks.c.expires_at > func.now()).order_by(ip_blocks.c.expires_at)
        return [dict(r) | {"cidr": str(r["cidr"])} for r in (await c.execute(q)).mappings()]


@router.post("/ip-blocks/{block_id}/end")
async def end_block(block_id: UUID, op: Approver):
    """End a block early. Gateways drop it with the next bundle."""
    async with tenant_tx(op.tenant_id) as c:
        stmt = update(ip_blocks).where(ip_blocks.c.id == block_id, ip_blocks.c.expires_at > func.now())
        row = (await c.execute(stmt.values(expires_at=func.now()).returning(ip_blocks))).mappings().first()
        if not row:
            raise HTTPException(404, "No such block in force")
        await audit(c, op, "ip_block.end", "ip_block", block_id, cidr=str(row["cidr"]))
    return dict(row) | {"cidr": str(row["cidr"])}
