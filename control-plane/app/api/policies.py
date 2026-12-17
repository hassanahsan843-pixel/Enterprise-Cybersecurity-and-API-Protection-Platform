"""Policy changes need two people; the database enforces it (migration 0002)."""

import logging
from datetime import timedelta
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, insert, select, update

from app import compatibility
from app.db import tenant_tx
from app.dry_run import compare
from app.models import DecisionIn, OverrideIn, PolicyIn, RollbackIn, VersionIn
from app.security import Operator, audit, require
from app.tables import approvals, overrides, policies, versions

log = logging.getLogger("aegis")
router = APIRouter(prefix="/policies", tags=["policies"])
Reader = Annotated[Operator, Depends(require("policies:read"))]
Writer = Annotated[Operator, Depends(require("policies:write"))]
Activator = Annotated[Operator, Depends(require("policies:write", recent=True))]
Approver = Annotated[Operator, Depends(require("policies:approve", recent=True))]
Overrider = Annotated[Operator, Depends(require("policies:override", recent=True))]

OVERVIEW = select(
    policies, versions.c.version, versions.c.enabled, versions.c.definition, versions.c.content_hash
).outerjoin_from(policies, versions, versions.c.id == policies.c.active_version)
HISTORY = select(
    versions, approvals.c.decision, approvals.c.approver, approvals.c.comment, approvals.c.decided_at
).outerjoin_from(versions, approvals, approvals.c.version_id == versions.c.id)


async def first(c, query):
    row = (await c.execute(query)).mappings().first()
    if not row:
        raise HTTPException(404, "Not found")
    return row


async def propose(c, op: Operator, policy_id: UUID, definition: dict, enabled: bool, reason: str):
    # Lock the policy so two proposals cannot take the same number.
    await first(c, select(policies.c.id).where(policies.c.id == policy_id).with_for_update())
    latest = select(func.coalesce(func.max(versions.c.version), 0)).where(versions.c.policy_id == policy_id)
    values = {
        "tenant_id": op.tenant_id,
        "policy_id": policy_id,
        "version": (await c.execute(latest)).scalar_one() + 1,
        "definition": definition,
        "enabled": enabled,
        "reason": reason,
        "created_by": op.subject,
    }
    row = (await c.execute(insert(versions).values(**values).returning(versions))).mappings().one()
    await audit(
        c, op, "policy.propose", "policy", policy_id,
        version=row["version"], content_hash=row["content_hash"], enabled=enabled, reason=reason,
    )  # fmt: skip
    return row


@router.post("", status_code=201)
async def create_policy(body: PolicyIn, op: Writer):
    """Create a policy with a first version, which waits for approval."""
    values = {"tenant_id": op.tenant_id, "name": body.name, "created_by": op.subject}
    async with tenant_tx(op.tenant_id) as c:
        policy = (await c.execute(insert(policies).values(**values).returning(policies))).mappings().one()
        version = await propose(
            c, op, policy["id"], body.definition.model_dump(mode="json"), True, body.reason
        )
    return {**policy, "proposed": version}


@router.get("")
async def list_policies(op: Reader):
    async with tenant_tx(op.tenant_id) as c:
        return (await c.execute(OVERVIEW.order_by(policies.c.name))).mappings().all()


@router.get("/{policy_id}")
async def get_policy(policy_id: UUID, op: Reader):
    async with tenant_tx(op.tenant_id) as c:
        return await first(c, OVERVIEW.where(policies.c.id == policy_id))


@router.get("/{policy_id}/versions")
async def list_versions(policy_id: UUID, op: Reader):
    async with tenant_tx(op.tenant_id) as c:
        await first(c, select(policies.c.id).where(policies.c.id == policy_id))
        query = HISTORY.where(versions.c.policy_id == policy_id).order_by(versions.c.version.desc())
        return (await c.execute(query)).mappings().all()


@router.post("/{policy_id}/versions", status_code=201)
async def propose_version(policy_id: UUID, body: VersionIn, op: Writer):
    """Propose new content. `enabled: false` proposes switching the policy off."""
    async with tenant_tx(op.tenant_id) as c:
        definition = body.definition.model_dump(mode="json")
        return await propose(c, op, policy_id, definition, body.enabled, body.reason)


@router.post("/{policy_id}/rollback", status_code=201)
async def rollback(policy_id: UUID, body: RollbackIn, op: Writer):
    """Propose the content of an earlier version again. History is not rewritten."""
    async with tenant_tx(op.tenant_id) as c:
        wanted = (versions.c.policy_id == policy_id) & (versions.c.version == body.to_version)
        old = await first(c, select(versions).where(wanted))
        return await propose(c, op, policy_id, old["definition"], old["enabled"], body.reason)


# Before the last route, which would read "activate" as a decision.
@router.post("/{policy_id}/versions/{version}/activate")
async def activate(policy_id: UUID, version: int, op: Activator):
    async with tenant_tx(op.tenant_id) as c:
        await first(c, select(policies.c.id).where(policies.c.id == policy_id).with_for_update())
        wanted = (versions.c.policy_id == policy_id) & (versions.c.version == version)
        row = await first(c, HISTORY.where(wanted))
        if row["decision"] != "approved":
            raise HTTPException(409, "This version is not approved")
        current = (await c.execute(OVERVIEW.where(policies.c.id == policy_id))).mappings().one()
        if current["version"] and version <= current["version"]:
            # Otherwise one person could bring back an old, weaker approval.
            raise HTTPException(409, "Use rollback to return to earlier content")
        change = update(policies).where(policies.c.id == policy_id)
        await c.execute(change.values(active_version=row["id"], updated_at=func.now()))
        # What two people decided replaces what one person did in an emergency.
        await c.execute(update(overrides).where(running(policy_id)).values(ended_at=func.now()))
        if row["enabled"]:
            await compatibility.check(c, activating=policy_id)
        await audit(
            c, op, "policy.activate", "policy", policy_id, version=version, content_hash=row["content_hash"]
        )
        return await first(c, OVERVIEW.where(policies.c.id == policy_id))


@router.post("/{policy_id}/versions/{version}/dry-run")
async def dry_run(policy_id: UUID, version: int, op: Writer, hours: Annotated[int, Query(ge=1, le=168)] = 24):
    """Compare this version with what is in force, using recent requests. Those
    that depend on a token or body, which are never recorded, count as unknown."""
    async with tenant_tx(op.tenant_id) as c:
        wanted = (versions.c.policy_id == policy_id) & (versions.c.version == version)
        row = await first(c, select(versions).where(wanted))
        return await compare(c, op.tenant_id, policy_id, row, hours)


def running(policy_id: UUID):
    return (overrides.c.policy_id == policy_id) & overrides.c.ended_at.is_(None)


@router.post("/{policy_id}/versions/{version}/override", status_code=201)
async def override(policy_id: UUID, version: int, body: OverrideIn, op: Overrider):
    """Emergency: enforce a version for a limited time without a second person."""
    async with tenant_tx(op.tenant_id) as c:
        await first(c, select(policies.c.id).where(policies.c.id == policy_id).with_for_update())
        wanted = (versions.c.policy_id == policy_id) & (versions.c.version == version)
        row = await first(c, HISTORY.where(wanted))
        if row["decision"] == "rejected":
            raise HTTPException(409, "A second person rejected this version")
        # Otherwise one person could renew an emergency forever.
        mine = (overrides.c.policy_id == policy_id) & (overrides.c.created_by == op.subject)
        lately = overrides.c.created_at > func.now() - timedelta(hours=24)
        if (await c.execute(select(overrides.c.id).where(mine & lately))).first():
            raise HTTPException(409, "You already overrode this policy within 24 hours")
        over = running(policy_id) & (overrides.c.expires_at <= func.now())
        await c.execute(update(overrides).where(over).values(ended_at=func.now()))
        values = {
            "tenant_id": op.tenant_id,
            "policy_id": policy_id,
            "version_id": row["id"],
            "reason": body.reason,
            "created_by": op.subject,
            "expires_at": func.now() + timedelta(minutes=body.minutes),
        }
        made = (await c.execute(insert(overrides).values(**values).returning(overrides))).mappings().one()
        if row["enabled"]:
            await compatibility.check(c, activating=policy_id)
        await audit(
            c, op, "policy.override", "policy", policy_id,
            version=version, reason=body.reason, minutes=body.minutes,
        )  # fmt: skip
    log.warning("emergency override of policy %s by %s in tenant %s", policy_id, op.subject, op.tenant_id)
    return made


@router.post("/{policy_id}/override/end")
async def end_override(policy_id: UUID, op: Writer):
    """Return to the approved version before the time is up."""
    async with tenant_tx(op.tenant_id) as c:
        change = update(overrides).where(running(policy_id)).values(ended_at=func.now())
        row = await first(c, change.returning(overrides))
        await audit(c, op, "policy.override-end", "policy", policy_id)
    return row


@router.post("/{policy_id}/versions/{version}/{decision}")
async def decide(
    policy_id: UUID, version: int, decision: Literal["approve", "reject"], body: DecisionIn, op: Approver
):
    async with tenant_tx(op.tenant_id) as c:
        wanted = (versions.c.policy_id == policy_id) & (versions.c.version == version)
        row = await first(c, select(versions).where(wanted))
        if row["created_by"] == op.subject:
            raise HTTPException(409, "Someone other than the author must decide")
        # What the approver read must be what is stored.
        if body.content_hash != row["content_hash"]:
            raise HTTPException(409, "content_hash does not match this version")
        values = {
            "tenant_id": op.tenant_id,
            "version_id": row["id"],
            "content_hash": row["content_hash"],
            "author": row["created_by"],
            "approver": op.subject,
            "decision": "approved" if decision == "approve" else "rejected",
            "comment": body.comment,
        }
        done = (await c.execute(insert(approvals).values(**values).returning(approvals))).mappings().one()
        await audit(
            c, op, f"policy.{decision}", "policy", policy_id,
            version=version, content_hash=row["content_hash"], author=row["created_by"],
        )  # fmt: skip
    return done
