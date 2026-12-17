"""Detection rules: what a tenant may adjust, and exceptions that end by themselves."""

from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, insert, select, update
from sqlalchemy.dialects.postgresql import insert as upsert

from app.db import tenant_tx
from app.models import RuleSettingIn, SuppressionIn
from app.security import Operator, audit, require
from app.tables import rule_settings, rules, suppressions

router = APIRouter(tags=["rules"])
Reader = Annotated[Operator, Depends(require("rules:read"))]
Writer = Annotated[Operator, Depends(require("rules:write", recent=True))]


async def must_exist(c, rule: str) -> None:
    if not (await c.execute(select(rules.c.id).where(rules.c.id == rule))).first():
        raise HTTPException(404, "No such rule")


@router.get("/rules")
async def list_rules(op: Reader):
    """The built-in rules with this tenant's settings."""
    mine = rule_settings.c
    q = select(rules, mine.enabled, mine.threshold, mine.updated_by).order_by(rules.c.id)
    q = q.select_from(rules.outerjoin(rule_settings, mine.rule == rules.c.id))
    async with tenant_tx(op.tenant_id) as c:
        found = (await c.execute(q)).mappings().all()
    return [{**r, "enabled": r["enabled"] is not False} for r in found]


@router.put("/rules/{rule}")
async def set_rule(rule: str, body: RuleSettingIn, op: Writer):
    """Takes effect within a few seconds."""
    values = {"enabled": body.enabled, "threshold": body.threshold, "updated_by": op.subject}
    values["updated_at"] = datetime.now(UTC)
    async with tenant_tx(op.tenant_id) as c:
        await must_exist(c, rule)
        new = upsert(rule_settings).values(tenant_id=op.tenant_id, rule=rule, **values)
        new = new.on_conflict_do_update(index_elements=["tenant_id", "rule"], set_=values)
        row = (await c.execute(new.returning(rule_settings))).mappings().one()
        await audit(c, op, "rule.settings", "rule", rule, **body.model_dump())
    return row


@router.get("/suppressions")
async def list_suppressions(op: Reader):
    live = select(suppressions).where(suppressions.c.expires_at > func.now())
    async with tenant_tx(op.tenant_id) as c:
        return (await c.execute(live.order_by(suppressions.c.expires_at))).mappings().all()


@router.post("/suppressions", status_code=201)
async def suppress(body: SuppressionIn, op: Writer):
    """No alerts and no risk from one rule for one cause, for 30 days at most."""
    now = datetime.now(UTC)
    values = {**body.model_dump(exclude={"hours"}), "tenant_id": op.tenant_id, "created_by": op.subject}
    values |= {"created_at": now, "expires_at": now + timedelta(hours=body.hours)}
    async with tenant_tx(op.tenant_id) as c:
        await must_exist(c, body.rule)
        new = insert(suppressions).values(**values).returning(suppressions)
        row = (await c.execute(new)).mappings().one()
        await audit(c, op, "suppression.create", "suppression", row["id"], **body.model_dump())
    return row


@router.post("/suppressions/{suppression_id}/end")
async def end(suppression_id: UUID, op: Writer):
    live = (suppressions.c.id == suppression_id) & (suppressions.c.expires_at > func.now())
    change = update(suppressions).where(live).values(expires_at=func.now()).returning(suppressions)
    async with tenant_tx(op.tenant_id) as c:
        row = (await c.execute(change)).mappings().first()
        if not row:
            raise HTTPException(404, "Not found")
        await audit(c, op, "suppression.end", "suppression", suppression_id)
    return row
