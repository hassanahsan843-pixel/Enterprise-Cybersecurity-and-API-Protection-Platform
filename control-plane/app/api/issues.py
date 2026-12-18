"""Issues of an API, decisions about them, and reports."""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel
from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert as upsert

from app import inventory, issues, reports
from app.api.apis import fetch
from app.db import tenant_tx
from app.models import IssueDecisionIn
from app.security import Operator, audit, require
from app.tables import decisions, scans

router = APIRouter(prefix="/apis/{api_id}", tags=["issues"])
Reader = Annotated[Operator, Depends(require("scans:read"))]
Writer = Annotated[Operator, Depends(require("scans:write", recent=True))]


@router.get("/issues")
async def list_issues(api_id: UUID, op: Reader):
    """Findings of all scans, joined. Fixed means that a later scan looked again and found nothing."""
    async with tenant_tx(op.tenant_id) as c:
        await fetch(c, api_id)
        return await issues.of_api(c, api_id)


@router.put("/issues/{key}/decision")
async def decide(api_id: UUID, key: str, body: IssueDecisionIn, op: Writer):
    """Accept the risk, or call it a false alarm, for some days. Then it is open again."""
    values = {"decision": body.decision, "reason": body.reason, "decided_by": op.subject}
    values |= {"decided_at": (now := datetime.now(UTC)), "until": now + timedelta(days=body.days)}
    async with tenant_tx(op.tenant_id) as c:
        await fetch(c, api_id)
        if key not in {i["key"] for i in await issues.of_api(c, api_id)}:
            raise HTTPException(404, "No such issue")
        new = upsert(decisions).values(tenant_id=op.tenant_id, api_id=api_id, issue=key, **values)
        new = new.on_conflict_do_update(index_elements=["tenant_id", "api_id", "issue"], set_=values)
        await c.execute(new)
        await audit(c, op, "issue.decide", "issue", key, api=str(api_id), **body.model_dump())
    return values


@router.delete("/issues/{key}/decision", status_code=204)
async def withdraw(api_id: UUID, key: str, op: Writer) -> None:
    async with tenant_tx(op.tenant_id) as c:
        mine = delete(decisions).where(decisions.c.api_id == api_id, decisions.c.issue == key)
        if not (await c.execute(mine.returning(decisions.c.issue))).first():
            raise HTTPException(404)
        await audit(c, op, "issue.reopen", "issue", key, api=str(api_id))


class _Any(BaseModel):
    """Lets the framework turn dates and IDs into JSON."""

    value: dict


@router.get("/report")
async def get_report(api_id: UUID, op: Reader, format: Literal["html", "json", "sarif"] = "html"):
    """Everything known about the security of one API, the gaps included."""
    async with tenant_tx(op.tenant_id) as c:
        api = await fetch(c, api_id)
        q = select(scans).where(scans.c.api_id == api_id, scans.c.state == "done")
        rows = (await c.execute(q.order_by(scans.c.finished_at.desc()).limit(issues.SCANS))).mappings().all()
        found = await issues.of_api(c, api_id)
        posture = await inventory.assess(c, api_id, found)
    report = reports.build(dict(api), found, [dict(r) for r in reversed(rows)], posture, datetime.now(UTC))
    if format == "html":
        return HTMLResponse(reports.html(report), headers=reports.HEADERS)
    content = reports.sarif(report) if format == "sarif" else report
    return JSONResponse(_Any(value=content).model_dump(mode="json")["value"], headers=reports.HEADERS)
