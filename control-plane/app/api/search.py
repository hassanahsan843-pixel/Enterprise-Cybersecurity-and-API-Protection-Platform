"""Search across security events: filters on named fields, and free text matched
against a few of them. Always within the caller's tenant (ADR 0020)."""

import base64
import json
from datetime import UTC, datetime, timedelta
from ipaddress import ip_network
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, field_validator

from app import search
from app.security import Operator, require

router = APIRouter(prefix="/search", tags=["search"])
Reader = Annotated[Operator, Depends(require("events:read"))]
MAX_DAYS = 31


class Filters(BaseModel):
    text: Annotated[str, Field(max_length=200)] = ""
    action: str | None = Field(default=None, max_length=32)
    event_type: str | None = Field(default=None, max_length=64)
    reason_code: str | None = Field(default=None, max_length=64)
    principal_id: str | None = Field(default=None, max_length=256)
    route: str | None = Field(default=None, max_length=500)
    http_method: str | None = Field(default=None, max_length=16)
    request_id: str | None = Field(default=None, max_length=128)
    source_ip: str | None = Field(default=None, max_length=64)
    status_code: int | None = Field(default=None, ge=100, le=599)
    since: datetime | None = None
    until: datetime | None = None

    @field_validator("source_ip")
    @classmethod
    def network(cls, v: str | None) -> str | None:
        return None if not v else str(ip_network(v, strict=False))


def query(op: Operator, f: Filters) -> dict:
    until = f.until or datetime.now(UTC)
    since = f.since or until - timedelta(hours=24)
    if until - since > timedelta(days=MAX_DAYS):
        raise HTTPException(422, f"At most {MAX_DAYS} days at a time")
    filters: list[dict] = [{"range": {"occurred_at": {"gte": since.isoformat(), "lte": until.isoformat()}}}]
    for field in search.EXACT:
        value = getattr(f, field, None)
        if value:
            filters.append({"term": {field: value}})
    if f.source_ip:
        filters.append({"term": {"source_ip": f.source_ip}})
    if f.status_code:
        filters.append({"term": {"status_code": f.status_code}})
    must = []
    if f.text.strip():
        # A plain match: operators and wildcards in the text are just text.
        must.append({"multi_match": {"query": f.text, "fields": list(search.TEXT), "lenient": True,
                                     "operator": "and"}})  # fmt: skip
    return search.scoped(op.tenant_id, filters, must)


def cursor(hit: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(hit["sort"]).encode()).decode()


def uncursor(value: str) -> list:
    try:
        sort = json.loads(base64.urlsafe_b64decode(value.encode()))
        if not (
            isinstance(sort, list)
            and len(sort) == 2
            and isinstance(sort[0], int)
            and isinstance(sort[1], str)
        ):
            raise ValueError
        return sort
    except ValueError:
        raise HTTPException(422, "Invalid cursor") from None


@router.get("/events")
async def search_events(
    op: Reader,
    f: Annotated[Filters, Query()],
    size: Annotated[int, Query(ge=1, le=200)] = 50,
    after: Annotated[str | None, Query(max_length=400)] = None,
):
    """Newest first. Page with `after`, set to the previous page's `next`."""
    body = {
        "query": query(op, f), "size": size, "track_total_hits": 10000,
        "sort": [{"occurred_at": "desc"}, {"event_id": "desc"}],
    }  # fmt: skip
    if after:
        body["search_after"] = uncursor(after)
    reply = await search.search(op.tenant_id, body)
    hits = reply["hits"]["hits"]
    return {
        "total": reply["hits"]["total"]["value"],
        "events": [h["_source"] for h in hits],
        "next": cursor(hits[-1]) if len(hits) == size else None,
    }


@router.get("/summary")
async def summary(op: Reader, f: Annotated[Filters, Query()]):
    """Counts per hour (per day beyond two days) and decision, and the most frequent values of a few fields."""
    top = {
        name: {"terms": {"field": name, "size": 10}}
        for name in ("source_ip", "principal_id", "route", "reason_code")
    }
    q = query(op, f)
    span = q["bool"]["filter"][1]["range"]["occurred_at"]
    hours = (datetime.fromisoformat(span["lte"]) - datetime.fromisoformat(span["gte"])).total_seconds() / 3600
    interval = "1h" if hours <= 48 else "1d"
    histogram = {"field": "occurred_at", "fixed_interval": interval, "min_doc_count": 0,
                 "extended_bounds": {"min": span["gte"], "max": span["lte"]}}  # fmt: skip
    body = {
        "query": q, "size": 0, "track_total_hits": True,
        "aggs": {"per_hour": {"date_histogram": histogram, "aggs": {"action": {"terms": {"field": "action", "size": 8}}}},
                 **top},
    }  # fmt: skip
    reply = await search.search(op.tenant_id, body)
    aggs = reply.get("aggregations", {})
    return {
        "total": reply["hits"]["total"]["value"],
        "interval": interval,
        "per_hour": [
            {"hour": b["key_as_string"], "counts": {a["key"]: a["doc_count"] for a in b["action"]["buckets"]}}
            for b in aggs.get("per_hour", {}).get("buckets", [])
        ],
        "top": {name: [{"value": b["key"], "count": b["doc_count"]} for b in aggs.get(name, {}).get("buckets", [])]
                for name in top},
    }  # fmt: skip
