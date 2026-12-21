"""The only way to OpenSearch. Every query is built here, from fields we name,
and carries the tenant filter as its first clause; a query without it is not
sent. Users never write query language (ADR 0020)."""

import base64
import ssl
from uuid import UUID

import httpx
from fastapi import HTTPException

from app.config import settings

ALLOWED_KEYS = {"query", "size", "sort", "search_after", "aggs", "track_total_hits", "_source"}
# Fields people may filter on exactly.
EXACT = ("action", "event_type", "reason_code", "principal_id", "principal_kind", "route", "http_method",
         "request_id", "severity", "gateway_id", "api_id", "policy_id")  # fmt: skip
# Free text is matched against these only.
TEXT = ("path", "principal_id", "reason_code", "event_type", "route", "request_id", "rules")


class Unscoped(RuntimeError):
    """A query without its tenant's filter: a mistake in our code, never sent."""


def tenant_filter(tenant: UUID) -> dict:
    return {"term": {"tenant_id": str(tenant)}}


def scoped(tenant: UUID, filters: list[dict], must: list[dict] | None = None) -> dict:
    return {"bool": {"filter": [tenant_filter(tenant), *filters], "must": must or []}}


def check(tenant: UUID, body: dict) -> None:
    if set(body) - ALLOWED_KEYS:
        raise Unscoped(f"keys not allowed: {sorted(set(body) - ALLOWED_KEYS)}")
    try:
        first = body["query"]["bool"]["filter"][0]
    except (KeyError, IndexError, TypeError):
        raise Unscoped("no filter") from None
    if first != tenant_filter(tenant) or set(body["query"]) != {"bool"}:
        raise Unscoped("the first filter is not the tenant's")
    # Aggregations must not escape the query with a global scope.
    if "global" in repr(body.get("aggs", {})):
        raise Unscoped("global aggregation")


def client(timeout: float) -> httpx.AsyncClient:
    """OpenSearch as the control plane's own user, trusting only the lab authority when one is set."""
    verify: ssl.SSLContext | bool = True
    if settings.opensearch_ca:
        verify = ssl.create_default_context(cadata=base64.b64decode(settings.opensearch_ca).decode())
        verify.minimum_version = ssl.TLSVersion.TLSv1_2
    auth = (settings.opensearch_user, settings.opensearch_password) if settings.opensearch_user else None
    return httpx.AsyncClient(timeout=timeout, verify=verify, auth=auth)


async def search(tenant: UUID, body: dict) -> dict:
    if not settings.opensearch_url:
        raise HTTPException(503, "Search is not configured")
    check(tenant, body)
    url = f"{settings.opensearch_url.rstrip('/')}/{settings.search_prefix}-*/_search"
    try:
        async with client(5) as http:
            reply = await http.post(
                url, json=body, params={"ignore_unavailable": "true", "allow_no_indices": "true"}
            )
    except httpx.HTTPError:
        raise HTTPException(503, "Search is not available") from None
    if reply.status_code >= 500:
        raise HTTPException(503, "Search is not available")
    if reply.status_code >= 400:
        # Our own query was wrong for the index; say little.
        raise HTTPException(400, "Search could not run this query")
    return reply.json()
