"""Search: every query carries the caller's tenant as its first filter, and
nothing a user types becomes query language."""

import dataclasses
import json
import os
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from app import search
from app.config import settings

from tests.conftest import as_role, new_tenant

URL = os.environ.get("AEGIS_OPENSEARCH_URL", "")
needs_search = pytest.mark.skipif(not URL, reason="no OpenSearch")
K = {"type": "keyword"}
# The fields these tests use, as the indexer's template maps them (tested in Go).
TEMPLATE = {
    "index_patterns": [f"{settings.search_prefix}-*"],
    "template": {"mappings": {"dynamic": "strict", "properties": {
        "event_id": K, "tenant_id": K, "action": K, "reason_code": K, "principal_id": K, "route": K, "rules": K,
        "event_type": K, "request_id": K, "occurred_at": {"type": "date"}, "source_ip": {"type": "ip"},
        "status_code": {"type": "integer"}, "path": {"type": "text", "fields": {"exact": K}},
    }}},
}  # fmt: skip


def doc(tenant: str, minutes_ago: float = 1, **change) -> dict:
    return {
        "event_id": str(uuid4()), "tenant_id": tenant, "action": "BLOCKED", "reason_code": "OBJECT_NOT_OWNED",
        "principal_id": "user-1", "route": "/api/v1/accounts/{account_id}", "event_type": "AUTHORIZATION_FAILURE",
        "request_id": str(uuid4()), "occurred_at": (datetime.now(UTC) - timedelta(minutes=minutes_ago)).isoformat(),
        "source_ip": "198.51.100.7", "status_code": 403, "path": "/api/v1/accounts/42", **change,
    }  # fmt: skip


async def store(docs: list[dict]) -> None:
    # As the tests' own search user, over TLS: the same client the control plane uses.
    async with search.client(10) as http:
        assert (await http.put(f"{URL}/_index_template/{settings.search_prefix}", json=TEMPLATE)).is_success
        index = f"{settings.search_prefix}-{datetime.now(UTC):%Y.%m.%d}"
        lines = []
        for d in docs:
            lines += [f'{{"index":{{"_index":"{index}","_id":"{d["event_id"]}"}}}}', json.dumps(d)]
        reply = await http.post(f"{URL}/_bulk", content="\n".join(lines) + "\n", params={"refresh": "true"},
                                headers={"Content-Type": "application/x-ndjson"})  # fmt: skip
        assert reply.is_success and not reply.json()["errors"], reply.text


@needs_search
async def test_search_stays_in_its_tenant(tenant):
    other = await new_tenant()
    await store(
        [
            doc(tenant),
            doc(tenant, 2, action="ALLOWED", status_code=200, source_ip="203.0.113.9"),
            doc(tenant, 3, path="/api/v1/admin/export"),
            doc(other),
            doc(other, path="/api/v1/admin/export"),
        ]
    )
    async with as_role("security_analyst", tenant) as c:
        found = (await c.get("/api/v1/search/events")).json()
        assert found["total"] == 3 and {e["tenant_id"] for e in found["events"]} == {tenant}
        assert [e["action"] for e in found["events"]] == ["BLOCKED", "ALLOWED", "BLOCKED"]  # newest first
        assert (await c.get("/api/v1/search/events", params={"text": "admin export"})).json()["total"] == 1
        assert (await c.get("/api/v1/search/events", params={"source_ip": "203.0.113.0/24"})).json()[
            "total"
        ] == 1
        assert (await c.get("/api/v1/search/events", params={"action": "ALLOWED"})).json()["total"] == 1
        # Query language is just text: it matches nothing, and reaches no other tenant.
        for attempt in ("*", f"tenant_id:{other}", "* OR 1=1", '{"match_all":{}}', "path:* AND NOT x"):
            reply = await c.get("/api/v1/search/events", params={"text": attempt})
            assert reply.status_code == 200 and reply.json()["total"] == 0, attempt
        # Paging.
        first = (await c.get("/api/v1/search/events", params={"size": 2})).json()
        rest = (await c.get("/api/v1/search/events", params={"size": 2, "after": first["next"]})).json()
        assert len(first["events"]) == 2 and len(rest["events"]) == 1 and rest["next"] is None
        assert (await c.get("/api/v1/search/events", params={"after": "bm90IGEgY3Vyc29y"})).status_code == 422
        summary = (await c.get("/api/v1/search/summary")).json()
        assert summary["total"] == 3
        assert summary["top"]["source_ip"][0] == {"value": "198.51.100.7", "count": 2}
        assert sum(sum(h["counts"].values()) for h in summary["per_hour"]) == 3
        too_long = {"since": (datetime.now(UTC) - timedelta(days=40)).isoformat()}
        assert (await c.get("/api/v1/search/events", params=too_long)).status_code == 422


def test_a_query_without_its_tenant_is_never_sent():
    mine, theirs = uuid4(), uuid4()
    good = {"query": search.scoped(mine, [{"term": {"action": "BLOCKED"}}]), "size": 1}
    search.check(mine, good)
    for body in (
        {"query": {"match_all": {}}},
        {"query": search.scoped(theirs, [])},
        {"query": {"bool": {"filter": [{"term": {"action": "BLOCKED"}}, search.tenant_filter(mine)]}}},
        good | {"post_filter": {"match_all": {}}},
        good | {"aggs": {"all": {"global": {}, "aggs": {}}}},
        {"query": {**search.scoped(mine, []), "match_all": {}}},
    ):
        with pytest.raises(search.Unscoped):
            search.check(mine, body)


async def test_search_unavailable(monkeypatch, tenant):
    monkeypatch.setattr(search, "settings", dataclasses.replace(settings, opensearch_url=""))
    async with as_role("security_analyst", tenant) as c:
        assert (await c.get("/api/v1/search/events")).status_code == 503
    monkeypatch.setattr(
        search, "settings", dataclasses.replace(settings, opensearch_url="http://127.0.0.1:1")
    )
    async with as_role("security_analyst", tenant) as c:
        assert (await c.get("/api/v1/search/events")).status_code == 503
