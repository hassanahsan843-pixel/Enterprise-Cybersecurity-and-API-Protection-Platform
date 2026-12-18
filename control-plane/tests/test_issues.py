"""Joining findings into issues, decisions about them, and the reports."""

import json
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from pathlib import Path
from uuid import UUID

import pytest
from app import catalogue, issues, reports
from app.db import tenant_tx
from app.tables import decisions, scans
from jsonschema import Draft7Validator
from sqlalchemy import update

from tests.conftest import as_role, new_tenant
from tests.test_configuration import B
from tests.test_scans import claim, scanner, start, target

START = datetime(2026, 1, 1, tzinfo=UTC)
PLACE = {"method": "GET", "path": "/x/{id}"}
SARIF = json.loads((Path(__file__).parent / "sarif-schema-2.1.0.json").read_text(encoding="utf-8"))


def finding(test, confirmed=True, cwe=None, **place):
    detail = {"title": "From ZAP", "severity": "HIGH", "cwe": cwe} if test.startswith("zap-") else None
    return {"id": 1, "test": test, "confirmed": confirmed, "evidence": {}, "detail": detail, **PLACE, **place}


def passed(test, outcome="passed"):
    return {"test": test, "outcome": outcome, "reason": None, **PLACE}


def scan(n, coverage=(), **changes):
    return {
        "id": n, "tool": "aegis", "route": "direct", "reason": None, "allow_writes": True, "requests": 1,
        "coverage": list(coverage), "finished_at": START + timedelta(days=n), **changes,
    }  # fmt: skip


def states(history, found, decided=None):
    return {tuple(i["tests"]): i["status"] for i in issues.merge(history, found, decided or {})}


def test_fixed_needs_a_test_that_could_judge():
    hit = {1: [finding("object_read")]}
    for coverage, want in (
        ([passed("object_read")], "fixed"),
        ([passed("object_read", "not_tested")], "open"),
        ([passed("no_login")], "open"),
        ([], "open"),
    ):
        assert states([scan(1), scan(2, coverage)], hit) == {("object_read",): want}, coverage
    good = [passed("object_read")]
    assert states([scan(1), scan(2, good, route="gateway")], hit) == {("object_read",): "open"}, (
        "another route"
    )
    assert states([scan(1), scan(2, good), scan(3)], hit | {3: hit[1]}) == {("object_read",): "open"}, (
        "came back"
    )


def test_two_tools_make_one_issue():
    ours = finding("error_details", confirmed=False)
    theirs = finding("zap-90022", confirmed=False, cwe=550)
    history = [scan(1), scan(2, tool="zap")]
    (one,) = issues.merge(history, {1: [ours], 2: [theirs]}, {})
    assert one["tools"] == ["aegis", "zap"] and one["title"] == catalogue.TESTS["error_details"].title
    assert (one["first_seen"], one["last_seen"]) == (START + timedelta(days=1), START + timedelta(days=2))
    # Fixed only when both agree.
    history.append(scan(3, [passed("error_details")]))
    assert states(history, {1: [ours], 2: [theirs]}) == {("zap-90022",): "open"}
    history.append(scan(4, tool="zap", reason="BUDGET_SPENT"))
    assert states(history, {1: [ours], 2: [theirs]}) == {("zap-90022",): "open"}, "ended early"
    history.append(scan(5, tool="zap"))
    assert states(history, {1: [ours], 2: [theirs]}) == {("error_details", "zap-90022"): "fixed"}


def test_different_weaknesses_stay_apart():
    found = {1: [finding("zap-1", cwe=693), finding("zap-2", cwe=693), finding("object_read"),
                 finding("no_login"), finding("object_read", path="/y")]}  # fmt: skip
    assert len(issues.merge([scan(1)], found, {})) == 5


@pytest.mark.parametrize("name", catalogue.TESTS)
def test_every_test_has_a_family(name):
    described = catalogue.describe(finding(name))
    assert described["cwe"] and catalogue.family(finding(name))


EVIL = "<script>alert(1)</script>"


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags, self.attributes = set(), set()

    def handle_starttag(self, tag, attrs):
        self.tags.add(tag)
        self.attributes |= {name for name, _ in attrs}


def report(**changes):
    found = {1: [finding("object_read"), finding("no_rate_limit", confirmed=False), finding("zap-7", cwe=1)]}
    found[2] = [finding("function_read")]
    key = issues.key("cwe-639", "GET", "/x/{id}")
    later = datetime.now(UTC) + timedelta(days=9)
    decided = {key: {"decision": "accepted", "reason": EVIL, "until": later, "decided_by": "me"}}
    skipped = {"test": "third_parties", "outcome": "not_tested", "reason": "NEEDS_A_PERSON", **PLACE}
    history = [scan(1), scan(2), scan(3, [passed("function_read"), skipped])]
    merged = issues.merge(history, found, decided)
    api = {"id": 1, "name": EVIL, "upstream": "bank", "environment": "staging", "classification": "internal"}
    posture = {"score": 40, "deductions": [{"reason": EVIL, "points": 10, "count": 1, "remedy": "x"}]}
    return reports.build(api | changes, merged, history, posture, START)


def test_html_report():
    text = reports.html(report())
    page = Page()
    page.feed(text)
    assert EVIL not in text and "&lt;script&gt;" in text
    assert not page.tags & {"script", "img", "iframe", "link", "a", "form"}
    assert page.attributes <= {"lang", "charset", "class"}
    for part in (
        "Risk accepted until",
        "Not confirmed",
        "Fixed",
        "Not tested",
        "NEEDS_A_PERSON",
        "40 of 100",
    ):
        assert part in text, part
    empty = reports.build(report()["api"], [], [], {"score": 100, "deductions": []}, START)
    assert "has not been scanned" in reports.html(empty)


def test_sarif_report():
    document = reports.sarif(report())
    errors = [e.message for e in Draft7Validator(SARIF).iter_errors(document)]
    assert errors == []
    (run,) = document["runs"]
    levels = {r["ruleId"]: (r["level"], "suppressions" in r) for r in run["results"]}
    assert levels == {
        "object_read": ("error", True),
        "no_rate_limit": ("warning", False),
        "zap-7": ("error", False),
    }
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} == levels.keys(), "fixed ones are left out"


async def test_from_scan_to_report(tenant, admin):
    api, _ = await target(admin)
    url = f"{B}/apis/{api['id']}"
    clean = (await admin.get(f"{url}/posture")).json()["score"]
    scan_id = (await start(admin, api, tool="zap")).json()["id"]
    assert (await claim(tenant))["tool"] == "zap"
    place = {"method": "GET", "path": "/items/{item_id}", "confirmed": True, "evidence": {}}
    theirs = {"test": "zap-10", "detail": {"title": "A title", "severity": "HIGH", "cwe": 79}, **place}
    ours = {"test": "object_read", **place}
    body = {"tenant_id": tenant, "state": "done", "requests": 1}
    for bad in (
        {**theirs, "detail": None}, {**ours, "detail": theirs["detail"]}, {**theirs, "test": "zap-x"},
        {**theirs, "detail": theirs["detail"] | {"title": "<b>"}},
        {**theirs, "detail": theirs["detail"] | {"severity": "CRITICAL"}},
    ):  # fmt: skip
        assert (await scanner(f"/scans/{scan_id}/finish", {**body, "findings": [bad]})).status_code == 422
    reply = await scanner(f"/scans/{scan_id}/finish", {**body, "findings": [theirs, ours]})
    assert reply.status_code == 204, reply.text
    shown = (await admin.get(f"{B}/scans/{scan_id}")).json()
    assert [(f["test"], f["score"] is None) for f in shown["findings"]] == [
        ("object_read", False),
        ("zap-10", True),
    ]
    same = (await admin.get(f"{B}/scans/{scan_id}/comparison", params={"other": scan_id})).json()
    assert len(same["both"]) == 2

    listed = (await admin.get(f"{url}/issues")).json()
    assert [(i["status"], i["owasp"], i["severity"]) for i in listed] == [
        ("open", "API1", "HIGH"),
        ("open", "API8", "HIGH"),
    ]
    assert (await admin.get(f"{url}/posture")).json()["score"] == clean - 20

    decision = f"{url}/issues/{listed[0]['key']}/decision"
    good = {"decision": "accepted", "reason": "Behind a second check", "days": 30}
    for bad in ({"days": 0}, {"days": 400}, {"reason": "ok"}, {"decision": "fixed"}):
        assert (await admin.put(decision, json=good | bad)).status_code == 422
    assert (await admin.put(f"{url}/issues/{'0' * 16}/decision", json=good)).status_code == 404
    assert (await admin.put(decision, json=good)).status_code == 200
    assert (await admin.get(f"{url}/issues")).json()[-1]["status"] == "accepted"
    assert (await admin.get(f"{url}/posture")).json()["score"] == clean - 20, (
        "an accepted risk is still a risk"
    )
    async with tenant_tx(UUID(tenant)) as c:
        past = datetime.now(UTC) - timedelta(seconds=1)
        await c.execute(update(decisions).values(until=past))
    assert {i["status"] for i in (await admin.get(f"{url}/issues")).json()} == {"open"}, "ends by itself"
    assert (await admin.delete(decision)).status_code == 204
    assert (await admin.delete(decision)).status_code == 404

    for form, kind in (("html", "text/html"), ("json", "application/json"), ("sarif", "application/json")):
        reply = await admin.get(f"{url}/report", params={"format": form})
        assert reply.status_code == 200 and reply.headers["content-type"].startswith(kind)
        assert "default-src 'none'" in reply.headers["content-security-policy"]
        assert "A title" in reply.text
    assert (await admin.get(f"{url}/report", params={"format": "pdf"})).status_code == 422
    async with as_role("security_admin", await new_tenant()) as other:
        for path in ("issues", "report"):
            assert (await other.get(f"{url}/{path}")).status_code == 404
        assert (await other.put(decision, json=good)).status_code == 404


async def test_scans_of_before_count_as_ours(tenant, admin):
    api, _ = await target(admin)
    await start(admin, api)
    async with tenant_tx(UUID(tenant)) as c:
        assert (await c.execute(scans.select())).mappings().one()["tool"] == "aegis"
