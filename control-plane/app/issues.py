"""Joins the findings of all scans of an API into one list of issues.

Two tools, or ten scans, that find the same weakness at the same place make one
issue. It counts as fixed only when a later scan could judge that place and
found nothing: a scan that skipped the test proves nothing.
"""

import hashlib
from datetime import UTC, datetime

from sqlalchemy import select

from app import catalogue
from app.tables import decisions, findings, scans

SCANS = 200  # the latest of an API; older ones no longer count
UNDOCUMENTED = {"undocumented_data", "undocumented_open", "undocumented_closed", "public_description"}


def key(family: str, method: str, path: str) -> str:
    return hashlib.sha256(f"{family} {method} {path}".encode()).hexdigest()[:16]


def judged(scan: dict, finding: dict) -> bool:
    """Whether this scan could have found the finding again."""
    if finding["test"].startswith("zap-"):
        # ZAP does not say what it skipped, so only complete scans count.
        return scan["reason"] is None and (scan["allow_writes"] or finding["method"] == "GET")
    test, where = finding["test"], (finding["method"], finding["path"])
    if test in UNDOCUMENTED:
        test, where = "undocumented_open", ("GET", "/")
    return any(
        (c["test"], c["method"], c["path"], c["outcome"] != "not_tested") == (test, *where, True)
        for c in scan["coverage"]
    )


def merge(history: list[dict], found: dict, decided: dict[str, dict]) -> list[dict]:
    """`history` holds finished scans, oldest first. `found` maps a scan's ID to its findings."""
    issues: dict[str, dict] = {}
    # What is open: for each issue, the findings by (route, test) that nothing has refuted.
    open_: dict[str, dict[tuple, dict]] = {}
    for scan in history:
        here = {}
        for f in found.get(scan["id"], []):
            name = key(catalogue.family(f), f["method"], f["path"])
            here.setdefault(name, {})[scan["route"], f["test"]] = f
        for name, live in open_.items():
            for where, f in list(live.items()):
                if where[0] != scan["route"] or f["test"].startswith("zap-") != (scan["tool"] == "zap"):
                    continue
                if where not in here.get(name, {}) and judged(scan, f):
                    del live[where]
        for name, hits in here.items():
            first = next(iter(hits.values()))
            issue = issues.setdefault(
                name, {"key": name, "method": first["method"], "path": first["path"],
                       "first_seen": scan["finished_at"], "tools": set()},
            )  # fmt: skip
            issue["last_seen"] = scan["finished_at"]
            issue["tools"].add(scan["tool"])
            issue["latest"] = {**issue.get("latest", {}), **hits}
            open_.setdefault(name, {}).update(hits)
    now = datetime.now(UTC)
    result = []
    for name, issue in issues.items():
        live = open_[name]
        shown = [catalogue.describe(f) for f in (live or issue["latest"]).values()]
        # Our own words first, because they name the cause; then the more severe.
        best = max(shown, key=lambda d: (d["confirmed"], d["test"] in catalogue.TESTS, d["score"] or 0))
        decision = decided.get(name)
        status = "open" if live else "fixed"
        if live and decision and decision["until"] > now:
            status = decision["decision"]
        del issue["latest"]
        result.append({
            **issue, "tools": sorted(issue["tools"]), "status": status,
            "routes": sorted({route for route, _ in live}),
            "confirmed": any(d["confirmed"] for d in shown),
            **{k: best[k] for k in ("owasp", "title", "severity", "score", "vector", "cwe", "remedy", "evidence")},
            "tests": sorted({d["test"] for d in shown}),
            "decision": {k: decision[k] for k in ("decision", "reason", "until", "decided_by")} if decision else None,
        })  # fmt: skip
    rank = list(catalogue.SEVERITIES)
    result.sort(
        key=lambda i: (i["status"] != "open", not i["confirmed"], rank.index(i["severity"]), i["path"])
    )
    return result


async def of_api(c, api_id) -> list[dict]:
    columns = [
        scans.c[n] for n in ("id", "tool", "route", "reason", "allow_writes", "coverage", "finished_at")
    ]
    done = select(*columns).where(scans.c.api_id == api_id, scans.c.state == "done")
    rows = (await c.execute(done.order_by(scans.c.finished_at.desc()).limit(SCANS))).mappings().all()
    history = [dict(r) for r in reversed(rows)]
    found: dict = {}
    for f in (
        await c.execute(select(findings).where(findings.c.scan_id.in_([s["id"] for s in history])))
    ).mappings():
        found.setdefault(f["scan_id"], []).append(dict(f))
    mine = select(decisions).where(decisions.c.api_id == api_id)
    decided = {d["issue"]: dict(d) for d in (await c.execute(mine)).mappings()}
    return merge(history, found, decided)
