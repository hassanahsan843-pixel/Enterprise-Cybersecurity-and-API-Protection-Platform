"""Reports about one API: JSON for programs, HTML for people, SARIF for code hosts."""

from html import escape

from app import catalogue

HEADERS = {
    # The page needs nothing from anywhere and runs no scripts.
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
}
STYLE = """
body { font: 15px/1.5 system-ui, sans-serif; color: #1a1f2b; background: #fff; max-width: 62rem; margin: 2rem auto;
  padding: 0 1rem }
h1, h2 { line-height: 1.2 } h2 { margin-top: 2.5rem }
table { border-collapse: collapse; width: 100% } th, td { text-align: left; padding: .4rem .6rem .4rem 0;
  border-bottom: 1px solid #d8dce5; vertical-align: top }
code { font-size: .92em; overflow-wrap: anywhere } .muted { color: #5a6275 }
article { border: 1px solid #d8dce5; border-left: 5px solid #8a93a6; border-radius: 4px; padding: .8rem 1rem;
  margin: 1rem 0; break-inside: avoid } article h3 { margin: 0 0 .3rem } article p { margin: .3rem 0 }
.CRITICAL { border-left-color: #8b1030 } .HIGH { border-left-color: #c8372d } .MEDIUM { border-left-color: #c77700 }
.LOW { border-left-color: #3d6fb4 }
"""


def build(api: dict, issues: list[dict], history: list[dict], posture: dict, made_at) -> dict:
    """Everything a report says. The other formats show only what is in here."""
    latest: dict[tuple, dict] = {}
    for scan in history:  # oldest first
        latest[scan["tool"], scan["route"]] = scan
    untested = [
        {"tool": tool, "route": route, **{k: c[k] for k in ("test", "method", "path", "reason")}}
        for (tool, route), scan in sorted(latest.items())
        for c in scan["coverage"]
        if c["outcome"] == "not_tested" and c["reason"] != "NOT_APPLICABLE"
    ]
    active = [i for i in issues if i["status"] == "open"]
    return {
        "api": {k: api[k] for k in ("id", "name", "upstream", "environment", "classification")},
        "made_at": made_at,
        "score": posture["score"],
        "deductions": posture["deductions"],
        "summary": {
            "confirmed": {
                s: sum(i["confirmed"] and i["severity"] == s for i in active) for s in catalogue.SEVERITIES
            },
            "unconfirmed": sum(not i["confirmed"] for i in active),
            "accepted": sum(i["status"] == "accepted" for i in issues),
            "false_positive": sum(i["status"] == "false_positive" for i in issues),
            "fixed": sum(i["status"] == "fixed" for i in issues),
        },
        "scans": [
            {k: scan[k] for k in ("id", "tool", "route", "allow_writes", "requests", "reason", "finished_at")}
            for scan in latest.values()
        ],
        "issues": issues,
        "not_tested": untested,
    }


def _issue(i: dict) -> str:
    e = {k: escape(str(i[k])) for k in ("title", "severity", "owasp", "method", "path", "remedy")}
    known = "confirmed" if i["confirmed"] else "not confirmed"
    score = f" · CVSS {i['score']}" if i["score"] else ""
    facts = [f"found by {escape(' and '.join(i['tools']))}"]
    if i["routes"]:
        facts.append(
            "present "
            + " and ".join("directly" if r == "direct" else "through the gateway" for r in i["routes"])
        )
    evidence = i["evidence"]
    if evidence.get("identity"):
        facts.append(f"as {escape(evidence['identity'])}")
    if evidence.get("fields"):
        facts.append("fields: " + ", ".join(escape(f) for f in evidence["fields"]))
    decision = ""
    if i["decision"] and i["status"] in ("accepted", "false_positive"):
        d = i["decision"]
        words = "Risk accepted" if i["status"] == "accepted" else "Judged a false alarm"
        decision = f"<p>{words} until {escape(str(d['until'])[:10])}: {escape(d['reason'])}</p>"
    return (
        f'<article class="{e["severity"]}"><h3>{e["title"]}</h3>'
        f"<p><code>{e['method']} {e['path']}</code></p>"
        f'<p class="muted">{e["severity"]}{score} · {e["owasp"]} · {known} · {"; ".join(facts)}</p>'
        f"<p>{e['remedy']}</p>{decision}</article>"
    )


def _table(head: list[str], rows: list[list]) -> str:
    cells = "".join(f"<th>{escape(h)}</th>" for h in head)
    body = "".join("<tr>" + "".join(f"<td>{escape(str(v))}</td>" for v in row) + "</tr>" for row in rows)
    return f"<table><tr>{cells}</tr>{body}</table>"


def html(r: dict) -> str:
    name, s = escape(r["api"]["name"]), r["summary"]
    active = [i for i in r["issues"] if i["status"] == "open"]
    proven, guesses = [i for i in active if i["confirmed"]], [i for i in active if not i["confirmed"]]
    parts = [
        f'<!doctype html><html lang="en"><meta charset="utf-8"><title>Security report: {name}</title>',
        f"<style>{STYLE}</style><h1>Security report: {name}</h1>",
        (
            f'<p class="muted">{escape(str(r["made_at"])[:16])} UTC · backend {escape(r["api"]["upstream"])} · '
            f"{escape(r['api']['environment'])}</p>"
        ),
        f"<p><strong>Security score: {r['score']} of 100.</strong> "
        + ", ".join(f"{n} {sev.lower()}" for sev, n in s["confirmed"].items() if n)
        + (" confirmed. " if any(s["confirmed"].values()) else "No confirmed weakness. ")
        + f"{s['unconfirmed']} not confirmed, {s['accepted']} accepted, {s['fixed']} fixed.</p>",
    ]
    if not r["scans"]:
        parts.append(
            "<p><strong>This API has not been scanned.</strong> The score uses its configuration only.</p>"
        )
    sections = [
        ("Confirmed", proven),
        ("Not confirmed", guesses),
        (
            "Accepted or false alarms",
            [i for i in r["issues"] if i["status"] in ("accepted", "false_positive")],
        ),
    ]
    for title, some in sections:
        if some:
            parts.append(f"<h2>{title}</h2>" + "".join(_issue(i) for i in some))
    if fixed := [i for i in r["issues"] if i["status"] == "fixed"]:
        rows = [[i["title"], f"{i['method']} {i['path']}", str(i["last_seen"])[:10]] for i in fixed]
        parts.append("<h2>Fixed</h2>" + _table(["Weakness", "Where", "Last seen"], rows))
    if r["deductions"]:
        rows = [[f"-{d['points']}", d["reason"], d["count"], d["remedy"]] for d in r["deductions"]]
        parts.append("<h2>What lowers the score</h2>" + _table(["Points", "Cause", "Cases", "Remedy"], rows))
    if r["scans"]:
        rows = [
            [
                c["tool"],
                c["route"],
                "yes" if c["allow_writes"] else "no",
                c["requests"],
                str(c["finished_at"])[:16],
            ]
            for c in r["scans"]
        ]
        parts.append(
            "<h2>Latest scans</h2>"
            + _table(["Tool", "Route", "Changes tested", "Requests", "Finished"], rows)
        )
    if r["not_tested"]:
        rows = [[f"{c['method']} {c['path']}", c["test"], c["route"], c["reason"]] for c in r["not_tested"]]
        parts.append(
            "<h2>Not tested</h2><p>Nothing is known about these.</p>"
            + _table(["Where", "Test", "Route", "Why"], rows)
        )
    return "".join(parts) + "</html>"


def sarif(r: dict) -> dict:
    """SARIF 2.1.0. Fixed issues are left out, as code hosts expect."""
    level = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning"}
    rules, results = {}, []
    for i in (i for i in r["issues"] if i["status"] != "fixed"):
        rule = i["tests"][0]
        rules.setdefault(rule, {
            "id": rule, "name": rule, "shortDescription": {"text": i["title"]}, "help": {"text": i["remedy"]},
            "properties": {"tags": ["security", i["owasp"]]},
        })  # fmt: skip
        if i["score"]:
            rules[rule]["properties"]["security-severity"] = str(i["score"])
        place = f"{i['method']} {i['path']}"
        result = {
            "ruleId": rule, "level": level.get(i["severity"], "note"),
            "message": {"text": f"{i['title']}: {place}" + ("" if i["confirmed"] else " (not confirmed)")},
            "locations": [{
                # Not a file of the project, so the specification stands in for it.
                "physicalLocation": {"artifactLocation": {"uri": "openapi.json"}, "region": {"startLine": 1}},
                "logicalLocations": [{"fullyQualifiedName": place, "kind": "resource"}],
            }],
            "partialFingerprints": {"aegisIssue/v1": i["key"]},
        }  # fmt: skip
        if i["status"] in ("accepted", "false_positive"):
            reason = i["decision"]["reason"]
            result["suppressions"] = [{"kind": "external", "status": "accepted", "justification": reason}]
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "Aegis", "rules": list(rules.values())}}, "results": results}],
    }  # fmt: skip
