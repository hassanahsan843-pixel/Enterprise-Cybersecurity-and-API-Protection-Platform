"""Scans both banks, directly and through the gateway, and scores the scanner."""

from pathlib import Path
from uuid import uuid4

import httpx
import yaml

from lab.attack_simulator.world import http, identity, operator, seen, wait_until

PLANTED = yaml.safe_load((Path(__file__).parent.parent / "planted.yaml").read_text(encoding="utf-8"))
PROOF = "/_lab/proof"


def account(name: str, roles: list[str], sub: str | None = None, **objects) -> dict:
    headers = {k.lower(): v for k, v in identity(name, sub=sub).items()}
    return {"headers": headers, "roles": roles, "objects": objects}


def people(bank: str) -> dict:
    """Test logins. Bank A's are new each time, so that earlier scans used up no limits."""
    mine = {"account_id": "acc-1001", "customer_id": "cust-100", "from_account": "acc-1001"}
    mine |= {"to_account": "acc-1003", "report_id": "rep-1"}
    theirs = {"account_id": "acc-1002", "customer_id": "cust-200", "from_account": "acc-1002"}
    theirs |= {"to_account": "acc-1001", "report_id": "rep-2"}
    if bank == "bank-b":
        return {  # this bank compares the login itself with the owner, so no new names
            "user_a": account("bank-b-customer", ["customer"], **mine),
            "user_b": account("bank-b-customer-200", ["customer"], **theirs),
            "admin": account("bank-b-admin", ["bank_admin"], account_id="acc-1001"),
            "outsider": account("customer-100", ["customer"]),
        }
    new = uuid4().hex[:8]
    return {
        "user_a": account("customer-100", ["customer"], f"scan-a-{new}", **mine),
        "user_b": account("customer-200", ["customer"], f"scan-b-{new}", **theirs),
        "admin": account("senior-admin", ["bank_admin"], f"scan-admin-{new}", account_id="acc-1001"),
        "outsider": account("bank-b-customer", ["customer"]),
    }


def start(who: httpx.Client, api: str, bank: str, route: str, **more) -> httpx.Response:
    body = {"api_id": api, "route": route, "allow_writes": True, "identities": people(bank)} | more
    return who.post("/scans", json=body)


def finished(who: httpx.Client, scan: str, seconds: int = 240) -> dict:
    def done():
        result = who.get(f"/scans/{scan}").raise_for_status().json()
        return result if result["state"] not in ("queued", "running") else None

    return wait_until(done, seconds=seconds, what="the scan")


def where(finding: dict) -> str:
    return f"{finding['method']} {finding['path']}"


def high(result: dict) -> list[str]:
    """Confirmed findings that a bank must not have."""
    found = [f for f in result["findings"] if f["confirmed"] and f["severity"] in ("HIGH", "CRITICAL")]
    return [f"{f['test']} at {where(f)}" for f in found]


# What must have been judged through the gateway. "Nothing found" is worth nothing
# if the tests could not run.
CORE = {
    "customer": {
        "object_read",
        "object_change",
        "no_login",
        "forged_token",
        "sensitive_reply",
        "limit_ignored",
    },
    "admin": {"function_read", "function_change", "no_login", "forged_token", "sensitive_reply"},
}


def unjudged(upstream: str, result: dict) -> list[str]:
    judged = {c["test"] for c in result["coverage"] if c["outcome"] != "not_tested"}
    return [f"{test} could not judge" for test in sorted(CORE[upstream[7:]] - judged)]


def judged(result: dict) -> str:
    return f"{sum(c['outcome'] != 'not_tested' for c in result['coverage'])} tests could judge"


def permission(report, who: httpx.Client, upstream: str, api: str) -> None:
    """A backend is scanned only with permission that its owner has proven."""
    bank, problems = upstream[:6], []
    who.delete(f"/scan-targets/{upstream}")  # from an earlier run
    http.put(f"https://{upstream}:8000{PROOF}", json={"token": ""}).raise_for_status()
    before = seen(upstream)
    if (status := start(who, api, bank, "direct").status_code) != 409:
        problems.append(f"accepted without permission: {status}")
    token = who.post("/scan-targets", json={"upstream": upstream}).raise_for_status().json()["token"]
    result = finished(who, start(who, api, bank, "direct").raise_for_status().json()["id"])
    if (result["state"], result["reason"]) != ("failed", "NOT_PROVEN"):
        problems.append(f"scanned without proof: {result['state']} {result['reason']}")
    if arrived := seen(upstream) - before:
        problems.append(f"{arrived} requests arrived")
    http.put(f"https://{upstream}:8000{PROOF}", json={"token": token}).raise_for_status()
    report(f"No scan without proof: {upstream}", problems, "refused, and no test was sent")


def emergency_stop(report, who: httpx.Client, api: str) -> None:
    platform, problems = operator("platform-admin"), []
    scan = start(who, api, "bank-a", "direct").raise_for_status().json()["id"]
    wait_until(lambda: who.get(f"/scans/{scan}").json()["requests"] > 5, what="the scan to begin")
    platform.put("/platform/scanning", json={"enabled": False}).raise_for_status()
    try:
        result = finished(who, scan)
        if (result["state"], result["reason"]) != ("cancelled", "SWITCHED_OFF"):
            problems.append(f"{result['state']} {result['reason']}")
        before = seen("bank-a-customer")
        wait_until(lambda: start(who, api, "bank-a", "direct").status_code == 409, what="a refusal")
        if seen("bank-a-customer") != before:
            problems.append("requests still arrive")
    finally:
        platform.put("/platform/scanning", json={"enabled": True}).raise_for_status()
    report("Emergency stop ends a running scan", problems, f"after {result['requests']} requests")


def score(report, upstream: str, result: dict) -> None:
    """Planted weaknesses against findings. A miss fails the test."""
    confirmed = {(f["test"], where(f)) for f in result["findings"] if f["confirmed"]}
    planted = {(p["test"], p["at"]): p for p in PLANTED[upstream]}
    for key, p in planted.items():
        print(f"      {'hit ' if key in confirmed else 'MISS'} {p['owasp']:<6} {p['what']}")
    for test, at in sorted(confirmed - planted.keys()):
        print(f"      also        {test:<20} {at}")
    for f in result["findings"]:
        if not f["confirmed"]:
            print(f"      unconfirmed {f['test']:<20} {where(f)}")
    missed = [p["what"] for key, p in planted.items() if key not in confirmed]
    note = f"{len(planted) - len(missed)} of {len(planted)} planted weaknesses, {result['requests']} requests"
    report(f"Scan of {upstream}", missed, note)


def zap(report, who: httpx.Client, upstream: str, api: str) -> None:
    """OWASP ZAP on the same backend. What it misses is printed, and is not a failure."""
    started = start(who, api, upstream[:6], "direct", tool="zap", max_requests=5000)
    result = finished(who, started.raise_for_status().json()["id"], 900)
    problems = [] if result["state"] == "done" else [f"{result['state']} {result['reason']}"]
    note = f"{result['requests']} requests, {len(result['findings'])} findings, ended by {result['reason'] or 'itself'}"
    report(f"ZAP scan of {upstream}", problems, note)
    for f in result["findings"]:
        print(f"      {f['severity']:<7} {f['title']:<45} {where(f)} confirmed={f['confirmed']}")
    if upstream not in PLANTED or problems:
        return
    here = {(f["test"], where(f)) for f in result["findings"]}
    issues = who.get(f"/apis/{api}/issues").raise_for_status().json()
    both = 0
    for p in PLANTED[upstream]:
        # The platform joined the findings of both, so its list says who found what.
        hit = any(
            where(i) == p["at"] and p["test"] in i["tests"] and any((t, p["at"]) in here for t in i["tests"])
            for i in issues
        )
        both += hit
        print(f"      {'ZAP too ' if hit else 'only we '} {p['owasp']:<6} {p['what']}")
    print(f"      ZAP found {both} of {len(PLANTED[upstream])} planted weaknesses")


def reports(report, who: httpx.Client, api: str) -> None:
    """The three reports agree with the list of issues."""
    issues = who.get(f"/apis/{api}/issues").raise_for_status().json()
    got = {f: who.get(f"/apis/{api}/report", params={"format": f}) for f in ("html", "json", "sarif")}
    problems = [f"{f}: {r.status_code}" for f, r in got.items() if r.status_code != 200]
    if not problems:
        unfixed = {i["key"] for i in issues if i["status"] != "fixed"}
        listed = got["sarif"].json()["runs"][0]["results"]
        if {r["partialFingerprints"]["aegisIssue/v1"] for r in listed} != unfixed:
            problems.append("SARIF lists other issues")
        if got["html"].text.count("<article") != len(unfixed):
            problems.append("HTML lists other issues")
        if {i["key"] for i in got["json"].json()["issues"]} != {i["key"] for i in issues}:
            problems.append("JSON lists other issues")
    report("Reports as HTML, JSON and SARIF", problems, f"{len(issues)} issues")


def main(report) -> None:
    clients = {bank: operator(f"{bank}-admin") for bank in ("bank-a", "bank-b")}
    results: dict[tuple, dict] = {}
    apis = {}
    for bank, who in clients.items():
        for api in who.get("/apis").raise_for_status().json():
            if api["name"] in ("customer-api", "admin-api"):
                apis[api["upstream"]] = api["id"]
    for upstream, api in apis.items():
        bank = upstream[:6]
        who = clients[bank]
        permission(report, who, upstream, api)
        for route in ("direct", "gateway"):
            scan = start(who, api, bank, route).raise_for_status().json()["id"]
            result = results[upstream, route] = finished(who, scan)
            if result["state"] != "done" or result["reason"]:
                report(f"Scan of {upstream}", [f"{result['state']} {result['reason']}"])
        direct, gateway = results[upstream, "direct"], results[upstream, "gateway"]
        if bank == "bank-a":
            score(report, upstream, direct)
            url = f"/scans/{direct['id']}/comparison"
            diff = who.get(url, params={"other": gateway["id"]}).raise_for_status().json()
            stopped, left, new = (len(diff[k]) for k in ("only_first", "both", "only_second"))
            note = f"{stopped} of {stopped + left} findings gone, {new} new"
        else:
            report(
                f"Secured {upstream} scanned directly",
                high(direct),
                f"no confirmed high finding; {judged(direct)}",
            )
            note = "no confirmed high finding"
        problems = high(gateway) + unjudged(upstream, gateway)
        report(f"{upstream} through the gateway", problems, f"{note}; {judged(gateway)}")
        for f in gateway["findings"]:
            print(f"      left: {f['severity']:<7} {f['test']:<20} {where(f)} confirmed={f['confirmed']}")
    emergency_stop(report, clients["bank-a"], apis["bank-a-customer"])
    for upstream in ("bank-a-customer", "bank-b-customer"):
        zap(report, clients[upstream[:6]], upstream, apis[upstream])
    reports(report, clients["bank-a"], apis["bank-a-customer"])
