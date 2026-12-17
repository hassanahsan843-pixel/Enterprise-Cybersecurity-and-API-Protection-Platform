"""Usage: python -m lab.attack_simulator seed | attack | degraded <case>"""

import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import httpx

from lab.attack_simulator import seed
from lab.attack_simulator.world import GATEWAY, http, identity, operator, scenarios, seen, tenants, wait_until

failures = 0
BANK_A = {"Host": "bank-a.lab.test"}


def report(name: str, problems: list[str], note: str = "") -> None:
    global failures
    failures += bool(problems)
    print(f"{'FAIL' if problems else 'PASS'}  {name:<46} {'; '.join(problems) or note}", flush=True)


def send(base: str, s: dict, headers: dict) -> httpx.Response:
    content = s.get("body") or ("x" * s["fill"] if "fill" in s else None)
    extra = {"Content-Type": "application/json"} if content else {}
    return http.request(
        s.get("method", "GET"),
        base + s["path"],
        json=s.get("json"),
        content=content,
        headers={**headers, **extra, **s.get("headers", {})},
    )


def analysts() -> dict[str, httpx.Client]:
    return {slug: operator("security_analyst", tid) for slug, tid in tenants().items()}


def event_for(analyst: httpx.Client, request_id: str) -> dict:
    def find():
        return analyst.get("/events", params={"request_id": request_id}).raise_for_status().json()

    return wait_until(find, seconds=10, what=f"event for request {request_id}")[0]


def attack_once(s: dict, desk: dict[str, httpx.Client]) -> None:
    tenant = s.get("host", "bank-a")
    upstream = s.get("upstream", f"{tenant}-customer")
    headers, problems = identity(s["as"]), []

    if "direct" in s:
        reply = send(f"http://{upstream}:8000", s, headers)
        if reply.status_code != s["direct"] or s.get("leaks", "") not in reply.text:
            problems.append(f"weakness not shown directly: {reply.status_code} {reply.text[:80]}")

    before = seen(upstream)
    reply = send(GATEWAY, s, {"Host": f"{tenant}.lab.test", **headers})
    arrived = seen(upstream) - before
    allowed = s["reason"] == "ALLOWED"
    if reply.status_code != s["expect"]:
        problems.append(f"status {reply.status_code}, expected {s['expect']}")
    if arrived != int(allowed):
        problems.append(f"backend received {arrived} requests")
    if s.get("hides") and s["hides"] in reply.text:
        problems.append("internal details leaked")
    if request_id := reply.headers.get("x-request-id"):
        event = event_for(desk[tenant], request_id)
        if (event["reason_code"], event["action"]) != (s["reason"], "ALLOWED" if allowed else "BLOCKED"):
            problems.append(f"event says {event['action']} {event['reason_code']}")
        if event["status_code"] != reply.status_code:
            problems.append(f"event status {event['status_code']}")
    else:
        problems.append("no request ID")
    report(s["name"], problems, f"{reply.status_code} {s['reason']}")


def protocol_attacks(desk: dict[str, httpx.Client]) -> None:
    """Requests no HTTP library would send. Envoy refuses them before the gateway."""
    host = "Host: bank-a.lab.test\r\n"
    both = "Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
    cases = {
        "Conflicting body lengths": f"POST /api/v1/payments HTTP/1.1\r\n{host}{both}",
        "Encoded slash in path": f"GET /api/v1/accounts%2facc-1002 HTTP/1.1\r\n{host}\r\n",
        "Underscore header": f"GET /api/v1/branches HTTP/1.1\r\n{host}x_user: admin\r\n\r\n",
    }
    platform = operator("super_admin")

    def logged() -> int:
        # If Envoy stopped before reading the host, the event belongs to no tenant.
        mine = desk["bank-a"].get("/events/statistics").raise_for_status().json()["counts"]
        nobody = platform.get("/platform/events").raise_for_status().json()
        return sum(c["count"] for c in mine if c["reason_code"] == "PROTOCOL_ERROR") + sum(
            e["reason_code"] == "PROTOCOL_ERROR" for e in nobody
        )

    for name, payload in cases.items():
        before, events = seen("bank-a-customer"), logged()
        with socket.create_connection(("envoy", 8080), 5) as s:
            s.settimeout(5)
            s.sendall(payload.encode())
            reply = s.recv(200)
        problems = []
        if arrived := seen("bank-a-customer") - before:
            problems.append(f"backend received {arrived} requests")
        if reply and not reply.startswith(b"HTTP/1.1 400"):
            problems.append(f"unexpected reply {reply[:40]!r}")
        wait_until(lambda n=events: logged() > n, seconds=10, what=f"event for '{name}'")
        report(name, problems, "refused by Envoy, event recorded")


def abandoned_upload(desk: dict[str, httpx.Client]) -> None:
    """Only headers arrive, so nothing may reach the backend or count as allowed."""
    auth = identity("customer-100", sub=f"gone-{uuid4()}")["Authorization"]
    head = f"POST /api/v1/payments HTTP/1.1\r\nHost: bank-a.lab.test\r\nAuthorization: {auth}\r\n"
    before = seen("bank-a-customer")
    with socket.create_connection(("envoy", 8080), 5) as s:
        s.sendall(f"{head}Content-Type: application/json\r\nContent-Length: 50\r\n\r\n{{".encode())
        time.sleep(0.5)

    def found():
        params = {"reason_code": "BODY_INCOMPLETE"}
        return desk["bank-a"].get("/events", params=params).raise_for_status().json()

    event = wait_until(found, seconds=10, what="event for an abandoned upload")[0]
    problems = [] if event["action"] == "BLOCKED" else [f"event says {event['action']}"]
    if seen("bank-a-customer") != before:
        problems.append("a request reached the backend")
    report("Client leaves while sending its body", problems, "nothing forwarded, event recorded")


def no_unexplained_events(desk: dict[str, httpx.Client]) -> None:
    """Every event must say why, and Envoy must not have answered uninspected."""
    found = operator("super_admin").get("/platform/events").raise_for_status().json()
    for analyst in desk.values():
        found += analyst.get("/events", params={"limit": 200}).raise_for_status().json()
    bad = {e["reason_code"] for e in found} & {"", "UNINSPECTED", "PROCESSOR_FAILED", "BODY_UNEXPECTED"}
    report("Every event has a known reason", [f"found {bad}"] if bad else [], f"{len(found)} events")


def shared_rate_limit(desk: dict[str, httpx.Client]) -> None:
    body = {"from_account": "acc-1001", "to_account": "acc-1003", "amount": 1}
    # A new subject each run, so an earlier run has not used up its limit.
    headers = BANK_A | identity("customer-100", sub=f"burst-{uuid4()}")

    def pay(_):
        # A new connection each time spreads requests over both replicas.
        return httpx.post(f"{GATEWAY}/api/v1/payments", json=body, headers=headers, timeout=10)

    before = seen("bank-a-customer")
    with ThreadPoolExecutor(20) as pool:
        replies = list(pool.map(pay, range(60)))
    codes = [r.status_code for r in replies]
    ok, limited = codes.count(201), codes.count(429)
    gateways = {event_for(desk["bank-a"], r.headers["x-request-id"])["gateway_id"] for r in replies}
    problems = []
    # 10 at once, plus at most one refilled while the burst runs.
    if not 10 <= ok <= 11 or ok + limited != 60:
        problems.append(f"{ok} allowed, {limited} limited, codes {set(codes)}")
    if seen("bank-a-customer") - before != ok:
        problems.append("backend count differs")
    if len(gateways) < 2:
        problems.append(f"only {len(gateways)} replica took part")
    if not all(r.headers.get("retry-after") for r in replies if r.status_code == 429):
        problems.append("no Retry-After")
    note = f"{ok} allowed, {limited} limited, {len(gateways)} replicas"
    report("60 payments at once, limit 10 (spec 6)", problems, note)


def api_key_lifecycle() -> None:
    admin = operator("security_admin", tenants()["bank-a"])
    body = {"name": "Nightly report", "roles": ["reporting"]}
    made = admin.post("/credentials", json=body).raise_for_status().json()
    key = made["key"]

    def use(value: str, host: str = "bank-a") -> int:
        headers = {"Host": f"{host}.lab.test", "X-Api-Key": value}
        return http.get(f"{GATEWAY}/api/v1/accounts/acc-1002", headers=headers).status_code

    def settle(code: int) -> None:
        wait_until(lambda: all(use(key) == code for _ in range(12)), what=f"API key to return {code}")

    settle(200)
    problems = []
    if use(key, "bank-b") != 401:
        problems.append("key works at another tenant")
    if use(key[:-1] + ("1" if key[-1] == "0" else "0")) != 401:
        problems.append("altered key accepted")
    admin.post(f"/credentials/{made['id']}/revoke").raise_for_status()
    settle(401)
    if any({"key", "secret_hash"} & c.keys() for c in admin.get("/credentials").json()):
        problems.append("secret is readable")
    report("API key: valid, other tenant, altered, revoked", problems, "200, 401, 401, 401")


def operator_boundaries() -> None:
    ids, problems = tenants(), []
    analyst = operator("security_analyst", ids["bank-a"])
    policy = analyst.get("/policies").json()[0]["id"]
    if analyst.post(f"/policies/{policy}/disable").status_code != 403:
        problems.append("analyst changed a policy")
    if operator("security_admin", ids["bank-b"]).post(f"/policies/{policy}/disable").status_code != 404:
        problems.append("another tenant's admin reached the policy")
    if httpx.get(f"{analyst.base_url}policies", headers=identity("bank-admin")).status_code != 401:
        problems.append("bank token accepted by the control plane")
    report("Policy change without permission (spec 14)", problems, "403, 404, 401")


def attack() -> None:
    desk = analysts()
    for s in scenarios["scenarios"]:
        attack_once(s, desk)
    protocol_attacks(desk)
    api_key_lifecycle()
    operator_boundaries()
    abandoned_upload(desk)
    shared_rate_limit(desk)
    no_unexplained_events(desk)


def degraded(case: str) -> None:
    """Behaviour while a dependency is stopped. scripts/dev.py stops it."""
    me = BANK_A | identity("customer-200")
    body = {"from_account": "acc-1002", "to_account": "acc-1001", "amount": 1}

    def read(account: str, headers: dict) -> int:
        return http.get(f"{GATEWAY}/api/v1/accounts/{account}", headers=headers).status_code

    def pay() -> int:
        return http.post(f"{GATEWAY}/api/v1/payments", json=body, headers=me).status_code

    def expect(name: str, got: int, *wanted: int) -> None:
        report(f"[{case} down] {name}", [] if got in wanted else [f"got {got}, wanted {wanted}"], str(got))

    if case == "redis":
        began = time.monotonic()
        expect("critical route is refused", pay(), 503)
        took = time.monotonic() - began
        report("[redis down] the refusal is quick", [] if took < 0.5 else [f"{took:.2f}s"], f"{took:.2f}s")
        expect("standard route uses the local limit", read("acc-1002", me), 200)
        expect("authorization still enforced", read("acc-1001", me), 403)
    elif case == "control-plane":
        expect("allowed request still works", read("acc-1002", me), 200)
        expect("authorization still enforced", read("acc-1001", me), 403)
        expect("authentication still enforced", read("acc-1001", BANK_A | identity("expired")), 401)
    elif case == "gateway":
        before = seen("bank-a-customer")
        expect("no decision, no access", read("acc-1002", me), 500, 503, 504)
        branches = http.get(f"{GATEWAY}/api/v1/branches", headers=BANK_A).status_code
        expect("public endpoint is closed too", branches, 500, 503, 504)
        expect("requests that reached the backend", seen("bank-a-customer") - before, 0)
    elif case == "recovered":
        wait_until(lambda: read("acc-1002", me) == 200 and pay() in (201, 429), 40, "recovery")
        report("service recovered", [])
    else:
        raise SystemExit(__doc__)


match sys.argv[1:]:
    case ["seed"]:
        seed.main()
    case ["attack"]:
        attack()
    case ["degraded", which]:
        degraded(which)
    case _:
        raise SystemExit(__doc__)
if failures:
    raise SystemExit(f"{failures} check(s) failed")
