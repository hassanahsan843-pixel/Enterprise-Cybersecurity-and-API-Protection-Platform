"""Usage: python -m lab.attack_simulator seed | attack | degraded <case> [<run>]"""

import hashlib
import os
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from lab.attack_simulator import login, seed
from lab.attack_simulator.world import GATEWAY, http, identity, operator, scenarios, seen, wait_until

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
    return {slug: operator(f"{slug}-analyst") for slug in ("bank-a", "bank-b")}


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
    if arrived != s.get("arrives", int(allowed)):
        problems.append(f"backend received {arrived} requests")
    if s.get("hides") and s["hides"] in reply.text:
        problems.append(f"the reply contains {s['hides']}")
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
    platform = operator("platform-admin")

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
    found = operator("platform-admin").get("/platform/events").raise_for_status().json()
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
    admin = operator("bank-a-admin")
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


def operator_login() -> None:
    """Attacks on the login, through the real identity provider."""
    good = login.Browser()
    callback = good.sign_in("bank-a-analyst")
    cookie = good.http.cookies.get("aegis_login")
    page = good.open(callback)
    codes = {}
    late = login.Browser()
    late.http.cookies.set("aegis_login", cookie)
    codes["code used twice"] = late.open(callback).status_code
    codes["code in another browser"] = (
        login.Browser().open(login.Browser().sign_in("bank-a-admin")).status_code
    )
    codes["no invitation"] = login.Browser().log_in("stranger").status_code - 2  # 403
    for name, options in {"wrong one-time code": {"code": "000000"}, "no second factor yet": {}}.items():
        who = "newcomer" if name == "no second factor yet" else "bank-b-analyst"
        if login.Browser().sign_in(who, **options):
            codes[name] = "logged in"
    problems = [f"{n}: {c}" for n, c in codes.items() if c != 401]
    for name, change in {
        "other redirect": {"redirect_uri": "https://evil.test/"},
        "no PKCE": {"code_challenge": None, "code_challenge_method": None},
    }.items():
        reply = login.Browser().start(**change)
        sent = reply.headers.get("location", "")
        if reply.status_code != 400 and "error=invalid_request" not in sent:
            problems.append(f"{name}: {reply.status_code}")
    form = {
        "client_id": "aegis-console",
        "client_secret": os.environ["AEGIS_OIDC_CLIENT_SECRET"],
        "grant_type": "password",
        "username": "bank-a-admin",
        "password": os.environ["AEGIS_LAB_PASSWORD"],
    }
    if http.post(f"{login.PROVIDER}/realms/aegis/protocol/openid-connect/token", data=form).is_success:
        problems.append("password grant is open")
    if page.status_code != 200 or page.json()["role"] != "security_analyst":
        problems.append(f"a correct login failed: {page.status_code}")
    report("Operator login (password, code, invitation)", problems, "only the full login works")

    # Another login: Keycloak itself dropped the one whose code was used twice.
    good, problems = login.Browser(), []
    if good.log_in("bank-b-reviewer").status_code != 200:
        problems.append("the second login failed")
    began = time.monotonic()
    login.end_everywhere("bank-b-reviewer")
    wait_until(
        lambda: good.open(f"{login.CONTROL}/auth/me").status_code == 401, what="logout at the provider"
    )
    report("Logout at the provider ends the session", problems, f"{time.monotonic() - began:.1f}s")


def operator_boundaries() -> None:
    problems = []
    admin = operator("bank-a-admin")
    policy = admin.get("/policies").json()[0]
    path = f"/policies/{policy['id']}"
    # Try to switch a protection off alone.
    body = {"definition": policy["definition"], "enabled": False, "reason": "attack by one administrator"}
    made = admin.post(f"{path}/versions", json=body).raise_for_status().json()
    version, approval = f"{path}/versions/{made['version']}", {"content_hash": made["content_hash"]}
    analyst = operator("bank-a-analyst")
    foreign = operator("bank-b-reviewer")
    attempts = {
        "activate without approval": (admin.post(f"{version}/activate"), 409),
        "approve own change": (admin.post(f"{version}/approve", json=approval), 409),
        "analyst approves": (analyst.post(f"{version}/approve", json=approval), 403),
        "other tenant approves": (foreign.post(f"{version}/approve", json=approval), 404),
        "use another bank's backend": (
            admin.post("/apis", json={"name": "detour", "upstream": "bank-b-customer"}),
            422,
        ),
        "register a backend": (admin.post("/platform/upstreams", json={}), 403),
        "bank token": (httpx.get(f"{admin.base_url}policies", headers=identity("bank-admin")), 401),
    }
    problems += [f"{n}: {r.status_code}" for n, (r, want) in attempts.items() if r.status_code != want]
    reviewer = operator("bank-a-reviewer")
    reviewer.post(f"{version}/reject", json=approval).raise_for_status()
    if admin.post(f"{version}/activate").status_code != 409:
        problems.append("a rejected version was activated")
    report("Policy change by one person (spec 14)", problems, "refused in every way")
    chain = admin.get("/audit-logs/verify").raise_for_status().json()
    report(
        "Audit chain is intact", [str(chain)] if chain["first_broken"] else [], f"{chain['entries']} entries"
    )


def revocation() -> None:
    admin = operator("bank-a-admin")
    path, sub, jti = f"{GATEWAY}/api/v1/accounts/acc-1001", f"stolen-{uuid4()}", str(uuid4())
    stolen = BANK_A | identity("customer-100", sub=sub, jti=jti)
    other = BANK_A | identity("customer-100", sub=sub, jti=str(uuid4()))

    def uses(headers: dict) -> set[int]:
        return {httpx.get(path, headers=headers, timeout=10).status_code for _ in range(8)}

    def revoke(kind: str, value: str, victim: dict) -> float:
        began = time.monotonic()
        body = {"kind": kind, "value": value, "reason": "stolen in a test"}
        admin.post("/revocations", json=body).raise_for_status()
        wait_until(lambda: uses(victim) == {401}, what=f"{kind} revocation")
        return time.monotonic() - began

    problems = [] if uses(stolen) == uses(other) == {200} else ["tokens did not work before"]
    took = revoke("token", jti, stolen)
    if uses(other) != {200}:
        problems.append("another token of the user was refused")
    took = max(took, revoke("subject", sub, other))
    time.sleep(1.1)  # tokens carry whole seconds
    if uses(BANK_A | identity("customer-100", sub=sub)) != {200}:
        problems.append("the user cannot log in again")
    if took > 6:
        problems.append(f"took {took:.1f}s")
    report("Stolen token, then whole user, revoked", problems, f"both gateways refused within {took:.1f}s")


def backends_at_runtime() -> None:
    """A new backend works without a restart. One that points at our own
    control plane is never connected, whoever registered it."""
    platform = operator("platform-admin")
    admin, second = operator("bank-a-admin"), operator("bank-a-reviewer")
    run, paths = uuid4().hex[:8], {}
    # The good one comes last: once it works, the other was processed as well.
    for kind, host in {"inside": "control-plane", "good": "bank-a-customer"}.items():
        name, paths[kind] = f"probe-{kind}-{run}", f"/probe-{kind}-{run}"
        seed.backend(platform, "bank-a", name, host)
        api = admin.post("/apis", json={"name": name, "upstream": name}).raise_for_status().json()
        operation = {"get": {"responses": {"200": {"description": "ok"}}}}
        document = {
            "openapi": "3.0.3",
            "info": {"title": name, "version": "1"},
            "paths": {paths[kind]: operation},
        }
        admin.post(f"/apis/{api['id']}/import-openapi", json=document).raise_for_status()
        seed.activate(admin, second, name, seed.allow(paths[kind], ["GET"], public=True), "Test of routes")
    before = seen("bank-a-customer")
    ask = {kind: lambda p=path: http.get(GATEWAY + p, headers=BANK_A) for kind, path in paths.items()}
    wait_until(
        lambda: ask["good"]().status_code == 404 and seen("bank-a-customer") > before, what="new backend"
    )
    # 404 would be the control plane's own answer.
    codes = [ask["inside"]().status_code for _ in range(8)]
    problems = [] if set(codes) == {503} else [f"got {set(codes)}"]
    report("Backend that points at our control plane", problems, "never connected; a real one is")


def dry_run() -> None:
    admin, second = operator("bank-a-admin"), operator("bank-a-reviewer")
    policy = next(p for p in admin.get("/policies").json() if p["name"] == "Customers read reports")
    draft = {"definition": {**policy["definition"], "roles": ["auditor"]}, "reason": "Is anyone using this?"}
    path = f"/policies/{policy['id']}/versions"
    made = admin.post(path, json=draft).raise_for_status().json()
    result = admin.post(f"{path}/{made['version']}/dry-run", params={"hours": 1}).raise_for_status().json()
    changes = {(c["before"], c["after"]): c["count"] for c in result["changes"]}
    problems = []
    if list(changes) != [("ALLOWED", "ROLE_REQUIRED")] or not result["unchanged"]:
        problems.append(str(result))
    else:
        example = admin.get(f"/events/{result['changes'][0]['example']}").json()
        if not example["path"].startswith("/api/v1/reports/"):
            problems.append(f"wrong example {example['path']}")
    second.post(
        f"{path}/{made['version']}/reject", json={"content_hash": made["content_hash"]}
    ).raise_for_status()
    note = f"{result['unchanged']} unchanged, {sum(changes.values())} would be refused, {result['unknown']} unknown"
    report("Dry run of a stricter policy", problems, note)


def oversized_reply(desk: dict[str, httpx.Client]) -> None:
    """A reply too large to inspect may hold a hidden field, so it is refused."""
    path, me = "/api/v1/customers/cust-100", identity("customer-100")
    backend = f"http://bank-a-customer:8000{path}"
    name = http.get(backend).json()["name"]
    try:
        http.patch(backend, json={"name": "x" * 300_000}).raise_for_status()
        reply = http.get(GATEWAY + path, headers=BANK_A | me)
    finally:
        http.patch(backend, json={"name": name}).raise_for_status()
    # 500 when Envoy notices the size before it reads the gateway's answer.
    problems = []
    if reply.status_code not in (500, 502) or len(reply.content) > 5000:
        problems.append(f"status {reply.status_code}, {len(reply.content)} bytes")

    def found():
        params = {"reason_code": "RESPONSE_TOO_LARGE"}
        return [e for e in desk["bank-a"].get("/events", params=params).json() if e["path"] == path]

    wait_until(found, seconds=10, what="event for an oversized reply")
    report("Reply too large to inspect", problems, "refused, not passed on unchecked")


def around_the_gateway() -> None:
    """On the backend's own network, with a perfectly valid customer token."""
    url = "http://bank-b-customer:8000/api/v1/accounts/acc-1001"
    token = identity("bank-b-customer")
    now = int(time.time())
    wanted = hashlib.sha256(b"GET /api/v1/accounts/acc-1001").hexdigest()
    claims = {"iss": "aegis-gateway", "aud": "bank-b-customer", "jti": "x", "exp": now + 30, "req": wanted}
    forged = jwt.encode(claims, Ed25519PrivateKey.generate(), algorithm="EdDSA")
    cases = {"none": {}, "forged": {"x-aegis-assertion": forged}, "empty": {"x-aegis-assertion": ""}}
    codes = {name: http.get(url, headers=token | extra).status_code for name, extra in cases.items()}
    question = "http://bank-b-customer:8000/_aegis/owner/accounts/acc-1001"
    codes["ownership question"] = http.get(question, headers=token).status_code
    problems = [f"{n}: {c}" for n, c in codes.items() if c != 401]
    report("Secured bank called without the gateway", problems, "401 with a valid customer token")


def gateways_agree() -> None:
    def settled():
        rows = operator("platform-admin").get("/platform/gateways").raise_for_status().json()
        live = rows[:2]
        return live if len(live) == 2 and live[0]["bundle_seq"] == live[1]["bundle_seq"] else None

    nodes = wait_until(settled, what="both gateways to report the same policies")
    report("Both gateways report the same policies", [], f"bundle {nodes[0]['bundle_seq']}")


def attack() -> None:
    desk = analysts()
    for s in scenarios["scenarios"]:
        attack_once(s, desk)
    protocol_attacks(desk)
    api_key_lifecycle()
    operator_login()
    operator_boundaries()
    dry_run()
    backends_at_runtime()
    oversized_reply(desk)
    around_the_gateway()
    revocation()
    gateways_agree()
    abandoned_upload(desk)
    shared_rate_limit(desk)
    no_unexplained_events(desk)


LABELS = {
    "redis": "redis down",
    "control-plane": "control-plane down",
    "stale": "policies unconfirmed",
    "gateway": "gateway down",
    "routes": "route server down",
    "backend": "backend down",
    "processor": "processor down",
    "kafka": "kafka down",
}


DENIED = 60


def outage_requests(case: str, run: str) -> None:
    """Enforcement must not notice that its events have nowhere to go."""
    me = BANK_A | identity("customer-200", sub=f"outage-{run}")

    def read(account: str) -> tuple[int, float]:
        began = time.monotonic()
        code = httpx.get(f"{GATEWAY}/api/v1/accounts/{account}", headers=me, timeout=10).status_code
        return code, time.monotonic() - began

    denied = [read("acc-1001") for _ in range(DENIED)]
    allowed = [read("acc-1002") for _ in range(10)]
    problems = (
        [] if {c for c, _ in denied} == {403} and {c for c, _ in allowed} == {200} else ["wrong answers"]
    )
    slowest = max(t for _, t in denied + allowed)
    if slowest > 0.5:
        problems.append(f"slowest took {slowest:.2f}s")
    report(f"[{LABELS[case]}] requests are decided as usual", problems, f"slowest {slowest * 1000:.0f} ms")
    time.sleep(4)  # longer than the gateway waits for the broker


def events_arrive(run: str) -> None:
    analyst = operator("bank-a-analyst")
    params = {"principal_id": f"outage-{run}", "action": "BLOCKED", "limit": 200}

    def found():
        rows = analyst.get("/events", params=params).raise_for_status().json()
        return rows if len(rows) >= DENIED else None

    began = time.monotonic()
    rows = wait_until(found, seconds=60, what=f"{DENIED} events from the outage")
    problems = [] if len(rows) == DENIED else [f"{len(rows)} events for {DENIED} requests"]
    note = f"all {DENIED} exactly once, after {time.monotonic() - began:.0f}s"
    report("[events] blocked requests from the outage", problems, note)


def degraded(case: str) -> None:
    """Behaviour while a dependency is stopped. scripts/dev.py stops it."""
    me = BANK_A | identity("customer-200")
    body = {"from_account": "acc-1002", "to_account": "acc-1001", "amount": 1}

    def read(account: str, headers: dict) -> int:
        return http.get(f"{GATEWAY}/api/v1/accounts/{account}", headers=headers).status_code

    def pay() -> int:
        return http.post(f"{GATEWAY}/api/v1/payments", json=body, headers=me).status_code

    def expect(name: str, got: int, *wanted: int) -> None:
        report(f"[{LABELS[case]}] {name}", [] if got in wanted else [f"got {got}, wanted {wanted}"], str(got))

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
        expect("critical route still works", pay(), 201, 429)
    elif case == "stale":
        expect("critical route is refused", pay(), 503)
        expect("standard route continues", read("acc-1002", me), 200)
        expect("authorization still enforced", read("acc-1001", me), 403)
    elif case == "gateway":
        before = seen("bank-a-customer")
        expect("no decision, no access", read("acc-1002", me), 500, 503, 504)
        branches = http.get(f"{GATEWAY}/api/v1/branches", headers=BANK_A).status_code
        expect("public endpoint is closed too", branches, 500, 503, 504)
        expect("requests that reached the backend", seen("bank-a-customer") - before, 0)
    elif case == "routes":
        expect("known backends still work", read("acc-1002", me), 200)
        expect("authorization still enforced", read("acc-1001", me), 403)
    elif case == "backend":
        # Bank B's gateway policy needs an answer from the bank.
        headers = {"Host": "bank-b.lab.test"} | identity("bank-b-customer")
        reply = http.get(f"{GATEWAY}/api/v1/accounts/acc-1003", headers=headers)
        expect("unknown owner, no access", reply.status_code, 503)
        reason = event_for(operator("bank-b-analyst"), reply.headers["x-request-id"])["reason_code"]
        report("[backend down] the event says why", [] if reason == "OWNER_UNAVAILABLE" else [reason], reason)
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
    case ["degraded", "events-arrive", run]:
        events_arrive(run)
    case ["degraded", ("processor" | "kafka") as which, run]:
        outage_requests(which, run)
    case ["degraded", which]:
        degraded(which)
    case _:
        raise SystemExit(__doc__)
if failures:
    raise SystemExit(f"{failures} check(s) failed")
