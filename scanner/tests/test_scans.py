"""The tests of the scanner, against a small bank that can be weak or sound."""

import copy
import json
from collections import Counter

import httpx
import pytest
from scanner.checks import Scan
from scanner.scans import Runner
from scanner.session import Session, Stop
from scanner.targets import Targets

A, B, ADMIN, OTHER = (f"head.{who}.sig" for who in ("a", "b", "admin", "other"))
KINDS = {"government ID": "national_id", "internal": r"internal_\w+", "personal": "email"}
ID = {"in": "path", "required": True, "schema": {"type": "string", "pattern": "^[a-z]+-[0-9]$"}}
OK = {"responses": {"200": {"description": "ok"}}}


def body(required, **properties):
    schema = {"type": "object", "required": required, "properties": properties}
    if not required:
        schema["minProperties"] = 1
    return {**OK, "requestBody": {"content": {"application/json": {"schema": schema}}}}


DOCUMENT = {"paths": {
    "/customers/{customer_id}": {
        "parameters": [{"name": "customer_id", **ID}], "get": OK, "patch": body([], email={"type": "string"}),
    },
    "/payments": {"post": body(
        ["from_account", "to_account", "amount"], from_account={"type": "string"}, to_account={"type": "string"},
        amount={"type": "integer", "minimum": 1},
    )},
    "/hooks": {"post": body(["callback_url"], callback_url={"type": "string", "pattern": "^https://x/"})},
    "/reports": {"get": OK},
    "/users": {"get": OK},
}}  # fmt: skip
ALL = {
    ("object_read", "GET", "/customers/{customer_id}"), ("object_change", "PATCH", "/customers/{customer_id}"),
    ("object_change", "POST", "/payments"), ("no_login", "GET", "/customers/{customer_id}"),
    ("no_login", "PATCH", "/customers/{customer_id}"), ("no_login", "POST", "/payments"),
    ("no_login", "GET", "/users"), ("sensitive_reply", "GET", "/customers/{customer_id}"),
    ("undeclared_change", "PATCH", "/customers/{customer_id}"), ("limit_ignored", "POST", "/payments"),
    ("forged_request", "POST", "/hooks"), ("error_details", "GET", "/reports"), ("function_read", "GET", "/users"),
    ("no_rate_limit", "POST", "/payments"), ("no_rate_limit", "PATCH", "/customers/{customer_id}"),
    ("undocumented_data", "GET", "/internal/all"),
    ("public_description", "GET", "/openapi.json"), ("any_origin", "GET", "/customers/{customer_id}"),
}  # fmt: skip


class Callbacks:
    def __init__(self):
        self.seen, self.count = set(), 0

    def address(self):
        self.count += 1
        return str(self.count), f"http://scanner/{self.count}"


class Bank:
    """Weak in everything, or sound in everything, or in between."""

    def __init__(self, weak=True, **options):
        self.weak, self.options, self.requests = weak, options, []
        self.count = Counter()
        self.callbacks = Callbacks()
        self.customers = {
            f"cust-{n}": {"id": f"cust-{n}", "email": f"{n}@x", "tier": "standard", "national_id": f"N{n}"}
            for n in (1, 2)
        }

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        status, data = self.answer(request)
        headers = {}
        if self.weak and (origin := request.headers.get("origin")):
            headers = {"access-control-allow-origin": origin, "access-control-allow-credentials": "true"}
        if isinstance(data, str):
            return httpx.Response(status, text=data, headers=headers)
        return httpx.Response(status, json=data, headers=headers)

    def answer(self, r):
        method, path, weak = r.method, r.url.path, self.weak
        if self.options.get("yes"):
            return 200, {}
        if path == "/.well-known/aegis-scan.txt":
            return 200, "proof\n"
        if weak and path == "/openapi.json":
            return 200, {"paths": {"/internal/all": {"get": {}}, "/users": {"get": {}}, "/x<b>": {"get": {}}}}
        if weak and path == "/internal/all":
            return 200, list(self.customers.values())
        token = r.headers.get("authorization", "").removeprefix("Bearer ")
        who = {A: "cust-1", B: "cust-2", ADMIN: "admin"}.get(token)
        if not who and (not weak or self.options.get("forged")):
            if not token or not weak:
                return 401, {}
            who = "cust-1"
        sent = json.loads(r.content) if r.content else {}
        self.count[method, path] += 1
        if not weak and self.count[method, path] > (40 if method == "GET" else 15):
            return 429, {}
        if path.startswith("/customers/") and path.count("/") == 2:
            key = path.split("/")[2]
            if key not in self.customers or (not weak and key != who):
                return 404, {}
            if method == "PATCH":
                if not weak and sent.keys() - {"email"}:
                    return 422, {}
                self.customers[key] |= sent
            shown = self.customers[key]
            return 200, shown if weak else {k: shown[k] for k in ("id", "email")}
        if path == "/payments":
            owner = {"acc-1": "cust-1", "acc-2": "cust-2"}.get(sent.get("from_account"))
            if "amount" not in sent or (not weak and (sent["amount"] < 1 or owner != who)):
                return 400, {}
            return 201, {}
        if path == "/hooks":
            if weak:
                self.callbacks.seen.add(sent["callback_url"].rsplit("/", 1)[1])
            return (200 if weak else 422), {}
        if path == "/reports":
            return 500, "Traceback (most recent call last):\n secret" if weak else "error"
        if path == "/users":
            return (200, [{"email": "x"}]) if weak or who == "admin" else (403, {})
        return 404, {}


def access(method, path, roles=("customer",), owned=(), limit=None):
    return {
        "method": method, "path": path, "public": False, "roles": list(roles), "owned": list(owned), "limit": limit,
    }  # fmt: skip


def person(token, role, **objects):
    return {"headers": {"authorization": f"Bearer {token}"}, "roles": [role], "objects": objects}


def job(**changes):
    return {
        "id": "s1", "tenant_id": "t1", "host": "bank", "port": 80, "token": "proof", "tool": "aegis", "route": "direct",
        "virtual_host": "bank.test", "allow_writes": True, "max_requests": 1000, "undocumented": [],
        "known": ["/customers/{}", "/payments", "/hooks", "/reports", "/users"], "sensitive": KINDS,
        "document": copy.deepcopy(DOCUMENT),
        "access": [
            access("GET", "/customers/{customer_id}"), access("PATCH", "/customers/{customer_id}"),
            access("POST", "/payments", owned=["from_account"]), access("POST", "/hooks"),
            access("GET", "/reports"), access("GET", "/users", roles=["admin"]),
        ],
        "identities": {
            "user_a": person(A, "customer", customer_id="cust-1", from_account="acc-1", to_account="acc-3"),
            "user_b": person(B, "customer", customer_id="cust-2", from_account="acc-2", to_account="acc-1"),
            "admin": person(ADMIN, "admin"), "outsider": person(OTHER, "customer"),
        },
        **changes,
    }  # fmt: skip


def scan(bank, **changes) -> Scan:
    work = job(**changes)
    client = httpx.Client(transport=httpx.MockTransport(bank))
    limits = work["max_requests"], work["allow_writes"]
    session = Session(client, "http://10.9.0.5", "bank", *limits, lambda *_: True, pause=0)
    result = Scan(work, session, bank.callbacks)
    result.run()
    return result


def confirmed(result) -> set:
    return {key for key, f in result.findings.items() if f["confirmed"]}


def test_finds_everything_in_a_weak_bank():
    bank = Bank()
    before = copy.deepcopy(bank.customers)
    result = scan(bank)
    assert confirmed(result) == ALL
    assert bank.customers == before, "changes were not taken back"
    # What was found may leave the scanner, what was seen may not.
    report = json.dumps([list(result.findings.values()), result.coverage])
    for secret in ("N1", "N2", "1@x", "Traceback", "head.", "cust-"):
        assert secret not in report


def test_finds_nothing_in_a_sound_bank():
    result = scan(Bank(weak=False))
    assert result.findings == {}
    outcomes = {(c["test"], c["method"], c["path"]): c["outcome"] for c in result.coverage}
    for test, method, path in ALL - {("public_description", "GET", "/openapi.json")}:
        if test == "undocumented_data":
            test, path = "undocumented_open", "/"
        if test in ("undeclared_change", "forged_token"):
            continue  # nothing to try with: the reply shows no such field
        assert outcomes[test, method, path] == "passed", (test, path)


def test_forged_tokens():
    found = confirmed(scan(Bank(forged=True)))
    assert ("forged_token", "GET", "/customers/{customer_id}") in found
    assert not any(test == "no_login" for test, _, _ in found)


def test_a_backend_that_accepts_everything_proves_nothing():
    found = confirmed(scan(Bank(yes=True)))
    assert not {test for test, _, _ in found} & {"object_read", "object_change", "no_login", "function_read"}


def test_a_refused_login_is_not_a_pass():
    people = job()["identities"]
    people["user_a"]["headers"] = {"authorization": "Bearer expired.x.y"}
    del people["admin"]
    result = scan(Bank(weak=False), identities=people)
    judged = {c["test"] for c in result.coverage if c["outcome"] == "passed"}
    assert judged <= {
        "undocumented_open",
        "error_details",
        "function_read",
        "any_origin",
        "no_login",
        "forged_token",
    }
    by_role = [c for c in result.coverage if c["test"] == "object_read" and "customer" in c["path"]]
    assert [c["reason"] for c in by_role] == ["VALID_REQUEST_REFUSED"]


def test_changes_nothing_without_permission():
    bank = Bank()
    result = scan(bank, allow_writes=False)
    assert {r.method for r in bank.requests} == {"GET"}
    skipped = {c["reason"] for c in result.coverage if c["method"] in ("POST", "PATCH")}
    assert skipped == {"WRITES_NOT_PERMITTED"}


def test_stays_within_its_budget():
    bank = Bank()
    result = scan(bank, max_requests=10)
    assert len(bank.requests) == 10 and result.spent
    assert any(c["reason"] == "BUDGET_SPENT" for c in result.coverage)


def test_high_limits_at_the_gateway_are_not_tried():
    rows = [
        access("GET", "/reports", limit=1200),
        access("POST", "/payments", owned=["from_account"], limit=9),
    ]
    result = scan(Bank(weak=False), route="gateway", access=rows)
    reasons = {
        c["path"]: c["reason"] or c["outcome"] for c in result.coverage if c["test"] == "no_rate_limit"
    }
    assert reasons == {"/reports": "LIMIT_TOO_HIGH_TO_TEST", "/payments": "passed"}


def run(bank, work, proceed=lambda: True, address="10.9.0.5"):
    """The whole way: proof, scan, report."""
    sent = []

    def control(request):
        data = json.loads(request.content)
        sent.append((request.url.path.rsplit("/", 1)[1], data))
        return httpx.Response(200, json={"continue": proceed()})

    def lookup(host, *_):
        return [(None, None, None, "", (address if host == "bank" else "10.9.0.2", 0))]

    api = httpx.Client(transport=httpx.MockTransport(control), base_url="http://control")
    backends = httpx.Client(transport=httpx.MockTransport(bank))
    targets = Targets(["10.9.0.0/24"], ["envoy"], lookup)
    Runner(api, backends, targets, "http://envoy:8080", bank.callbacks, lambda: None, 0).run(work)
    return sent


def test_connections_check_the_backends_name():
    """They go to an address, so without this any certificate for that address would do."""
    bank = Bank()
    run(bank, job())
    assert len(bank.requests) > 5
    assert {(r.url.scheme, r.url.host, r.extensions["sni_hostname"]) for r in bank.requests} == {
        ("https", "10.9.0.5", "bank")
    }
    bank = Bank()
    run(bank, job(route="gateway", virtual_host="bank-a.lab.test"))
    proof, *scan = bank.requests
    assert (proof.url.host, proof.extensions["sni_hostname"]) == ("10.9.0.5", "bank")
    assert {(r.url.host, r.extensions["sni_hostname"]) for r in scan} == {("envoy", "envoy")}


def test_report():
    bank = Bank()
    sent = run(bank, job())
    assert sent[0] == ("progress", {"tenant_id": "t1", "requests": 0, "proven": True})
    name, last = sent[-1]
    assert (name, last["state"], last["reason"]) == ("finish", "done", None)
    assert len(last["findings"]) >= len(ALL) and last["requests"] == len(bank.requests) - 1


@pytest.mark.parametrize(
    ("changes", "address", "reason", "arrived"),
    [
        ({"token": "another"}, "10.9.0.5", "NOT_PROVEN", 1),
        ({"token": ""}, "10.9.0.5", "NOT_PROVEN", 1),
        ({}, "172.20.0.9", "TARGET_REFUSED", 0),
        ({}, "10.9.0.2", "TARGET_REFUSED", 0),
        ({"document": {}}, "10.9.0.5", "SCANNER_ERROR", None),
    ],
)
def test_refusals(changes, address, reason, arrived):
    bank = Bank()
    (*_, (name, last)) = run(bank, job(**changes), address=address)
    assert (name, last["state"], last["reason"]) == ("finish", "failed", reason)
    assert arrived is None or len(bank.requests) == arrived


def test_stops_when_told():
    bank = Bank()
    assert [name for name, _ in run(bank, job(), proceed=lambda: False)] == ["progress"]
    assert len(bank.requests) == 1  # only the proof


def test_gateway_route_keeps_the_proof_direct():
    bank = Bank(weak=False)
    run(bank, job(route="gateway"))
    first, *others = bank.requests
    assert (first.url.host, first.headers["host"]) == ("10.9.0.5", "bank")
    assert {(r.url.host, r.headers["host"]) for r in others} == {("envoy", "bank.test")}


def test_no_write_slips_through():
    session = Session(httpx.Client(), "", "", 5, False, lambda *_: True, pause=0)
    with pytest.raises(RuntimeError):
        session.send("DELETE", "/x")
    session.report = lambda *_: False
    with pytest.raises(Stop):
        session.send("GET", "/x")


def test_updates_write_back_what_is_there():
    """Where nothing can be read, only values that the operator gave are sent."""
    bank = Bank()
    document = copy.deepcopy(DOCUMENT)
    path = "/customers/{customer_id}"
    for verb in ("put", "delete"):
        document["paths"][path][verb] = document["paths"][path]["patch"]
    del document["paths"][path]["get"]
    rows = [access(verb, path) for verb in ("PATCH", "PUT", "DELETE")]
    result = scan(bank, document=document, access=rows)
    assert {r.method for r in bank.requests} == {"GET"}
    reasons = {c["reason"] for c in result.coverage if c["path"] == path}
    assert reasons == {"NO_TEST_VALUE", "NEEDS_A_PERSON"}
    people = job()["identities"]
    people["user_a"]["objects"]["email"] = "chosen@x"
    bank = Bank()
    scan(bank, document=document, access=rows, identities=people)
    sent = {json.loads(r.content).get("email") for r in bank.requests if r.method == "PATCH" and r.content}
    assert sent == {"chosen@x"}
