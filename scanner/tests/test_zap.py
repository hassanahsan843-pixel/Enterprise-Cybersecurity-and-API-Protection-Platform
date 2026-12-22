"""ZAP gets only what the limits of a scan allow. ZAP itself is replaced here."""

import http.client
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from scanner.session import Session, Stop
from scanner.zap import Forwarder, Zap, connect, documented, prepared
from tests.test_scans import DOCUMENT, Bank, job

ALERT = {
    "pluginId": "90022", "name": "Application <b>Error</b> Disclosure", "cweid": "550", "risk": "Medium",
    "confidence": "Medium", "method": "GET", "url": "http://x/customers/cust-1?a=b", "evidence": "secret",
}  # fmt: skip


@pytest.fixture(scope="module")
def forwarder():
    return Forwarder("127.0.0.1", 0)


def session(bank, writes=False, budget=100, proceed=lambda *_: True):
    client = httpx.Client(transport=httpx.MockTransport(bank))
    return Session(client, "http://10.9.0.5", "bank", budget, writes, proceed, pause=0)


def ask(forwarder, method, path, headers=None, body=None):
    parts = urlsplit(forwarder.url)
    c = http.client.HTTPConnection(parts.hostname, parts.port, timeout=5)
    c.request(method, path, body, headers or {})
    reply = c.getresponse()
    return reply.status, reply.read()


@pytest.fixture
def through(forwarder):
    """Connects the forwarder to a bank, as a scan does."""

    def connect(bank, **options):
        forwarder.stopped, forwarder.session = None, session(bank, **options)
        forwarder.headers = {"authorization": "Bearer head.a.sig"}
        return forwarder

    yield connect
    forwarder.session, forwarder.headers = None, {}


def test_only_permitted_methods_arrive(through):
    bank = Bank()
    f = through(bank)
    for method in ("POST", "PUT", "PATCH", "DELETE", "TRACE", "PROPFIND", "CONNECT"):
        assert ask(f, method, "/customers/cust-1", body="{}")[0] in (400, 405), method
    assert bank.requests == []
    assert ask(f, "GET", "/customers/cust-1")[0] == 200
    f = through(bank, writes=True)
    assert ask(f, "PATCH", "/customers/cust-1", body='{"email": "1@x"}')[0] == 200
    assert ask(f, "DELETE", "/customers/cust-1")[0] == 405


def test_the_login_is_ours_and_the_path_is_untouched(through):
    bank = Bank()
    headers = {"Host": "evil", "Authorization": "Bearer theirs", "Cookie": "a=b", "X-Test": "${jndi:x}"}
    path = "/a//../%2e%2e/b;x=1?q=%3Cscript%3E&r='"
    ask(through(bank), "GET", path, headers)
    (got,) = bank.requests
    assert (got.url.host, got.headers["host"]) == ("10.9.0.5", "bank")
    assert got.headers["authorization"] == "Bearer head.a.sig" and "cookie" not in got.headers
    assert got.headers["x-test"] == "${jndi:x}"
    assert got.extensions["target"].decode() == path


def test_unusual_paths_arrive_unchanged(forwarder):
    """With a real connection, because the library decides what is sent."""
    seen = []

    class Backend(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_):
            pass

    server = HTTPServer(("127.0.0.1", 0), Backend)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    paths = ["/a//../%2e%2e/b;x=1?q=%3Cscript%3E&r='", "/../../etc/passwd", "/a/./b", "/a?f=../../x"]
    with httpx.Client(trust_env=False) as client:
        base = f"http://127.0.0.1:{server.server_port}"
        forwarder.stopped, forwarder.session = (
            None,
            Session(client, base, "bank", 9, False, lambda *_: True, 0),
        )
        assert [ask(forwarder, "GET", p)[0] for p in paths] == [204] * 4
    forwarder.session = None
    server.shutdown()
    assert seen == paths


def test_budget_and_stop(through):
    bank = Bank()
    f = through(bank, budget=3)
    assert [ask(f, "GET", "/customers/cust-1")[0] for _ in range(5)] == [200, 200, 200, 503, 503]
    assert len(bank.requests) == 3 and f.stopped == "BUDGET_SPENT"
    f = through(Bank(), proceed=lambda *_: False)
    assert ask(f, "GET", "/x")[0] == 503 and f.stopped == "CANCELLED"


def test_nothing_passes_between_scans(forwarder):
    assert ask(forwarder, "GET", "/customers/cust-1")[0] == 503


def test_strange_framing_is_refused(through):
    bank = Bank()
    f = through(bank, writes=True)
    assert ask(f, "POST", "/x", {"Transfer-Encoding": "chunked"}, b"0\r\n\r\n")[0] == 400
    assert ask(f, "POST", "/x", {"Content-Length": "-1"})[0] == 400
    assert bank.requests == []


def test_specification_for_zap():
    doc = prepared(job(allow_writes=False), "http://f")
    assert set(doc["paths"]) == {"/customers/{customer_id}", "/reports", "/users"}
    assert "patch" not in doc["paths"]["/customers/{customer_id}"]
    assert doc["paths"]["/customers/{customer_id}"]["parameters"][0]["example"] == "cust-1"
    assert doc["servers"] == [{"url": "http://f"}] and "servers" not in DOCUMENT
    text = json.dumps(prepared(job(), "http://f"))
    assert '"example": "acc-1"' in text and "sig" not in text


def test_places_are_named_like_ours():
    doc = {"paths": {"/a/{id}": {}, "/a/mine": {}, "/a.b": {}}}
    paths = ["/a/7", "/a/mine", "/a/7/x", "/a.b", "/aXb", "/<script>"]
    assert [documented(doc, p) for p in paths] == ["/a/{id}", "/a/mine", "/a/7/x", "/a.b", "/aXb", "/"]


def test_alerts_carry_no_text_from_the_backend():
    found = Zap.translate(ALERT, DOCUMENT)
    assert found == {
        "test": "zap-90022", "method": "GET", "path": "/customers/{customer_id}", "confirmed": False,
        "evidence": {"identity": "user_a"},
        "detail": {"title": "Application bError/b Disclosure", "severity": "MEDIUM", "cwe": 550},
    }  # fmt: skip
    for change in ({"confidence": "False Positive"}, {"risk": "x"}, {"pluginId": "1;2"}, {"name": "<>"}):
        assert Zap.translate(ALERT | change, DOCUMENT) is None, change
    assert Zap.translate(ALERT | {"cweid": "-1", "method": "TRACE"}, DOCUMENT)["detail"]["cwe"] is None


class FakeZap:
    """Answers like ZAP, and sends its requests through the forwarder."""

    def __init__(self, forwarder, requests):
        self.forwarder, self.requests, self.calls = forwarder, requests, []

    def __call__(self, request):
        if request.headers.get("content-type") != "application/x-www-form-urlencoded":
            return httpx.Response(400, json={"code": "content_type_not_supported"})
        what = request.url.path.removeprefix("/JSON/").strip("/")
        values = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        self.calls.append((what, values))
        if what == "openapi/action/importUrl":
            status, data = ask(self.forwarder, "GET", urlsplit(values["url"]).path)
            self.document = values["url"]
            assert status == 200 and "openapi" not in data.decode() and "/customers" in data.decode()
        if what == "ascan/action/scan":
            for _ in range(self.requests):
                ask(self.forwarder, "GET", "/customers/cust-1")
        answers = {
            "ascan/action/scan": {"scan": "0"}, "ascan/view/status": {"status": "100" if self.requests < 9 else "50"},
            "pscan/view/recordsToScan": {"recordsToScan": "0"}, "alert/view/alerts": {"alerts": [ALERT, ALERT, ALERT | {"url": getattr(self, "document", "")}]},
        }  # fmt: skip
        return httpx.Response(200, json=answers.get(what, {"Result": "OK"}))


def reaching(answer):
    """A connection for each scan, as in the real one."""
    return lambda: httpx.Client(transport=httpx.MockTransport(answer), base_url="http://zap")


def test_no_connection_without_its_authority(tmp_path):
    """Before ZAP wrote its certificate, or with something else in its place."""
    (tmp_path / "bad.pem").write_text("nothing", encoding="utf-8")
    for name in ("missing.pem", "bad.pem"):
        with pytest.raises(Stop, match="ZAP_UNAVAILABLE"):
            connect("https://zap:8090", "key", str(tmp_path / name))


def test_scan(forwarder):
    fake, bank = FakeZap(forwarder, 5), Bank()
    client = reaching(fake)
    found, spent = Zap(client, forwarder, 0).run(job(), session(bank))
    assert len(found) == 1 and not spent and len(bank.requests) == 5
    assert "sig" not in str(fake.calls), "ZAP must not see the login"
    assert [fake.calls[0][0], fake.calls[-1][0]] == ["core/action/newSession"] * 2, "nothing stays"
    assert forwarder.session is None and forwarder.headers == {}


def test_scan_that_ends_early(forwarder):
    client = reaching(FakeZap(forwarder, 10))
    found, spent = Zap(client, forwarder, 0).run(job(), session(Bank(), budget=8))
    assert found and spent
    with pytest.raises(Stop, match="CANCELLED"):
        Zap(client, forwarder, 0).run(job(), session(Bank(), proceed=lambda *_: False))
    assert forwarder.session is None


def test_zap_is_away(forwarder):
    def down(_):
        raise httpx.ConnectError("down")

    client = reaching(down)
    with pytest.raises(Stop, match="ZAP_UNAVAILABLE"):
        Zap(client, forwarder, 0).run(job(), session(Bank()))
