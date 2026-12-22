"""Runs OWASP ZAP without giving it access to anything.

ZAP decides by itself what to send, POST requests included even if the
specification has none. So it cannot reach the backends. It sends everything to
the forwarder below, which applies the limits of the scan and adds the login.
"""

import copy
import json
import re
import ssl
import threading
import time
from collections.abc import Callable
from contextlib import suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from secrets import token_hex
from urllib.parse import unquote, urlsplit

import httpx

from scanner.checks import REPORTABLE
from scanner.session import Session, Stop

VERBS = ("get", "head", "post", "put", "patch", "delete", "options", "trace")
# Set by us, or only valid between two neighbours.
OURS = {
    "host", "authorization", "cookie", "x-api-key", "connection", "content-length", "transfer-encoding",
    "keep-alive", "upgrade", "te", "trailer", "proxy-connection", "proxy-authorization", "expect",
    "content-encoding", "accept-encoding",
}  # fmt: skip
FORM = {"Content-Type": "application/x-www-form-urlencoded"}
RISKS = {"High": "HIGH", "Medium": "MEDIUM", "Low": "LOW", "Informational": "INFO"}


def prepared(job: dict, server: str) -> dict:
    """The specification with the test account's values as examples, and without
    operations that must not be tried."""
    doc, objects = copy.deepcopy(job["document"]), job["identities"]["user_a"]["objects"]
    allowed = {"get"} | ({"post", "put", "patch"} if job["allow_writes"] else set())

    def fill(value) -> None:
        if isinstance(value, list):
            for v in value:
                fill(v)
        elif isinstance(value, dict):
            if "in" in value and value.get("name") in objects:
                value["example"] = objects[value["name"]]
            properties = value.get("properties")
            for name, schema in properties.items() if isinstance(properties, dict) else ():
                if name in objects and isinstance(schema, dict) and "$ref" not in schema:
                    schema["example"] = objects[name]
            for v in value.values():
                fill(v)

    fill(doc)
    paths = {}
    for path, item in doc["paths"].items():
        kept = {k: v for k, v in item.items() if k not in VERBS or k in allowed}
        if kept.keys() & set(VERBS):
            paths[path] = kept
    return doc | {"paths": paths, "servers": [{"url": server}]}


class Forwarder:
    """Between ZAP and the backend. Listens only on ZAP's network."""

    def __init__(self, address: str, port: int, secure: ssl.SSLContext | None = None):
        self.lock = threading.Lock()  # one request at a time keeps the pace
        self.session: Session | None = None
        self.headers: dict = {}
        self.document: tuple[str, bytes] = ("", b"")
        self.stopped: str | None = None
        me = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 15

            def handle_one_request(self):
                # Every method is handled alike, unknown ones too.
                try:
                    self.raw_requestline = self.rfile.readline(65537)
                except OSError:  # ZAP keeps connections open that it no longer uses
                    self.close_connection = True
                    return
                if not self.raw_requestline or len(self.raw_requestline) > 65536:
                    self.close_connection = True
                elif self.parse_request():
                    self.answer(*me.forward(self))
                    self.wfile.flush()

            def answer(self, status: int, headers: dict, data: bytes):
                self.send_response_only(status)
                for name, value in headers.items():
                    if name.lower() not in OURS and "\n" not in value and "\r" not in value:
                        self.send_header(name, value)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            def log_message(self, *_):
                pass

        self.server = ThreadingHTTPServer((address, port), Handler)
        self.server.daemon_threads = True
        if secure:  # the handshake happens in the request's own thread, within its timeout
            self.server.socket = secure.wrap_socket(
                self.server.socket, server_side=True, do_handshake_on_connect=False
            )
        self.url = f"{'https' if secure else 'http'}://{address}:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def forward(self, request) -> tuple[int, dict, bytes]:
        length = request.headers.get("content-length", "0")
        if "transfer-encoding" in request.headers or not re.fullmatch(r"\d{1,6}", length):
            request.close_connection = True
            return 400, {}, b""
        body = request.rfile.read(int(length))
        parts = urlsplit(request.path)
        path = request.path[len(f"{parts.scheme}://{parts.netloc}") :] if parts.netloc else request.path
        path = path if path.startswith("/") else f"/{path}"
        name, document = self.document
        if name and path == f"/{name}":
            return 200, {"Content-Type": "application/json"}, document
        with self.lock:
            if not self.session or self.stopped:
                return 503, {}, b""
            if not self.session.permits(request.command):
                return 405, {}, b""
            given = {k: v for k, v in request.headers.items() if k.lower() not in OURS}
            try:
                status, headers, data = self.session.request(
                    request.command, path, given | self.headers, body or None
                )
            except Stop as e:
                self.stopped = e.args[0]
                return 503, {}, b""
        return status or 502, dict(headers), data


def connect(url: str, key: str, root: str) -> httpx.Client:
    """Over TLS, trusting only the authority that this ZAP made for itself when it started.

    It writes the public half to a volume that only it can write to. Read for every
    scan, because a new ZAP has a new one.
    """
    try:
        secure = ssl.create_default_context(cafile=root)
    except (OSError, ssl.SSLError):
        raise Stop("ZAP_UNAVAILABLE") from None  # not started, or not ready
    # ZAP's certificates lack an extension that strict checking wants. Chain and name are checked.
    secure.verify_flags &= ~ssl.VERIFY_X509_STRICT
    headers = {"X-ZAP-API-Key": key}
    return httpx.Client(
        base_url=url, headers=headers, timeout=60, verify=secure, trust_env=False, follow_redirects=False
    )


class Zap:
    def __init__(self, connect: Callable[[], httpx.Client], forwarder: Forwarder, pause: float = 2):
        self.connect, self.forwarder, self.pause = connect, forwarder, pause
        self.client: httpx.Client | None = None

    def ask(self, what: str, **values) -> dict:
        try:
            # The type is needed even when there are no values.
            reply = self.client.post(f"/JSON/{what}/", data=values, headers=FORM)
            answer = reply.json()
        except (httpx.HTTPError, ValueError):
            raise Stop("ZAP_UNAVAILABLE") from None
        if reply.status_code != 200:
            raise Stop("ZAP_FAILED")
        return answer

    def run(self, job: dict, session: Session) -> tuple[list[dict], bool]:
        """Findings of one scan, and whether its budget ended it early."""
        with self.connect() as self.client:
            return self._run(job, session)

    def _run(self, job: dict, session: Session) -> tuple[list[dict], bool]:
        f, spent = self.forwarder, False
        self.ask("core/action/newSession", overwrite="true")  # nothing is kept from another tenant
        key = f"{token_hex(16)}.json"
        with f.lock:
            f.stopped, f.session = None, session
            f.headers = job["identities"]["user_a"]["headers"]
            f.document = key, json.dumps(prepared(job, f.url)).encode()
        try:
            self.ask("ascan/action/setOptionThreadPerHost", Integer=2)
            self.ask("openapi/action/importUrl", url=f"{f.url}/{key}")
            scan = self.ask("ascan/action/scan", url=f.url, recurse="true")["scan"]
            try:
                while self.ask("ascan/view/status", scanId=scan)["status"] != "100":
                    self.wait()
            except Stop as e:
                if e.args[0] != "BUDGET_SPENT":
                    raise
                spent = True
                self.ask("ascan/action/stopAllScans")
            while self.ask("pscan/view/recordsToScan")["recordsToScan"] != "0":
                time.sleep(self.pause)
            return self.findings(job, f"/{key}"), spent
        finally:
            with f.lock:
                f.session, f.headers, f.document = None, {}, ("", b"")
            with suppress(Stop):
                self.ask("ascan/action/stopAllScans")
                self.ask("core/action/newSession", overwrite="true")

    def wait(self) -> None:
        f = self.forwarder
        with f.lock:
            if f.session and not f.stopped:
                f.session.tell()  # also while ZAP sends nothing
            if f.stopped:
                raise Stop(f.stopped)
        time.sleep(self.pause)

    def findings(self, job: dict, ours: str) -> list[dict]:
        found: dict[tuple, dict] = {}
        for start in range(0, 5000, 500):
            alerts = self.ask("alert/view/alerts", baseurl="", start=start, count=500)["alerts"]
            for alert in alerts:
                finding = self.translate(alert, job["document"])
                if finding and finding["path"] != ours:  # not our own file
                    found.setdefault((finding["test"], finding["method"], finding["path"]), finding)
            if len(alerts) < 500:
                break
        return list(found.values())

    @staticmethod
    def translate(alert: dict, document: dict) -> dict | None:
        """The parts of an alert that cannot carry text from the backend."""
        if alert.get("confidence") == "False Positive" or alert.get("risk") not in RISKS:
            return None
        plugin, cwe = str(alert.get("pluginId", "")), str(alert.get("cweid", ""))
        title = re.sub(r"[^A-Za-z0-9 ,.()/&:_-]", "", str(alert.get("name", "")))[:120].strip()
        if not re.fullmatch(r"\d{1,9}", plugin) or not title:
            return None
        path = unquote(urlsplit(alert.get("url", "")).path) or "/"
        method = alert.get("method") if alert.get("method") in ("GET", "POST", "PUT", "PATCH") else "GET"
        return {
            "test": f"zap-{plugin}", "method": method, "path": documented(document, path),
            # ZAP seldom proves anything, and says so.
            "confirmed": alert.get("confidence") == "Confirmed",
            "evidence": {"identity": "user_a"},
            "detail": {
                "title": title, "severity": RISKS[alert["risk"]],
                "cwe": int(cwe) if re.fullmatch(r"\d{1,5}", cwe) and int(cwe) else None,
            },
        }  # fmt: skip


def documented(document: dict, path: str) -> str:
    """`/accounts/acc-1001` becomes `/accounts/{account_id}`, as our own tests report it."""
    for known in sorted(document["paths"], key=lambda p: p.count("{")):  # exact ones first
        parts = re.split(r"\{[^}]+\}", known)
        if re.fullmatch("[^/]+".join(map(re.escape, parts)), path):
            return known
    return path if REPORTABLE.fullmatch(path) else "/"
