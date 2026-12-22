"""Sends the requests of one scan, within its limits."""

import json
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from secrets import token_hex

import httpx

from scanner.discovery import named

PROOF = "/.well-known/aegis-scan.txt"
MAX_REPLY = 256 * 1024
SAFE = ("GET", "HEAD", "OPTIONS")
# Text that only appears when a program reports its own failure.
LEAKS = re.compile(
    r"Traceback \(most recent call last\)|\n\s+at [\w$.]+\([\w$]+\.java:\d+\)|SQLSTATE\[|ORA-\d{5}|"
    r"System\.\w+Exception:|goroutine \d+ \[running\]|/node_modules/|Whitelabel Error Page"
)


class Stop(Exception):
    """Ends the scan. The argument says why."""


@dataclass
class Reply:
    status: int
    headers: httpx.Headers
    text: str

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    @property
    def leaks(self) -> bool:
        return bool(LEAKS.search(self.text))

    @property
    def json(self):
        try:
            return json.loads(self.text)
        except (ValueError, RecursionError):
            return None


@dataclass
class Session:
    client: httpx.Client
    base: str
    host: str
    budget: int
    writes: bool
    report: Callable[[int, bool], bool]  # (requests, proven); False means stop
    pause: float = 0.05  # at most 20 requests a second
    seconds: float = 900
    sent: int = 0
    server: str = ""  # the name its certificate must show; the host if empty
    started: float = field(default_factory=time.monotonic)
    _told: float = float("-inf")

    def tell(self, proven: bool = False) -> None:
        if proven or time.monotonic() - self._told > 2:
            if not self.report(self.sent, proven):
                raise Stop("CANCELLED")
            self._told = time.monotonic()

    def permits(self, method: str) -> bool:
        return method in SAFE or (self.writes and method in ("POST", "PUT", "PATCH"))

    def request(
        self, method: str, path: str, headers: dict, content: bytes | None
    ) -> tuple[int, httpx.Headers, bytes]:
        """The only way to a backend. Every limit of the scan applies here."""
        if not self.permits(method):
            raise RuntimeError("a test tried to change data without permission")
        self.tell()
        if self.sent >= self.budget or time.monotonic() - self.started > self.seconds:
            raise Stop("BUDGET_SPENT")
        self.sent += 1
        time.sleep(self.pause)
        began = time.monotonic()
        try:
            raw = path.encode("latin-1")
            url = httpx.URL(self.base).copy_with(raw_path=raw)
            headers = headers | {"Host": self.host}
            exact = {"target": raw} | named(
                self.server or self.host
            )  # otherwise the library tidies up unusual paths
            with self.client.stream(method, url, headers=headers, content=content, extensions=exact) as r:
                data = b""
                for part in r.iter_bytes(16384):
                    data += part
                    # A backend may send without end, or one byte at a time.
                    if len(data) > MAX_REPLY or time.monotonic() - began > 10:
                        break
                return r.status_code, r.headers, data[:MAX_REPLY]
        except (httpx.HTTPError, httpx.InvalidURL, UnicodeError):
            return 0, httpx.Headers(), b""

    def send(self, method: str, path: str, headers: dict | None = None, body=None) -> Reply:
        headers, content = dict(headers or {}), None
        if body is not None:
            headers["Content-Type"], content = "application/json", json.dumps(body).encode()
        status, received, data = self.request(method, path, headers, content)
        return Reply(status, received, data.decode("utf-8", "replace"))


def prove(client: httpx.Client, base: str, host: str, token: str) -> None:
    """The backend must show the token that its owner got from us."""
    try:
        with client.stream("GET", base + PROOF, headers={"Host": host}, extensions=named(host)) as r:
            shown = next(r.iter_bytes(256), b"") if r.status_code == 200 else b""
    except httpx.HTTPError:
        raise Stop("UNREACHABLE") from None
    if not token or shown.strip() != token.encode():
        raise Stop("NOT_PROVEN")


class Callbacks:
    """Notices when a backend calls an address that a test gave it."""

    def __init__(self, port: int, public: str):
        seen = self.seen = set()
        self.public = public

        class Handler(BaseHTTPRequestHandler):
            timeout = 5

            def do_GET(self):
                if len(seen) < 10_000 and re.fullmatch(r"/[0-9a-f]{32}", self.path):
                    seen.add(self.path[1:])
                self.send_response(204)
                self.end_headers()

            do_POST = do_GET

            def log_message(self, *_):
                pass

        self.server = ThreadingHTTPServer(("", port), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def address(self) -> tuple[str, str]:
        key = token_hex(16)
        return key, f"{self.public}/{key}"
