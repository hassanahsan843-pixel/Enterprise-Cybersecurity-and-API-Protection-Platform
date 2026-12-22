"""Logs fictional operators in through Keycloak's real pages, as a browser does."""

import base64
import hmac
import html
import os
import re
import ssl
import time
from contextlib import contextmanager
from functools import cache
from secrets import token_hex
from urllib.parse import parse_qsl, urlencode, urlsplit

import httpx

CONTROL = "https://control-plane:8000/api/v1"
PROVIDER = "https://keycloak:8443"
# Addresses on the developer's machine, and the same services from in here.
INSIDE = {"https://127.0.0.1:18000": "https://control-plane:8000", "https://127.0.0.1:18081": PROVIDER}
# Every platform address is TLS, and only the lab authority is trusted.
SECURE = ssl.create_default_context(cadata=base64.b64decode(os.environ["AEGIS_CA_CERT"]).decode())


last_step: dict[str, int] = {}


def one_time_code(user: str) -> str:
    """RFC 6238, as an authenticator app computes it. Each code works once, so
    this takes the next unused one. Keycloak accepts one step ahead."""
    step = max(int(time.time()) // 30, last_step.get(user, 0) + 1)
    while step > int(time.time()) // 30 + 1:
        time.sleep(1)
    last_step[user] = step
    digest = hmac.digest(os.environ["AEGIS_LAB_OTP_SECRET"].encode(), step.to_bytes(8), "sha1")
    start = digest[-1] & 15
    return f"{(int.from_bytes(digest[start : start + 4]) & 0x7FFFFFFF) % 1_000_000:06d}"


class Browser:
    def __init__(self) -> None:
        self.http = httpx.Client(timeout=15, verify=SECURE)

    def _send(self, method: str, url: str, **options) -> httpx.Response:
        for outside, inside in INSIDE.items():
            url = url.replace(outside, inside, 1) if url.startswith(outside) else url
        reply = self.http.request(method, url, **options)
        for cookie in self.http.cookies.jar:
            cookie.secure = False  # browsers treat 127.0.0.1 as secure; this one has another name for it
        return reply

    def open(self, url: str) -> httpx.Response:
        reply = self._send("GET", url)
        while reply.is_redirect:
            reply = self._send("GET", str(reply.url.join(reply.headers["location"])))
        return reply

    def start(self, **change) -> httpx.Response:
        """Open the login page, optionally with changed parameters."""
        address = self._send("GET", f"{CONTROL}/auth/login").headers["location"]
        query = dict(parse_qsl(urlsplit(address).query)) | change
        query = urlencode({k: v for k, v in query.items() if v is not None})
        return self._send("GET", f"{address.partition('?')[0]}?{query}")

    def sign_in(self, user: str, code: str | None = None) -> str | None:
        """Fill in both forms. Return the callback address, or None if refused."""
        page = self.start()
        form = {"username": user, "password": os.environ["AEGIS_LAB_PASSWORD"]}
        page = self._submit(page, form)
        # An earlier run may have used the first codes, hence three attempts.
        for _ in range(1 if code else 3):
            if page.is_redirect or 'name="otp"' not in page.text:
                break
            page = self._submit(page, {"otp": code or one_time_code(user)})
            if not page.is_redirect:
                time.sleep(1.2)  # faster failures look like an attack to Keycloak
        target = page.headers.get("location", "")
        return target if "/auth/callback?" in target and "code=" in target else None

    def _submit(self, page: httpx.Response, form: dict) -> httpx.Response:
        action = re.search(r'<form[^>]*\saction="([^"]+)"', page.text)
        if not action:
            raise SystemExit(f"no login form on {page.url.path} ({page.status_code})")
        return self._send("POST", html.unescape(action[1]), data=form)

    def log_in(self, user: str) -> httpx.Response:
        callback = self.sign_in(user)
        if not callback:
            raise SystemExit(f"{user} could not log in")
        return self.open(callback)


@cache
def operator(user: str) -> httpx.Client:
    """A control plane client, logged in as one of the lab's operators."""
    browser = Browser()
    browser.log_in(user).raise_for_status()  # ends on the dashboard's page
    me = browser.http.get(f"{CONTROL}/auth/me").raise_for_status().json()
    session = {"__Host-aegis": browser.http.cookies["__Host-aegis"]}
    headers = {"X-CSRF-Token": me["csrf_token"]}
    return httpx.Client(base_url=CONTROL, timeout=10, cookies=session, headers=headers, verify=SECURE)


@contextmanager
def administration():
    """Keycloak's administration of the operators' realm, as its administrator."""
    form = {"client_id": "admin-cli", "grant_type": "password", "username": "admin"}
    form["password"] = os.environ["KEYCLOAK_ADMIN_PASSWORD"]
    with httpx.Client(base_url=PROVIDER, timeout=15, verify=SECURE) as c:
        token = c.post("/realms/master/protocol/openid-connect/token", data=form).raise_for_status().json()
        c.headers["Authorization"] = f"Bearer {token['access_token']}"
        c.base_url = f"{PROVIDER}/admin/realms/aegis"
        yield c


def end_everywhere(user: str) -> None:
    """Log a user out at the provider, as its administrator."""
    with administration() as c:
        users = c.get("/users", params={"username": user, "exact": True}).json()
        c.post(f"/users/{users[0]['id']}/logout").raise_for_status()


def password_verdicts(passwords: dict[str, str]) -> dict[str, tuple[int, str]]:
    """What the provider says when a new account is given each of these passwords."""
    user = f"probe-{token_hex(8)}"
    with administration() as c:
        c.post("/users", json={"username": user, "enabled": False}).raise_for_status()
        found = c.get("/users", params={"username": user, "exact": True}).json()[0]["id"]
        try:
            out = {}
            for name, password in ({"username": user} | passwords).items():
                body = {"type": "password", "value": password, "temporary": False}
                reply = c.put(f"/users/{found}/reset-password", json=body)
                out[name] = reply.status_code, reply.json()["error"] if reply.content else ""
            return out
        finally:
            c.delete(f"/users/{found}").raise_for_status()
