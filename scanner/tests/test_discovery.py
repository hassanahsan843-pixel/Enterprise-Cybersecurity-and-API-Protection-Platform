import socket

import httpx
import pytest
from scanner.targets import Refused, Targets

from scanner import discovery


def backend(answer):
    return httpx.Client(transport=httpx.MockTransport(answer))


def framework(request):
    """Answers like most frameworks: 405 for a path that exists."""
    assert request.method == "OPTIONS" and not request.content and not request.url.query
    assert "authorization" not in request.headers and request.headers["host"] == "bank"
    known = {"/internal/users": "GET", "/weird": "get, <script>,POST , " + "X" * 50}
    if allow := known.get(request.url.path):
        return httpx.Response(405, headers={"allow": allow})
    return httpx.Response(404)


def raises(request):
    raise httpx.ConnectError("down")


@pytest.mark.parametrize(
    ("answer", "path", "want"),
    [
        (framework, "/internal/users", {"state": "exists", "allow": ["GET"]}),
        (framework, "/weird", {"state": "exists", "allow": ["GET", "POST"]}),
        (framework, "/nothing", {"state": "absent"}),
        (lambda r: httpx.Response(401), "/x", {"state": "unclear"}),
        (lambda r: httpx.Response(204, headers={"allow": "GET"}), "/x", {"state": "unclear"}),
        (lambda r: httpx.Response(500 if r.url.path == "/x" else 404), "/x", {"state": "unreachable"}),
        (lambda r: httpx.Response(302, headers={"location": "http://10.0.0.1/"}), "/x", {"state": "unclear"}),
        (raises, "/x", {"state": "unreachable"}),
    ],
)
def test_check(answer, path, want):
    assert discovery.check(backend(answer), "http://10.9.0.5:80", "bank", path) == want


def test_only_permitted_addresses():
    names = {
        "bank": ["10.9.0.5"], "envoy": ["10.9.0.2"], "database": ["172.20.0.5"], "mixed": ["10.9.0.5", "172.20.0.5"],
        "local": ["127.0.0.1"], "metadata": ["169.254.169.254"], "ourselves": ["10.9.0.2"],
    }  # fmt: skip

    def lookup(host, *_):
        if host not in names:
            raise socket.gaierror
        return [(None, None, None, "", (a, 0)) for a in names[host]]

    # Deliberately wide, to show that some addresses are never used.
    targets = Targets(["10.9.0.0/24", "127.0.0.0/8", "169.254.0.0/16"], ["envoy"], lookup)
    assert targets.address("bank") == "10.9.0.5"
    for host in ("database", "mixed", "local", "metadata", "ourselves", "unknown"):
        with pytest.raises(Refused):
            targets.address(host)
    del names["envoy"]  # without knowing our own addresses nothing may be scanned
    with pytest.raises(Refused):
        targets.address("bank")
    with pytest.raises(ValueError):
        Targets([], [])
