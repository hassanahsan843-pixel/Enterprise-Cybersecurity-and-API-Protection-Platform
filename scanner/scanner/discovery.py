"""Finds out whether a backend has something at a path, without using it.

OPTIONS is defined as safe and changes nothing. It is sent without credentials,
query or body. Most frameworks answer 405 with the permitted methods if the
path exists, and 404 if not. The answer is compared with that for a path that
cannot exist, because some backends answer everything alike.
"""

import re
from secrets import token_hex

import httpx

LIMITS = httpx.Timeout(3)


def named(host: str) -> dict:
    """The connection goes to an address that was checked; the certificate must be for the name."""
    return {"sni_hostname": host}


def _ask(client: httpx.Client, base: str, host: str, path: str) -> tuple[int, list[str]]:
    # Only the head is read: the body is of no interest and could be endless.
    with client.stream("OPTIONS", base + path, headers={"Host": host}, extensions=named(host)) as reply:
        listed = re.split(r"[,\s]+", reply.headers.get("allow", "").upper())
        return reply.status_code, sorted({m for m in listed if re.fullmatch("[A-Z]{1,20}", m)})[:20]


def check(client: httpx.Client, base: str, host: str, path: str) -> dict:
    try:
        here = _ask(client, base, host, path)
        nowhere = _ask(client, base, host, f"/{token_hex(8)}/{token_hex(8)}")
    except httpx.HTTPError:
        return {"state": "unreachable"}
    if here[0] >= 500 or here[0] == 429:
        return {"state": "unreachable"}  # says nothing about the path
    if here[0] in (404, 410):
        return {"state": "absent"}
    if here == nowhere:
        return {"state": "unclear"}
    return {"state": "exists", "allow": here[1]}
