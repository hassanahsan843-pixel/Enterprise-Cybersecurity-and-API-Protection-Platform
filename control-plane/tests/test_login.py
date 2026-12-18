"""Login, sessions, members and emergency overrides.

The provider is replaced by a fake here. The simulator logs in through the real
Keycloak.
"""

import time
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlsplit
from uuid import UUID, uuid4

import httpx
import jwt
import pytest
from app import db, oidc, security
from app.bundle import build
from app.config import settings
from app.security import RECENT, RECHECK, UNANSWERED
from app.tables import members, overrides, sessions
from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import insert, select, text, update
from sqlalchemy.exc import DBAPIError

from tests.conftest import ALLOW, KEY, as_role, client, log_in, new_tenant
from tests.test_configuration import B, activate, approve, propose, register


def signed(claims: dict, key=KEY, typ="JWT") -> str:
    now = int(time.time())
    base = {"iss": settings.oidc_issuer, "aud": settings.oidc_client, "iat": now, "exp": now + 60}
    return jwt.encode({**base, **claims}, key, "ES256", headers={"kid": "1", "typ": typ})


class Provider:
    def __init__(self):
        self.identity = {
            "typ": "ID", "sub": str(uuid4()), "sid": str(uuid4()), "email_verified": True,
            "email": f"{uuid4().hex}@aegis.test", "amr": ["pwd", "otp"], "auth_time": int(time.time()),
        }  # fmt: skip
        self.override, self.key, self.failure, self.calls = {}, KEY, None, []

    async def post(self, path, data):
        self.calls.append((path, data))
        if self.failure:
            raise self.failure
        id_token = signed({**self.identity, "nonce": self.nonce, **self.override}, self.key)
        return httpx.Response(200, json={"id_token": id_token, "refresh_token": "next"})

    nonce = None


@pytest.fixture
def provider(monkeypatch):
    fake = Provider()
    monkeypatch.setattr(oidc, "post", fake.post)
    return fake


async def invite(email: str, tenant: str, role="security_admin") -> None:
    values = {"email": email, "tenant_id": UUID(tenant), "role": role, "created_by": "test"}
    async with db.platform_tx() as c:
        await c.execute(insert(members).values(**values))


async def finish_login(c, provider, **change):
    """Follow the login up to the callback, as a browser would."""
    start = await c.get(f"{B}/auth/login")
    query = {k: v[0] for k, v in parse_qs(urlsplit(start.headers["location"]).query).items()}
    provider.nonce = query["nonce"]
    return query, await c.get(f"{B}/auth/callback", params={"state": query["state"], "code": "c", **change})


async def test_login_and_logout(provider, tenant):
    await invite(provider.identity["email"], tenant)
    async with client() as c:
        query, reply = await finish_login(c, provider)
        assert reply.status_code == 303 and reply.headers["location"] == "/"  # the dashboard
        assert query["code_challenge_method"] == "S256" and query["prompt"] == "login"
        cookie = next(v for v in reply.headers.get_list("set-cookie") if v.startswith(security.COOKIE))
        assert "HttpOnly" in cookie and "SameSite=lax" in cookie
        me = (await c.get(f"{B}/auth/me")).json()
        assert (me["role"], me["tenant_id"]) == ("security_admin", tenant)
        # The database holds nothing that can be used to log in.
        async with db.platform_tx() as d:
            row = (
                (await d.execute(select(sessions).where(sessions.c.csrf == me["csrf_token"])))
                .mappings()
                .one()
            )
        assert c.cookies[security.COOKIE] not in str(dict(row)) and row["refresh_token"] != "next"

        assert (await c.post(f"{B}/auth/logout")).status_code == 403  # no CSRF token
        stolen = c.cookies[security.COOKIE]
        reply = await c.post(f"{B}/auth/logout", headers={"X-CSRF-Token": me["csrf_token"]})
        assert reply.status_code == 204 and provider.calls[-1][0] == "logout"
    async with client(cookies={security.COOKIE: stolen}) as c:
        assert (await c.get(f"{B}/auth/me")).status_code == 401


@pytest.mark.parametrize(
    "claims",
    [
        {"amr": ["pwd"]},
        {"amr": []},
        {"nonce": "another"},
        {"email_verified": False},
        {"auth_time": int(time.time()) - 3600},
        {"aud": "another-client"},
        {"iss": "http://issuer.test/realms/aegis"},
        {"exp": int(time.time()) - 120},
        {"typ": "Bearer"},
    ],
)
async def test_bad_identity_is_refused(provider, tenant, claims):
    await invite(provider.identity["email"], tenant)
    provider.override = claims
    async with client() as c:
        assert (await finish_login(c, provider))[1].status_code == 401


async def test_forged_identity_is_refused(provider, tenant):
    await invite(provider.identity["email"], tenant)
    # nosemgrep: python.cryptography.security.insufficient-ec-key-size.insufficient-ec-key-size
    provider.key = ec.generate_private_key(ec.SECP256R1())
    async with client() as c:
        assert (await finish_login(c, provider))[1].status_code == 401


async def test_login_is_bound_to_the_browser(provider, tenant):
    await invite(provider.identity["email"], tenant)
    async with client() as c:
        assert (await finish_login(c, provider, state="other"))[1].status_code == 401
    async with client() as attacker, client() as victim:
        query, _ = await finish_login(attacker, provider, code="")
        # The victim's browser is sent to the attacker's callback address.
        reply = await victim.get(f"{B}/auth/callback", params={"state": query["state"], "code": "c"})
        assert reply.status_code == 401


async def test_identity_without_invitation_gets_nothing(provider):
    async with client() as c:
        assert (await finish_login(c, provider))[1].status_code == 403
        assert security.COOKIE not in c.cookies


async def test_invitation_belongs_to_the_first_identity(provider, tenant):
    await invite(provider.identity["email"], tenant)
    async with client() as c:
        assert (await finish_login(c, provider))[1].status_code == 303
    provider.identity["sub"] = str(uuid4())  # a new account reuses the address
    async with client() as c:
        assert (await finish_login(c, provider))[1].status_code == 403


async def test_csrf(tenant):
    cookie, csrf = await log_in("security_admin", tenant)
    body = {"kind": "token", "value": "x", "reason": "stolen"}
    cases = {
        "none": ({}, 403),
        "wrong": ({"X-CSRF-Token": "x"}, 403),
        "foreign page": ({"X-CSRF-Token": csrf, "Origin": "https://evil.test"}, 403),
        "right": ({"X-CSRF-Token": csrf, "Origin": settings.public_url}, 201),
    }
    async with client(cookies={security.COOKIE: cookie}) as c:
        for name, (headers, status) in cases.items():
            assert (await c.post(f"{B}/revocations", json=body, headers=headers)).status_code == status, name


async def test_session_ends(tenant, provider):
    ago = lambda **d: datetime.now(UTC) - timedelta(**d)
    for old in ({"last_seen": ago(minutes=31)}, {"created_at": ago(hours=9)}):
        async with as_role("security_admin", tenant, **old) as c:
            assert (await c.get(f"{B}/auth/me")).status_code == 401
            assert (await c.get(f"{B}/auth/me")).status_code == 401
    assert provider.calls == []


async def test_provider_is_asked_again(tenant, provider):
    due = {"refreshed_at": datetime.now(UTC) - RECHECK - timedelta(seconds=5)}
    async with as_role("security_admin", tenant, **due) as c:
        assert [(await c.get(f"{B}/auth/me")).status_code for _ in range(2)] == [200, 200]
        assert len(provider.calls) == 1  # a refresh token works once
    provider.failure = oidc.Refused("disabled")
    async with as_role("security_admin", tenant, **due) as c:
        assert (await c.get(f"{B}/auth/me")).status_code == 401
        provider.failure = None
        assert (await c.get(f"{B}/auth/me")).status_code == 401  # it stays ended


async def test_provider_outage(tenant, provider):
    provider.failure = oidc.Unavailable()
    now = datetime.now(UTC)
    async with as_role("security_admin", tenant, refreshed_at=now - RECHECK * 2) as c:
        assert (await c.get(f"{B}/auth/me")).status_code == 200
    async with as_role("security_admin", tenant, refreshed_at=now - UNANSWERED * 2) as c:
        assert (await c.get(f"{B}/auth/me")).status_code == 503
        provider.failure = None
        assert (await c.get(f"{B}/auth/me")).status_code == 200


async def test_back_channel_logout(tenant):
    sid = str(uuid4())
    event = {"events": {oidc.LOGOUT_EVENT: {}}, "sid": sid}
    bad = {
        "ID token": signed({"typ": "ID", "sid": sid}),
        "no event": signed({"sid": sid}, typ="logout+jwt"),
        "with nonce": signed({**event, "nonce": "n"}, typ="logout+jwt"),
        "junk": "a.b.c",
    }
    async with as_role("security_admin", tenant, idp_session=sid) as c, client() as idp:
        url = f"{B}/auth/backchannel-logout"
        for name, value in bad.items():
            assert (await idp.post(url, data={"logout_token": value})).status_code == 400, name
        assert (await c.get(f"{B}/auth/me")).status_code == 200
        good = signed(event, typ="logout+jwt")
        assert (await idp.post(url, data={"logout_token": good})).status_code == 200
        assert (await c.get(f"{B}/auth/me")).status_code == 401


async def test_sensitive_actions_need_a_recent_login(admin, tenant):
    policy = await propose(admin, ALLOW)
    version = f"{B}/policies/{policy['id']}/versions/1"
    old = {"auth_time": datetime.now(UTC) - RECENT - timedelta(seconds=5)}
    content = {"content_hash": policy["proposed"]["content_hash"]}
    async with as_role("security_admin", tenant, name="reviewer", **old) as c:
        attempts = [
            await c.post(f"{version}/approve", json=content),
            await c.post(f"{version}/activate"),
            await c.post(f"{version}/override", json={"minutes": 5, "reason": "emergency test"}),
            await c.post(f"{B}/members", json={"email": "x@aegis.test"}),
            await c.delete(f"{B}/members/{uuid4()}"),
        ]
        assert {(r.status_code, r.headers["www-authenticate"]) for r in attempts} == {(401, "StepUp")}
        assert (await c.get(f"{B}/policies")).status_code == 200
    async with as_role("super_admin", **old) as c:
        assert (await c.post(f"{B}/tenants/{tenant}/suspend")).status_code == 401


async def test_members(admin, tenant, provider):
    reply = await admin.post(f"{B}/members", json={"email": provider.identity["email"]})
    assert reply.status_code == 201 and reply.json()["role"] == "security_analyst"
    async with client() as c:
        assert (await finish_login(c, provider))[1].status_code == 303
        assert (await c.get(f"{B}/policies")).status_code == 200
        other = await new_tenant()
        async with as_role("security_admin", other) as foreign:
            assert (await foreign.delete(f"{B}/members/{reply.json()['id']}")).status_code == 404
            assert provider.identity["email"] not in (await foreign.get(f"{B}/members")).text
        assert (await admin.delete(f"{B}/members/{reply.json()['id']}")).status_code == 204
        assert (await c.get(f"{B}/policies")).status_code == 401  # at once


async def test_tenant_admin_cannot_appoint_administrators(admin, tenant):
    body = {"email": "second@aegis.test", "role": "security_admin"}
    assert (await admin.post(f"{B}/members", json=body)).status_code == 422
    mine = next(m for m in (await admin.get(f"{B}/members")).json() if m["role"] == "security_admin")
    assert (await admin.delete(f"{B}/members/{mine['id']}")).status_code == 404
    values = {"email": f"{uuid4().hex}@aegis.test", "created_by": "x"}
    attempts = [
        insert(members).values(**values, tenant_id=UUID(tenant), role="security_admin"),
        insert(members).values(**values, tenant_id=None, role="super_admin"),
        insert(members).values(**values, tenant_id=UUID(await new_tenant()), role="security_analyst"),
        update(members).values(role="security_admin"),
        select(sessions),
    ]
    for statement in attempts:
        with pytest.raises(DBAPIError):
            async with db.tenant_tx(UUID(tenant)) as c:
                await c.execute(statement)


async def test_platform_appoints(tenant):
    email = f"{uuid4().hex}@aegis.test"
    async with as_role("super_admin") as c:
        wrong = {"email": email, "role": "security_admin"}
        assert (await c.post(f"{B}/platform/members", json=wrong)).status_code == 422
        made = await c.post(f"{B}/platform/members", json={**wrong, "tenant_id": tenant})
        assert made.status_code == 201
        assert (await c.post(f"{B}/platform/members", json={**wrong, "tenant_id": tenant})).status_code == 409
        subject = (await c.get(f"{B}/auth/me")).json()["subject"]
        me = next(m for m in (await c.get(f"{B}/platform/members")).json() if m["subject"] == subject)
        assert (await c.delete(f"{B}/platform/members/{me['id']}")).status_code == 404
        assert (await c.delete(f"{B}/platform/members/{made.json()['id']}")).status_code == 204


async def test_suspended_tenant_locks_operators_out(admin, tenant):
    async with as_role("super_admin") as c:
        assert (await c.post(f"{B}/tenants/{tenant}/suspend")).status_code == 200
        assert (await admin.get(f"{B}/policies")).status_code == 403
        assert (await c.post(f"{B}/tenants/{tenant}/resume")).status_code == 200
    assert (await admin.get(f"{B}/policies")).status_code == 200


async def roles_in_force(tenant) -> list:
    entry = next(t for t in (await build())["tenants"] if t["id"] == tenant)
    return [p["definition"]["roles"] for p in entry["policies"]]


async def test_override(admin, reviewer, tenant):
    await register(admin)
    policy = (await activate(admin, reviewer, ALLOW)).json()
    url, emergency = f"{B}/policies/{policy['id']}", {"minutes": 5, "reason": "an attack is running"}
    stricter = {"definition": {**ALLOW, "roles": ["auditor"]}, "reason": "lock down"}
    second = (await admin.post(f"{url}/versions", json=stricter)).json()

    assert (await admin.post(f"{url}/versions/2/override", json=emergency)).status_code == 201
    assert await roles_in_force(tenant) == [["auditor"]]
    assert (await admin.get(url)).json()["version"] == 1  # the approved state is untouched
    assert (await admin.post(f"{url}/versions/2/override", json=emergency)).status_code == 409
    assert (await admin.post(f"{url}/override/end")).status_code == 200
    assert await roles_in_force(tenant) == [["customer"]]
    assert (await admin.post(f"{url}/versions/2/override", json=emergency)).status_code == 409  # no renewal

    # It ends by itself.
    assert (await reviewer.post(f"{url}/versions/2/override", json=emergency)).status_code == 201
    async with db.tenant_tx(UUID(tenant)) as c:
        ends = select(overrides.c.expires_at - overrides.c.created_at).where(overrides.c.ended_at.is_(None))
        assert (await c.execute(ends)).scalar_one() == timedelta(minutes=5)

    # A decision by two people replaces it.
    await approve(reviewer, policy["id"], second)
    await admin.post(f"{url}/versions/2/activate")
    assert (await admin.post(f"{url}/override/end")).status_code == 404
    log = (await admin.get(f"{B}/audit-logs")).json()
    assert sum(e["action"] == "policy.override" for e in log) == 2


async def test_database_limits_overrides(admin, tenant):
    policy = await propose(admin, ALLOW)
    values = {
        "tenant_id": UUID(tenant), "policy_id": UUID(policy["id"]), "created_by": "x",
        "version_id": UUID(policy["proposed"]["id"]), "reason": "an emergency",
    }  # fmt: skip
    now = datetime.now(UTC)
    future = {"created_at": now + timedelta(days=30), "expires_at": now + timedelta(days=30, hours=1)}
    for times in ({"expires_at": now + timedelta(hours=5)}, future):
        with pytest.raises(DBAPIError):
            async with db.tenant_tx(UUID(tenant)) as c:
                await c.execute(insert(overrides).values(**values, **times))
    async with db.tenant_tx(UUID(tenant)) as c:
        await c.execute(insert(overrides).values(**values, expires_at=now + timedelta(seconds=-1)))
    assert await roles_in_force(tenant) == []  # expired
    with pytest.raises(DBAPIError):
        async with db.tenant_tx(UUID(tenant)) as c:
            await c.execute(text("UPDATE policy_overrides SET expires_at = now() + interval '1 day'"))
