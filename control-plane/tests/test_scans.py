"""Permission, jobs and results of scans. The scanner's own tests are in /scanner."""

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from app import catalogue, db, scan_jobs
from app.tables import scan_targets, scans
from cvss import CVSS4
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError

from tests.conftest import ALLOW, as_role, backend, client
from tests.test_configuration import B, activate, register

SCANNER = {"Authorization": "Bearer test-scanner-test-scanner-test-scanner"}
I = "/internal/v1/scanner"
LOGIN = "Bearer very-secret-login"
PEOPLE = {
    "user_a": {"headers": {"authorization": LOGIN}, "roles": ["customer"], "objects": {"item_id": "i-1"}}
}


@pytest.mark.parametrize("name", catalogue.TESTS)
def test_scores_match_their_vectors(name):
    t = catalogue.TESTS[name]
    if t.vector is None:
        assert (t.score, t.severity) == (0, "INFO")
        return
    official = CVSS4(t.vector)
    assert (t.score, t.severity) == (float(official.base_score), official.severity.upper())


async def scanner(path, body=None):
    async with client(headers=SCANNER) as c:
        return await c.post(f"{I}{path}", json=body)


async def target(admin, **changes):
    api, _ = await register(admin)
    if changes:
        body = {"name": "items", "upstream": api["upstream"], **changes}
        assert (await admin.put(f"{B}/apis/{api['id']}", json=body)).status_code == 200
    reply = await admin.post(f"{B}/scan-targets", json={"upstream": api["upstream"]})
    assert reply.status_code == 201, reply.text
    return api, reply.json()


async def start(admin, api, **changes):
    return await admin.post(f"{B}/scans", json={"api_id": api["id"], "identities": PEOPLE, **changes})


async def claim(tenant):
    """The next job of this tenant; other tests may have left some."""
    while job := (await scanner("/scans")).json():
        if job["tenant_id"] == tenant:
            return job
    return None


async def test_whole_scan(tenant, admin, reviewer):
    api, permit = await target(admin)
    assert (await activate(admin, reviewer, ALLOW)).status_code == 200
    scan = (await start(admin, api)).json()["id"]
    async with db.tenant_tx(UUID(tenant)) as c:
        stored = (await c.execute(select(scans.c.identities).where(scans.c.id == UUID(scan)))).scalar_one()
    assert "secret" not in stored
    assert (await start(admin, api)).status_code == 409, "one at a time"

    job = await claim(tenant)
    assert job["identities"]["user_a"]["headers"]["authorization"] == LOGIN
    assert (job["token"], job["host"], job["allow_writes"]) == (permit["token"], "backend.test", False)
    assert job["access"] == [{
        "method": "GET", "path": "/items/{item_id}", "public": False, "roles": ["customer"], "owned": ["item_id"],
        "limit": None,
    }]  # fmt: skip
    assert job["known"] == ["/items/{}"]

    about = {"tenant_id": tenant, "requests": 3}
    assert (await scanner(f"/scans/{scan}/progress", {**about, "proven": True})).json() == {"continue": True}
    finding = {"test": "object_read", "method": "GET", "path": "/items/{item_id}", "confirmed": True}
    finding["evidence"] = {"identity": "user_a", "statuses": [200, 404]}
    covered = {"test": "no_login", "method": "GET", "path": "/items/{item_id}", "outcome": "passed"}
    body = {**about, "state": "done", "findings": [finding, finding], "coverage": [covered]}
    assert (await scanner(f"/scans/{scan}/finish", body)).status_code == 204
    assert (await scanner(f"/scans/{scan}/finish", body)).status_code == 404, "results are final"

    result = (await admin.get(f"{B}/scans/{scan}")).json()
    (found,) = result["findings"]
    assert (found["owasp"], found["severity"], found["confirmed"]) == ("API1", "HIGH", True)
    assert result["state"] == "done" and result["coverage"][0]["outcome"] == "passed"
    async with db.tenant_tx(UUID(tenant)) as c:
        assert (await c.execute(select(scans.c.identities))).scalar_one() is None, "logins are deleted"
        assert (await c.execute(select(scan_targets.c.proven_at))).scalar_one()
    for url in (f"{B}/scans", f"{B}/scans/{scan}", f"{B}/audit-logs"):
        assert 'identities":{' not in (text_ := (await admin.get(url)).text) and "very-secret" not in text_

    second = (await start(admin, api, route="gateway")).json()["id"]
    url = f"{B}/scans/{scan}/comparison"
    assert (await admin.get(url, params={"other": second})).status_code == 409, "not finished"
    await claim(tenant)
    await scanner(f"/scans/{second}/finish", {**about, "state": "done"})
    diff = (await admin.get(url, params={"other": second})).json()
    assert [len(diff[k]) for k in ("only_first", "both", "only_second")] == [1, 0, 0]


async def test_permission_is_needed(tenant, admin):
    api, _ = await register(admin)
    assert (await start(admin, api)).status_code == 409
    for name in ("postgres", "nothing"):
        assert (await admin.post(f"{B}/scan-targets", json={"upstream": name})).status_code == 422
    from tests.conftest import new_tenant

    async with as_role("security_admin", await new_tenant()) as other:
        theirs = await backend(other)
        assert (await other.get(f"{B}/scans/{uuid4()}")).status_code == 404
        assert (await start(other, api)).status_code == 404
    assert (await admin.post(f"{B}/scan-targets", json={"upstream": theirs})).status_code == 422
    async with as_role("security_analyst", tenant) as analyst:
        assert (await start(analyst, api)).status_code == 403
    old = datetime.now(UTC) - timedelta(minutes=11)
    async with as_role("security_admin", tenant, name="tired", auth_time=old) as late:
        assert (await start(late, api)).status_code == 401, "needs a fresh login"


async def test_production_is_never_changed(admin):
    api, _ = await target(admin, environment="production")
    assert (await start(admin, api, allow_writes=True)).status_code == 422
    assert (await start(admin, api)).status_code == 202


async def test_withdrawing_permission_ends_everything(tenant, admin):
    api, _ = await target(admin)
    scan = (await start(admin, api)).json()["id"]
    assert await claim(tenant)
    assert (await admin.delete(f"{B}/scan-targets/{api['upstream']}")).status_code == 204
    reply = await scanner(f"/scans/{scan}/progress", {"tenant_id": tenant, "requests": 1})
    assert reply.json() == {"continue": False}
    assert (await start(admin, api)).status_code == 409
    kept = (await admin.get(f"{B}/scans/{scan}")).json()
    assert (kept["state"], kept["reason"]) == ("cancelled", "WITHDRAWN"), "results are evidence"


async def test_permission_withdrawn_while_a_scan_is_requested(tenant, admin):
    api, _ = await target(admin)
    scan = (await start(admin, api)).json()["id"]
    async with db.tenant_tx(UUID(tenant)) as c:
        await c.execute(scan_targets.delete())
    assert await claim(tenant) is None
    assert (await admin.get(f"{B}/scans/{scan}")).json()["reason"] == "WITHDRAWN"


async def test_cancel_and_emergency_stop(tenant, admin):
    api, _ = await target(admin)
    beat = {"tenant_id": tenant, "requests": 1}
    scan = (await start(admin, api)).json()["id"]
    await claim(tenant)
    assert (await admin.post(f"{B}/scans/{scan}/cancel")).status_code == 200
    assert (await scanner(f"/scans/{scan}/progress", beat)).json() == {"continue": False}
    assert (await admin.post(f"{B}/scans/{scan}/cancel")).status_code == 409
    scan = (await start(admin, api)).json()["id"]
    await claim(tenant)
    assert (await admin.put(f"{B}/platform/scanning", json={"enabled": False})).status_code == 403
    async with as_role("super_admin") as platform:
        await platform.put(f"{B}/platform/scanning", json={"enabled": False})
        try:
            assert (await scanner(f"/scans/{scan}/progress", beat)).json() == {"continue": False}
            assert (await scanner("/scans")).json() is None
            assert (await scanner("/paths")).json() == []
            assert (await start(admin, api)).status_code == 409
        finally:
            await platform.put(f"{B}/platform/scanning", json={"enabled": True})
    assert (await admin.get(f"{B}/scans/{scan}")).json()["reason"] == "SWITCHED_OFF"


async def test_lost_scans_and_old_logins(tenant, admin, monkeypatch):
    api, _ = await target(admin)
    scan = (await start(admin, api)).json()["id"]
    await claim(tenant)
    async with db.tenant_tx(UUID(tenant)) as c:
        await c.execute(update(scans).values(heartbeat_at=datetime.now(UTC) - timedelta(minutes=3)))
    assert await claim(tenant) is None
    assert (await admin.get(f"{B}/scans/{scan}")).json()["reason"] == "SCANNER_LOST"
    scan = (await start(admin, api)).json()["id"]

    def refuse(*_, **__):
        raise scan_jobs.oidc.Refused

    monkeypatch.setattr(scan_jobs.oidc, "unseal", refuse)
    assert await claim(tenant) is None
    monkeypatch.undo()
    assert (await admin.get(f"{B}/scans/{scan}")).json()["reason"] == "LOGINS_EXPIRED"


async def test_strange_reports_are_refused(tenant, admin):
    api, _ = await target(admin)
    scan = (await start(admin, api)).json()["id"]
    await claim(tenant)
    good = {"test": "no_login", "method": "GET", "path": "/x", "confirmed": True, "evidence": {}}
    for change in (
        {"test": "made_up"}, {"path": "/<script>"}, {"method": "TRACE"}, {"title": "x"},
        {"evidence": {"fields": ["4111 1111"]}}, {"evidence": {"statuses": [99999]}}, {"evidence": {"body": "x"}},
    ):  # fmt: skip
        body = {"tenant_id": tenant, "state": "done", "requests": 1, "findings": [{**good, **change}]}
        assert (await scanner(f"/scans/{scan}/finish", body)).status_code == 422, change
    for path in ("/scans", f"/scans/{scan}/progress", f"/scans/{scan}/finish"):
        async with client() as c:
            body = {"tenant_id": tenant, "requests": 1, "state": "done"}
            if path.endswith("progress"):
                del body["state"]
            assert (await c.post(f"{I}{path}", json=body)).status_code == 401


async def test_the_platform_role_sees_only_that_work_waits(tenant):
    async with db.platform_tx() as c:
        await c.execute(text("SELECT tenant_id, state FROM scans"))
    for statement in ("SELECT identities FROM scans", "SELECT upstream FROM scans"):
        with pytest.raises(DBAPIError, match="permission denied"):
            async with db.platform_tx() as c:
                await c.execute(text(statement))
    with pytest.raises(DBAPIError, match="permission denied"):
        async with db.tenant_tx(UUID(tenant)) as c:
            await c.execute(text("UPDATE findings SET confirmed = false"))
