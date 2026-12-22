import base64
import json
import time
from uuid import uuid4

import pytest
from app import bundle
from app.bundle import build
from app.config import settings

from tests.conftest import ALLOW, SPEC, as_role, backend, client, new_tenant

B = "/api/v1"


async def register(admin, spec=SPEC, name="items"):
    api = (await admin.post(f"{B}/apis", json={"name": name, "upstream": await backend(admin)})).json()
    return api, await admin.post(f"{B}/apis/{api['id']}/import-openapi", content=json.dumps(spec))


async def propose(admin, definition, **extra):
    body = {"name": str(uuid4()), "definition": definition, "reason": "a test", **extra}
    reply = await admin.post(f"{B}/policies", json=body)
    assert reply.status_code == 201, reply.text
    return reply.json()


async def approve(who, policy_id, version, decision="approve"):
    body = {"content_hash": version["content_hash"]}
    return await who.post(f"{B}/policies/{policy_id}/versions/{version['version']}/{decision}", json=body)


async def activate(admin, reviewer, definition):
    policy = await propose(admin, definition)
    assert (await approve(reviewer, policy["id"], policy["proposed"])).status_code == 200
    return await admin.post(f"{B}/policies/{policy['id']}/versions/1/activate")


async def test_unknown_upstream_is_refused(admin):
    for upstream in ("postgres", "http://169.254.169.254", "localhost"):
        assert (await admin.post(f"{B}/apis", json={"name": "x", "upstream": upstream})).status_code == 422


async def test_upstreams_belong_to_one_tenant(admin, tenant):
    async with as_role("security_admin", await new_tenant()) as other:
        theirs = await backend(other)
    assert (await admin.post(f"{B}/apis", json={"name": "x", "upstream": theirs})).status_code == 422
    assert theirs not in (await admin.get(f"{B}/upstreams")).text
    api, _ = await register(admin)
    body = {"name": "items", "upstream": theirs}
    assert (await admin.put(f"{B}/apis/{api['id']}", json=body)).status_code == 422
    async with as_role("super_admin") as c:
        again = {"tenant_id": tenant, "name": theirs, "host": "other.test", "port": 80}
        assert (await c.post(f"{B}/platform/upstreams", json=again)).status_code == 409
        for bad in ({"host": "a b"}, {"host": "http://x"}, {"port": 0}, {"name": "../x"}):
            assert (await c.post(f"{B}/platform/upstreams", json={**again, **bad})).status_code == 422, bad
        mine = await backend(admin)
        assert (await c.delete(f"{B}/platform/upstreams/{mine}")).status_code == 409  # in use
        assert (await c.delete(f"{B}/platform/upstreams/{theirs}")).status_code == 204


async def test_import_versions(admin):
    api, first = await register(admin)
    assert first.json()["version"] == 1 and first.json()["endpoints"] == 1
    again = await admin.post(f"{B}/apis/{api['id']}/import-openapi", content=json.dumps(SPEC))
    assert again.json()["version"] == 2
    assert len((await admin.get(f"{B}/apis/{api['id']}/endpoints")).json()) == 1


def changed(**changes) -> str:
    return json.dumps({**SPEC, **changes})


@pytest.mark.parametrize(
    ("document", "status"),
    {
        "not a document": ("[1, 2]", 422),
        "broken": ("{", 422),
        "alias bomb": ("a: &a [x, x]\nb: &b [*a, *a]\nc: [*b, *b]", 422),
        "python object": ("!!python/object/apply:os.system ['id']", 422),
        "other version": (changed(openapi="3.1.0"), 422),
        "invalid": (json.dumps({"openapi": "3.0.3", "paths": {}}), 422),
        "remote reference": (changed(components={"schemas": {"X": {"$ref": "http://169.254.169.254/"}}}), 422),
        "local file": (changed(components={"schemas": {"X": {"$ref": "file:///etc/passwd"}}}), 422),
        "deep": ("[" * 5000, 422),
        "no operations": (changed(paths={}), 422),
        "too large": (" " * (2 * 1024 * 1024 + 1), 413),
        "partial parameter": (changed(paths={"/v{n}x": {"get": {
            "parameters": [{"name": "n", "in": "path", "required": True, "schema": {"type": "string"}}],
            "responses": {"200": {"description": "ok"}}}}}), 422),
    }.values(),
)  # fmt: skip
async def test_bad_documents(admin, document, status):
    api = (await admin.post(f"{B}/apis", json={"name": "x", "upstream": await backend(admin)})).json()
    reply = await admin.post(f"{B}/apis/{api['id']}/import-openapi", content=document)
    assert reply.status_code == status, reply.text


async def test_overlapping_apis_are_refused(admin):
    await register(admin)
    _, second = await register(admin, json.loads(json.dumps(SPEC).replace("item_id", "other")), "second")
    assert second.status_code == 422 and "overlaps" in second.text


@pytest.mark.parametrize(
    "change",
    [
        {"type": "allow"},
        {"mode": "monitor"},
        {"roles": []},
        {"public": True},
        {"surprise": 1},
        {"bind": [{"claim": "x"}]},
        {"match": {"path": "/a*b"}},
        {"match": {"path": "no-slash"}},
    ],
)
async def test_invalid_policies_are_refused(admin, change):
    reply = await admin.post(
        f"{B}/policies", json={"name": "p", "reason": "test", "definition": {**ALLOW, **change}}
    )
    assert reply.status_code == 422


async def test_policies_the_gateway_would_refuse_cannot_be_activated(admin, reviewer):
    await register(admin)
    for change in (
        {"match": {"path": "/itmes"}},
        {"bind": [{"param": "id", "claim": "x"}]},
        {"bind": [{"body": "id", "claim": "x"}]},
    ):
        assert (await activate(admin, reviewer, {**ALLOW, **change})).status_code == 422
    assert {p["active_version"] for p in (await admin.get(f"{B}/policies")).json()} == {None}
    assert (await activate(admin, reviewer, ALLOW)).status_code == 200


async def of(tenant) -> dict | None:
    return next((t for t in (await build())["tenants"] if t["id"] == tenant), None)


async def test_bundle_follows_changes(admin, reviewer, tenant):
    await register(admin)
    await activate(admin, reviewer, ALLOW)
    key = (await admin.post(f"{B}/credentials", json={"name": "k", "roles": ["reporting"]})).json()
    entry = await of(tenant)
    assert entry["apis"][0]["classes"] == {"GET /items/{item_id}": "standard"}
    assert len(entry["policies"]) == len(entry["credentials"]) == 1
    assert key["key"] not in json.dumps(entry)

    policy_id = entry["policies"][0]["id"]
    off = {"definition": ALLOW, "enabled": False, "reason": "switch off"}
    version = (await admin.post(f"{B}/policies/{policy_id}/versions", json=off)).json()
    assert len((await of(tenant))["policies"]) == 1  # proposing changes nothing
    await approve(reviewer, policy_id, version)
    await admin.post(f"{B}/policies/{policy_id}/versions/2/activate")
    await admin.post(f"{B}/credentials/{key['id']}/revoke")
    entry = await of(tenant)
    assert entry["policies"] == entry["credentials"] == []

    async with as_role("super_admin") as c:
        await c.post(f"{B}/tenants/{tenant}/suspend")
        assert await of(tenant) is None
        await c.post(f"{B}/tenants/{tenant}/resume")
        assert await of(tenant)


async def test_bundle_access(admin, tenant):
    async with client() as c:
        for value in ("", "Bearer ", "Bearer wrong", settings.gateway_token):
            assert (await c.get("/internal/v1/bundle", headers={"Authorization": value})).status_code == 401
        good = {"Authorization": f"Bearer {settings.gateway_token}"}
        first = await c.get("/internal/v1/bundle", headers=good)
        assert first.status_code == 200
        key = bundle.SIGNING_KEY.public_key()
        payload = first.json()["payload"]
        signature = base64.b64decode(first.json()["signature"])
        key.verify(signature, f"aegis-bundle-v1\n{payload}".encode())
        again = await c.get("/internal/v1/bundle", headers={**good, "If-None-Match": first.headers["etag"]})
        assert again.status_code == 304
        seq, at, signature = again.headers["x-aegis-fresh"].split(".")
        key.verify(base64.b64decode(signature), f"aegis-fresh-v1\n{seq}.{at}".encode())
        assert int(seq) == json.loads(payload)["seq"] and abs(time.time() - int(at)) < 5
    # An operator's token is not a gateway's token.
    assert (await admin.get("/internal/v1/bundle")).status_code == 401


async def test_secrets_are_shown_once_and_changes_are_audited(admin):
    made = (await admin.post(f"{B}/credentials", json={"name": "k", "roles": ["reporting"]})).json()
    assert made["key"].startswith("aegis_live_") and len(made["key"].split("_")) == 4
    listed = (await admin.get(f"{B}/credentials")).text
    log = (await admin.get(f"{B}/audit-logs")).json()
    assert log[0]["action"] == "credential.create" and log[0]["actor"].startswith("security_admin.operator")
    for text in (listed, json.dumps(log)):
        assert made["key"] not in text and "secret_hash" not in text


async def test_conflicts_reveal_nothing(admin):
    body = {"name": "same", "upstream": await backend(admin)}
    await admin.post(f"{B}/apis", json=body)
    reply = await admin.post(f"{B}/apis", json=body)
    assert reply.status_code == 409 and reply.json() == {"detail": "Conflicts with an existing record"}


async def test_signing_keys_come_over_tls_only():
    """Whoever could alter an answer over plain HTTP would decide which tokens are genuine."""
    issuer = {"issuer": "https://i.test", "audience": "api", "jwks_url": "http://i.test/jwks"}
    body = {
        "slug": f"t-{uuid4().hex[:12]}",
        "name": "t",
        "hosts": [f"{uuid4().hex}.test"],
        "issuers": [issuer],
    }
    async with as_role("super_admin") as c:
        reply = await c.post(f"{B}/tenants", json=body)
    assert reply.status_code == 422 and "jwks_url" in reply.text
