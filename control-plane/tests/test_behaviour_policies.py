"""Policies about risk and business processes. Their effect is tested in the gateway."""

import copy

import pytest
from app.models import Definition
from pydantic import ValidationError

from tests.test_deeper_policies import B, activate, register

PAY = {
    "openapi": "3.0.3",
    "info": {"title": "t", "version": "1"},
    "components": {"schemas": {"Amount": {"type": "number"}}},
    "paths": {
        "/basket": {"get": {"responses": {"200": {"description": "ok"}}}},
        "/pay": {
            "post": {
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["to", "amount", "maybe"],
                                "properties": {
                                    "to": {"type": "string"},
                                    "amount": {"$ref": "#/components/schemas/Amount"},
                                    "maybe": {"type": "number", "nullable": True},
                                    "tip": {"type": "number"},
                                },
                            }
                        }
                    },
                },
                "responses": {"201": {"description": "ok"}},
            }
        },
    },
}
RISK = {"type": "risk", "match": {"path": "/*"}}
FLOW = {"type": "flow", "match": {"path": "/pay"}, "window_seconds": 600}


@pytest.mark.parametrize(
    "bad",
    [
        RISK,
        {**RISK, "block_at": 49},
        {**RISK, "block_at": 101},
        {**RISK, "challenge_at": 60},
        {**RISK, "block_at": 60, "acr_values": ["mfa"]},
        {**RISK, "challenge_at": 70, "block_at": 60, "acr_values": ["mfa"]},
        {**RISK, "challenge_at": 60, "acr_values": ['mfa", realm="x']},
        {**RISK, "challenge_at": 60, "acr_values": ["a\r\nSet-Cookie:x"]},
        FLOW,
        {**FLOW, "total": {"body": "amount", "limit": 0}},
        {**FLOW, "total": {"body": "amount", "limit": float("inf")}},
        {**FLOW, "total": {"body": "amount", "limit": 5}, "distinct": {"body": "to", "limit": 5}},
        {**FLOW, "distinct": {"body": "to", "limit": 1001}},
    ],
)
def test_refused(bad):
    with pytest.raises(ValidationError):
        Definition.model_validate(bad)


def test_risk_only_watches_unless_told_otherwise():
    assert Definition.model_validate({**RISK, "block_at": 80}).root.mode == "monitor"


async def test_flow_must_fit_the_specification(admin, reviewer):
    await register(admin, copy.deepcopy(PAY))
    for limits in (
        {"total": {"body": "tip", "limit": 5}},  # optional, so it could be left out
        {"total": {"body": "maybe", "limit": 5}},
        {"total": {"body": "to", "limit": 5}},
        {"distinct": {"body": "unknown", "limit": 5}},
        {"after": {"path": "/nothing"}},
    ):
        reply = await activate(admin, reviewer, {**FLOW, **limits})
        assert reply.status_code == 422, limits
    for limits in (
        {"total": {"body": "amount", "limit": 5}},
        {"distinct": {"body": "to", "limit": 5}},
        {"after": {"path": "/basket", "methods": ["GET"]}},
    ):
        reply = await activate(admin, reviewer, {**FLOW, **limits})
        assert reply.status_code == 200, reply.text


async def test_the_specification_cannot_take_a_counted_property_away(admin, reviewer):
    api = await register(admin, copy.deepcopy(PAY))
    flow = {**FLOW, "total": {"body": "amount", "limit": 5}}
    assert (await activate(admin, reviewer, flow)).status_code == 200
    changed = copy.deepcopy(PAY)
    body = changed["paths"]["/pay"]["post"]["requestBody"]
    body["content"]["application/json"]["schema"]["required"] = ["to"]
    assert (await admin.post(f"{B}/apis/{api}/import-openapi", json=changed)).status_code == 422


async def test_no_dry_run(admin, reviewer):
    await register(admin)
    definition = {**RISK, "block_at": 80}
    made = (
        await admin.post(f"{B}/policies", json={"name": "r", "definition": definition, "reason": "try"})
    ).json()
    reply = await admin.post(f"{B}/policies/{made['id']}/versions/1/dry-run")
    assert reply.status_code == 422 and "monitor" in reply.text


OUT = {"type": "egress", "upstreams": ["bank"], "destinations": [{"host": "api.partner.example"}]}


@pytest.mark.parametrize(
    "bad",
    [
        {**OUT, "upstreams": []},
        {**OUT, "destinations": []},
        {**OUT, "destinations": [{"host": "8.8.8.8"}]},
        {**OUT, "destinations": [{"host": "postgres"}]},
        {**OUT, "destinations": [{"host": "*.partner.example"}]},
        {**OUT, "destinations": [{"host": "API.partner.example"}]},
        {**OUT, "destinations": [{"host": "api.partner.example\n"}]},
        {**OUT, "destinations": [{"host": "api.partner.example", "ports": [0]}]},
        {"type": "waf", "match": {"path": "/*"}, "mode": "enforce"},
    ],
)
def test_outbound_and_firewall_refused(bad):
    with pytest.raises(ValidationError):
        Definition.model_validate(bad)


async def test_outbound_rules_are_for_own_backends(admin, reviewer):
    await register(admin, copy.deepcopy(PAY))
    mine = [u["name"] for u in (await admin.get(f"{B}/upstreams")).json()]
    assert (await activate(admin, reviewer, {**OUT, "upstreams": ["bank-of-others"]})).status_code == 422
    reply = await activate(admin, reviewer, {**OUT, "upstreams": mine})
    assert reply.status_code == 200, reply.text
    assert (await activate(admin, reviewer, {"type": "waf", "match": {"path": "/*"}})).status_code == 200
