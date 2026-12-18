"""An incident from start to finish: an attack is found in search, an analyst
opens an incident and proposes a block, a second person approves it, gateways
enforce it for that bank only, and it is ended early (ADR 0020)."""

import time
from uuid import uuid4

from lab.attack_simulator.world import GATEWAY, http, identity, operator, wait_until

BANK_A, BANK_B = {"Host": "bank-a.lab.test"}, {"Host": "bank-b.lab.test"}


def request(host: dict, path: str, **claims) -> tuple[int, str]:
    reply = http.get(GATEWAY + path, headers=host | identity(**claims))
    return reply.status_code, reply.headers.get("x-request-id", "")


def decision(analyst, request_id: str) -> dict:
    def find():
        found = analyst.get("/events", params={"request_id": request_id}).raise_for_status().json()
        return [e for e in found if e["action"] != "MONITORED"]

    return wait_until(find, seconds=10, what=f"event for {request_id}")[0]


def main(report) -> None:
    analyst, admin = operator("bank-a-analyst"), operator("bank-a-admin")
    foreign = operator("bank-b-analyst")
    run = uuid4().hex[:8]
    walker = f"incident-walker-{run}"

    # The attack: someone else's account.
    status, rid = request(
        BANK_A, "/api/v1/accounts/acc-1002", name="customer-100", sub=walker, account_ids=["acc-1001"]
    )
    seen = decision(analyst, rid)
    address = seen["source_ip"]
    report("The attack is refused and recorded", [] if status == 403 else [f"status {status}"], address)

    began = time.monotonic()

    def searchable():
        found = analyst.get("/search/events", params={"request_id": rid}).raise_for_status().json()
        return found["total"] == 1 and found["events"]

    wait_until(searchable, seconds=60, what="the event in search")
    lag = time.monotonic() - began
    theirs = foreign.get("/search/events", params={"request_id": rid}).raise_for_status().json()
    hostile = (
        foreign.get("/search/events", params={"text": f"* OR request_id:{rid}"}).raise_for_status().json()
    )
    problems = (
        [f"bank B finds it: {theirs['total']}, {hostile['total']}"]
        if theirs["total"] or hostile["total"]
        else []
    )
    report("Found in search, by its own bank only", problems, f"after {lag:.1f}s")

    title = f'<img src=x onerror="alert(1)"> walking from {address}'
    incident = analyst.post("/incidents", json={"title": title, "severity": "HIGH"}).raise_for_status().json()
    i = incident["id"]
    analyst.post(
        f"/incidents/{i}/evidence", json={"kind": "event", "event_id": seen["event_id"]}
    ).raise_for_status()
    body = {"kind": "block_ip", "target": address, "minutes": 5, "reason": f"walks through accounts ({run})"}
    action = analyst.post(f"/incidents/{i}/responses", json=body).raise_for_status().json()
    approve = f"/incidents/{i}/responses/{action['id']}/approve"
    problems = []
    if (code := analyst.post(approve, json={}).status_code) != 403:
        problems.append(f"the analyst approved: {code}")
    # Nothing is enforced while it waits for approval.
    if (code := request(BANK_A, "/api/v1/accounts/acc-1001", name="customer-100")[0]) != 200:
        problems.append(f"blocked before approval: {code}")
    report("A response waits for a second person", problems, "proposed by an analyst")

    done = admin.post(approve, json={"comment": "the events show it"}).raise_for_status().json()
    began = time.monotonic()

    def blocked():
        code, request_id = request(BANK_A, "/api/v1/accounts/acc-1001", name="customer-100")
        return code == 403 and decision(analyst, request_id)["reason_code"] == "IP_BLOCKED"

    wait_until(blocked, seconds=30, what="the block at the gateways")
    took = time.monotonic() - began
    problems = [] if done["state"] == "executed" else [done["state"]]
    # Bank B's own policies decide for bank B: a block is for one bank.
    b_code = request(BANK_B, "/api/v1/accounts/acc-1003", name="bank-b-customer")[0]
    if b_code == 403:
        problems.append("bank B blocked too")
    report("Approved: the address is blocked at bank A only", problems, f"after {took:.1f}s; bank B {b_code}")

    block = done["result"]["block_id"]
    admin.post(f"/ip-blocks/{block}/end").raise_for_status()
    wait_until(lambda: request(BANK_A, "/api/v1/accounts/acc-1001", name="customer-100")[0] == 200,
               seconds=30, what="the block to end")  # fmt: skip
    report("Ended early: requests pass again", [])

    close = {"status": "closed", "resolution": "true_positive", "comment": "blocked, then ended after review"}
    analyst.put(f"/incidents/{i}", json=close).raise_for_status()
    detail = analyst.get(f"/incidents/{i}").raise_for_status().json()
    chain = analyst.get(f"/incidents/{i}/evidence/verify").raise_for_status().json()
    kinds = [e["kind"] for e in detail["evidence"]]
    problems = (
        [] if chain["intact"] and kinds.count("action") == 2 and detail["title"] == title else [str(chain)]
    )
    if foreign.get(f"/incidents/{i}").status_code != 404:
        problems.append("bank B sees the incident")
    report("The record is intact and private", problems, f"{chain['entries']} entries chained")
