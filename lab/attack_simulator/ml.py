"""Scoring in shadow: a model registered and watched, changing nothing.

The model in lab/models was trained on synthetic data (docs/ml/evaluation-seed7.md).
Lab traffic is not that data, so what it flags here is shown, not judged.
"""

import base64
import json
import time
from pathlib import Path
from uuid import uuid4

from lab.attack_simulator.world import GATEWAY, http, identity, operator, wait_until

MODELS = Path(__file__).parent.parent / "models"
BANK_A = {"Host": "bank-a.lab.test"}


def register(platform) -> dict:
    """The lab model, in shadow. Registering it again changes nothing."""
    entry = json.loads((MODELS / "logistic_regression.json").read_text(encoding="utf-8"))
    for m in platform.get("/ml/models").raise_for_status().json():
        if m["sha256"] == entry["sha256"]:
            model = m
            break
    else:
        content = (MODELS / entry["file"]).read_bytes()
        keep = ("name", "version", "sha256", "output", "entity_kind", "inputs", "preprocessing", "classes", "threshold",
                "dataset", "code_commit", "reference")  # fmt: skip
        body = {k: entry[k] for k in keep} | {
            "content": base64.b64encode(content).decode(),
            "metrics": {"test_macro_f1": entry["test_macro_f1"], "onnx_difference": entry["onnx_difference"]},
        }
        model = platform.post("/ml/models", json=body).raise_for_status().json()
    if model["state"] == "candidate":
        reason = {"state": "shadow", "reason": "lab: watch it before anyone approves it"}
        model = platform.put(f"/ml/models/{model['id']}/state", json=reason).raise_for_status().json()
    return model


def traffic(run: str) -> tuple[str, str, list[int]]:
    """A customer using their account, and another walking through other people's,
    across a minute boundary so that windows close."""
    normal, walker = f"ml-normal-{run}", f"ml-walker-{run}"
    statuses = []
    end = time.monotonic() + 65
    n = 0
    while time.monotonic() < end:
        mine = identity("customer-100", sub=normal)
        statuses.append(
            http.get(f"{GATEWAY}/api/v1/accounts/acc-1001", headers={**BANK_A, **mine}).status_code
        )
        if n < 40:
            theirs = identity("customer-100", sub=walker, account_ids=["acc-1001"])
            path = f"/api/v1/accounts/acc-{1002 + n}"
            statuses.append(http.get(GATEWAY + path, headers={**BANK_A, **theirs}).status_code)
        n += 1
        time.sleep(1.5)
    return normal, walker, statuses


def main(report) -> None:
    platform, analyst = operator("platform-admin"), operator("bank-a-analyst")
    model = register(platform)
    report(
        "A model starts in shadow",
        [] if model["state"] == "shadow" else [f"state {model['state']}"],
        model["name"],
    )

    run = uuid4().hex[:8]
    normal, walker, statuses = traffic(run)
    allowed, refused = statuses.count(200), statuses.count(403)
    problems = (
        []
        if allowed and refused and allowed + refused == len(statuses)
        else [f"statuses {sorted(set(statuses))}"]
    )
    report("Enforcement as usual while scoring", problems, f"{allowed} allowed, {refused} refused")

    def scored(who):
        rows = analyst.get("/ml/predictions", params={"entity_id": who}).raise_for_status().json()
        return [r for r in rows if r["model"] == model["name"]]

    # A minute closes 15 seconds after it ends; the worker then reads within a second.
    wait_until(lambda: scored(normal) and scored(walker), seconds=150, what="predictions")
    rows = scored(normal) + scored(walker)
    problems = [f"counted towards risk: {r['entity_id']}" for r in rows if r["active"]]
    report("Minutes scored in shadow, counted nowhere", problems, f"{len(rows)} minutes")
    walked = max(r["score"] for r in scored(walker))
    usual = max(r["score"] for r in scored(normal))
    report("What the model made of the lab", [],
           f"walker {walked:.2f}, customer {usual:.2f} (trained on other traffic: shown, not judged)")  # fmt: skip

    other = operator("bank-b-analyst")
    leaked = other.get("/ml/predictions", params={"entity_id": walker}).raise_for_status().json()
    report("Bank B cannot see bank A's predictions", [f"{len(leaked)} rows"] if leaked else [])
