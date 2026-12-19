"""The restore drill's two halves: records written before the database is lost,
and the checks after it is restored. scripts/dev.py does the losing."""

import json
import sys

from lab.attack_simulator.world import operator


def mark(run: str, phase: str) -> None:
    """An incident with a chain of three notes, in bank A."""
    analyst = operator("bank-a-analyst")
    title = f"restore drill {run} {phase}"
    incident = analyst.post("/incidents", json={"title": title, "severity": "LOW"}).raise_for_status().json()
    for n in range(3):
        note = {"kind": "note", "note": f"note {n} written {phase} the backup"}
        analyst.post(f"/incidents/{incident['id']}/evidence", json=note).raise_for_status()
    head = analyst.get(f"/incidents/{incident['id']}/evidence/verify").raise_for_status().json()["head"]
    print(json.dumps({"incident": incident["id"], "head": head}), flush=True)


def check(run: str, heads: list[str], report) -> None:
    """heads: each incident's chain head when it was written, before then after."""
    analyst = operator("bank-a-analyst")
    titles = {
        i["title"]: i["id"]
        for i in analyst.get("/incidents", params={"limit": 200}).raise_for_status().json()
    }
    for phase, head in zip(("before", "after"), heads, strict=True):
        found = titles.get(f"restore drill {run} {phase}")
        if not found:
            report(f"[restore] the incident written {phase} the backup is back", ["missing"])
            continue
        chain = analyst.get(f"/incidents/{found}/evidence/verify").raise_for_status().json()
        # The same head means the same entries, in the same order, unchanged.
        problems = [] if chain.get("intact") and chain.get("head") == head else [str(chain)]
        report(f"[restore] the incident written {phase} the backup is back, its chain unchanged", problems)
    for admin in ("bank-a-admin", "bank-b-admin"):
        audit = operator(admin).get("/audit-logs/verify").raise_for_status().json()
        problems = [] if audit["first_broken"] is None and audit["entries"] > 0 else [str(audit)]
        report(
            f"[restore] {admin.split('-admin')[0]}'s audit chain is intact",
            problems,
            f"{audit['entries']} entries",
        )


if __name__ == "__main__":
    mark(*sys.argv[1:3])
