"""The security score of one API, from 0 to 100.

It starts at 100. Each weakness costs points, up to a limit per kind, and every
deduction names its cause and the remedy. The weights are judgement, not
science: use the score to compare an API with itself over time.
"""

from app import sensitive
from app.compatibility import covers, resolve

# points for each case, the most for all of them, and the remedy
WEIGHTS = {
    "serious weakness proven by a scan": (10, 40, "See the issues of this API"),
    "undocumented endpoint on the backend": (10, 30, "Document it and add a policy, or remove it"),
    "anyone may change data": (15, 30, "Require a login, or make sure this is intended"),
    "object in the path, but no ownership rule": (10, 30, "Add `bind` to the authorization policy"),
    "sensitive field in a reply without masking": (5, 15, "Add a response policy, or stop sending it"),
    "no rate limit": (3, 15, "Add a rate limit policy"),
    "deprecated, but still in use": (5, 10, "Move its users, then remove it"),
    "permitted, but not used for 30 days": (2, 10, "Remove the endpoint or its policy"),
    "the specification does not describe the reply": (1, 5, "Describe replies, so that leaks can be found"),
}


def _fields(doc: dict, schema: dict, depth: int = 0):
    """Names of all properties in a schema. Deep or circular parts are left out."""
    if depth > 8 or not isinstance(schema, dict):
        return
    schema = resolve(doc, schema)
    for name, value in schema.get("properties", {}).items():
        yield name
        yield from _fields(doc, value, depth + 1)
    if "items" in schema:
        yield from _fields(doc, schema["items"], depth + 1)
    for part in ("allOf", "anyOf", "oneOf"):
        for one in schema.get(part, []):
            yield from _fields(doc, one, depth + 1)


def sensitive_fields(doc: dict) -> list[dict]:
    """Where the specification says that sensitive data travels."""
    found = []
    for path, item in doc["paths"].items():
        for method, op in item.items():
            if not isinstance(op, dict) or "responses" not in op:
                continue
            parts = [("request", op.get("requestBody", {}))]
            parts += [("reply", r) for code, r in op["responses"].items() if str(code).startswith("2")]
            for direction, part in parts:
                for media in resolve(doc, part).get("content", {}).values():
                    for name in sorted(set(_fields(doc, media.get("schema", {})))):
                        if kind := sensitive.kind(name):
                            found.append({
                                "method": method.upper(), "path": path, "in": direction, "field": name, "kind": kind,
                            })  # fmt: skip
    return [f for n, f in enumerate(found) if f not in found[:n]]  # several replies can share a field


def _silent(doc: dict, method: str, path: str) -> bool:
    """Whether a successful reply has a body that the specification leaves open."""
    replies = doc["paths"][path][method.lower()]["responses"]
    good = [
        resolve(doc, r) for code, r in replies.items() if str(code).startswith("2") and str(code) != "204"
    ]
    return any(not media.get("schema") for r in good for media in r.get("content", {"": {}}).values())


def score(doc: dict, endpoints: list[dict], policies: list[dict], shadows: list[dict], issues=()) -> dict:
    """`endpoints` come from `inventory.drift`, `policies` are the ones in force."""
    cases: dict[str, list[str]] = {name: [] for name in WEIGHTS}
    for i in issues:
        cases["serious weakness proven by a scan"].append(f"{i['title']}: {i['method']} {i['path']}")
    for s in shadows:
        cases["undocumented endpoint on the backend"].append(
            f"{', '.join(s['methods']) or 'any'} {s['template']}"
        )
    leaks = [f for f in sensitive_fields(doc) if f["in"] == "reply"]
    for e in endpoints:
        method, path, name = e["method"], e["path"], f"{e['method']} {e['path']}"
        rules = [p for p in policies if "match" in p and covers(p["match"], method, path)]
        grants = [p for p in rules if p["type"] == "authorization"]
        enforced = [p for p in rules if p["mode"] == "enforce"]
        if e["state"] == "deprecated_in_use":
            cases["deprecated, but still in use"].append(name)
        if not grants:
            continue  # nobody gets in, so the rest cannot matter
        if method not in ("GET", "HEAD", "OPTIONS") and any(g["public"] for g in grants):
            cases["anyone may change data"].append(name)
        if "{" in path and any(not g["public"] and not g["bind"] and not g["when"] for g in grants):
            cases["object in the path, but no ownership rule"].append(name)
        if not any(p["type"] == "rate_limit" for p in enforced):
            cases["no rate limit"].append(name)
        if e["state"] == "unused":
            cases["permitted, but not used for 30 days"].append(name)
        hidden = {f.lower() for p in enforced if p["type"] == "response" for f in p["fields"]}
        for leak in leaks:
            if (leak["method"], leak["path"]) == (method, path) and leak["field"].lower() not in hidden:
                cases["sensitive field in a reply without masking"].append(f"{name}: {leak['field']}")
        if _silent(doc, method, path):
            cases["the specification does not describe the reply"].append(name)
    deductions = [
        {"reason": reason, "points": min(each * len(where), most), "where": where[:20], "count": len(where), "remedy": fix}
        for reason, (each, most, fix) in WEIGHTS.items()
        if (where := cases[reason])
    ]  # fmt: skip
    deductions.sort(key=lambda d: -d["points"])
    return {"score": max(0, 100 - sum(d["points"] for d in deductions)), "deductions": deductions}
