"""Finds configuration the gateway would refuse, before it is saved.

The gateway compiles a tenant's configuration as a whole and keeps the old one
if any part is wrong. Without this check an administrator would see "active"
while nothing changed.
"""

import re

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import distinct_on

from app.in_force import IN_FORCE
from app.tables import apis, specifications, upstreams

# A property that can be missing would let a request avoid the limit.
COUNTABLE = {"distinct": ("string", "integer", "number"), "total": ("integer", "number")}
METHODS = ("get", "head", "post", "put", "patch", "delete", "options")


def _resolve(doc: dict, value: dict) -> dict:
    for _ in range(10):
        if "$ref" not in value:
            return value
        target = doc
        for part in value["$ref"][2:].split("/"):
            target = target[part.replace("~1", "/").replace("~0", "~")]
        value = target
    raise HTTPException(422, "A reference in the document is circular")


def _required(doc: dict, body: dict) -> dict[str, str]:
    """Properties that every request must have, and their types."""
    schema = _resolve(doc, body["content"]["application/json"]["schema"])
    found = {}
    for name in schema.get("required", []) if body.get("required") else []:
        value = _resolve(doc, schema.get("properties", {}).get(name, {}))
        if not value.get("nullable"):
            found[name] = value.get("type", "")
    return found


def routes(doc: dict) -> dict[tuple[str, str], dict[str, str] | None]:
    """Map each (method, path) to its required body properties; None without a body."""
    found = {}
    for path, item in doc["paths"].items():
        for segment in path.split("/"):
            if re.search(r"[{}]", segment) and not re.fullmatch(r"\{[^{}]+\}", segment):
                raise HTTPException(422, f"{path}: a parameter must be a whole path segment")
        for method in METHODS:
            if method not in item:
                continue
            body = item[method].get("requestBody")
            if body is not None:
                content = _resolve(doc, body).get("content", {})
                if set(content) != {"application/json"} or "schema" not in content["application/json"]:
                    raise HTTPException(
                        422, f"{method.upper()} {path}: only application/json bodies with a schema"
                    )
            found[method.upper(), path] = None if body is None else _required(doc, _resolve(doc, body))
    return found


def covers(match: dict, method: str, path: str) -> bool:
    if match["methods"] and method not in match["methods"]:
        return False
    prefix = match["path"].removesuffix("*")
    return path.startswith(prefix) if prefix != match["path"] else path == prefix


async def check(c, activating=None) -> None:
    """Check the whole tenant inside the current transaction; raise 422 to undo it."""
    latest = (
        select(specifications.c.api_id, specifications.c.document)
        .ext(distinct_on(specifications.c.api_id))
        .join(apis, apis.c.id == specifications.c.api_id)
        .order_by(specifications.c.api_id, specifications.c.version.desc())
    )
    everything: dict[tuple[str, str], dict[str, str] | None] = {}
    shapes: dict[tuple[str, str], str] = {}
    for row in (await c.execute(latest)).mappings().all():
        for (method, path), body in routes(row["document"]).items():
            shape = (method, re.sub(r"\{[^}]+\}", "{}", path))
            if shape in shapes:
                raise HTTPException(422, f"{method} {path} overlaps with {shapes[shape]} in this tenant")
            shapes[shape] = path
            everything[method, path] = body

    for policy in (await c.execute(IN_FORCE)).mappings().all():
        definition = policy["definition"]
        if definition["type"] == "egress":
            if policy["id"] == activating:
                known = set((await c.execute(select(upstreams.c.name))).scalars())
                if missing := set(definition["upstreams"]) - known:
                    raise HTTPException(422, f"Not a backend of this tenant: {', '.join(sorted(missing))}")
            continue
        matched = [(m, p, b) for (m, p), b in everything.items() if covers(definition["match"], m, p)]
        if not matched and policy["id"] == activating:
            raise HTTPException(422, "The policy matches no endpoint of any imported API")
        first_step = definition.get("after")
        if first_step and not any(covers(first_step, m, p) for m, p in everything):
            raise HTTPException(
                422, f"Policy '{policy['name']}': the step that must come first matches no endpoint"
            )
        for method, path, body in matched:
            for kind, types in COUNTABLE.items():
                counted = definition.get(kind)
                if counted and (body or {}).get(counted["body"]) not in types:
                    raise HTTPException(
                        422,
                        f"Policy '{policy['name']}': {method} {path}: '{counted['body']}' must be a "
                        f"required body property of type {' or '.join(types)}",
                    )
            for bind in definition.get("bind", []):
                if bind["param"] and f"{{{bind['param']}}}" not in path.split("/"):
                    raise HTTPException(
                        422, f"Policy '{policy['name']}': {path} has no parameter '{bind['param']}'"
                    )
                if bind.get("response") and method != "GET":
                    # Anything else would already have changed data.
                    raise HTTPException(
                        422,
                        f"Policy '{policy['name']}': {method} {path}: only GET can be checked by its reply",
                    )
                if bind["body"] and body is None:
                    raise HTTPException(422, f"Policy '{policy['name']}': {method} {path} has no body")
