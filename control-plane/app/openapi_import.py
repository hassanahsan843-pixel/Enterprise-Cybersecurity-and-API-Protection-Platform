"""Reads an untrusted OpenAPI document safely."""

import json

import yaml
from fastapi import HTTPException
from openapi_spec_validator import OpenAPIV30SpecValidator

MAX_BYTES = 2 * 1024 * 1024
MAX_DEPTH = 60
METHODS = ("get", "head", "post", "put", "patch", "delete", "options")
CLASSES = ("public", "standard", "critical")


class _Loader(yaml.SafeLoader):
    """No aliases: a few lines of nested aliases can expand to gigabytes."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.events.AliasEvent):
            raise yaml.YAMLError("YAML aliases are not supported")
        return super().compose_node(parent, index)


# Keep dates as text, as JSON would.
_Loader.yaml_implicit_resolvers = {
    k: [r for r in v if r[0] != "tag:yaml.org,2002:timestamp"]
    for k, v in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def _reject(message: str) -> HTTPException:
    return HTTPException(422, message)


def _check(value, depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        raise _reject("The document is nested too deeply")
    if isinstance(value, dict):
        ref = value.get("$ref")
        # A remote reference would make the server fetch an attacker's URL.
        if isinstance(ref, str) and not ref.startswith("#/"):
            raise _reject("Only references inside the document are supported")
        for k, v in value.items():
            if not isinstance(k, str):
                raise _reject("Keys must be text; quote status codes such as '200'")
            _check(v, depth + 1)
    elif isinstance(value, list):
        for v in value:
            _check(v, depth + 1)


def parse(data: bytes) -> tuple[dict, list[dict]]:
    """Return the document and its endpoints, or raise a 4xx error."""
    if len(data) > MAX_BYTES:
        raise HTTPException(413, "The document is larger than 2 MB")
    try:
        doc = yaml.load(data.decode("utf-8"), Loader=_Loader)
        json.dumps(doc, allow_nan=False)
    except (yaml.YAMLError, UnicodeDecodeError, ValueError, TypeError, RecursionError):
        raise _reject("The document is not valid JSON or YAML") from None
    if not isinstance(doc, dict) or not str(doc.get("openapi", "")).startswith("3.0."):
        raise _reject("Only OpenAPI 3.0 is supported at present")
    _check(doc)
    error = next(iter(OpenAPIV30SpecValidator(doc).iter_errors()), None)
    if error:
        where = "/".join(str(p) for p in getattr(error, "absolute_path", []))
        raise _reject(f"Not a valid OpenAPI document near '{where}'"[:300])

    endpoints = []
    for path, item in doc["paths"].items():
        if "$ref" in item:
            raise _reject(f"{path}: path references are not supported")
        for method in METHODS:
            if op := item.get(method):
                route_class = op.get("x-aegis-class", "standard")
                if route_class not in CLASSES:
                    raise _reject(
                        f"{method.upper()} {path}: x-aegis-class must be one of {', '.join(CLASSES)}"
                    )
                endpoints.append({
                    "method": method.upper(), "path": path, "route_class": route_class,
                    "deprecated": bool(op.get("deprecated", False)),
                })  # fmt: skip
    if not endpoints:
        raise _reject("The document has no operations")
    return doc, endpoints
