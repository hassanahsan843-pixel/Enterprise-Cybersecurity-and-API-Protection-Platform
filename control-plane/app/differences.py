"""What changed between two versions of a specification."""

from app.compatibility import METHODS, resolve


def _references(value) -> set[str]:
    if isinstance(value, list):
        return set().union(*(_references(v) for v in value))
    if isinstance(value, dict):
        own = {value["$ref"]} if isinstance(value.get("$ref"), str) else set()
        return own.union(*(_references(v) for v in value.values()))
    return set()


def _operations(doc: dict | None) -> dict[str, tuple]:
    """Each operation with everything it refers to, so a changed component counts too."""
    found = {}
    for path, item in (doc or {"paths": {}})["paths"].items():
        for method in METHODS:
            if method in item:
                parts = [
                    item[method],
                    item.get("parameters", []),
                    item[method].get("security", doc.get("security")),
                ]
                used, waiting = {}, _references(parts)
                while waiting:
                    ref = waiting.pop()
                    used[ref] = resolve(doc, {"$ref": ref})
                    waiting |= _references(used[ref]) - used.keys()
                found[f"{method.upper()} {path}"] = (*parts, used)
    return found


def between(old: dict | None, new: dict) -> dict[str, list[str]]:
    a, b = _operations(old), _operations(new)
    return {
        "added": sorted(b.keys() - a.keys()),
        "removed": sorted(a.keys() - b.keys()),
        "changed": sorted(k for k in a.keys() & b.keys() if a[k] != b[k]),
    }
