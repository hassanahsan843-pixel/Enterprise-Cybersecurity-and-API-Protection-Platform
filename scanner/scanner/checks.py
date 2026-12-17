"""Tests for the OWASP API Security Top 10 (2023).

Each test compares an attack with a control, and repeats the attack before
calling it confirmed. What cannot be judged is reported as not tested, never as
passed. Replies are examined here; only field names and status codes leave.
"""

import base64
import re
from collections.abc import Iterator
from secrets import token_hex
from urllib.parse import quote

from scanner.session import SAFE, Callbacks, Reply, Session, Stop

ADDRESS = re.compile(r"(^|_)(url|uri|link|href|webhook|callback|redirect)(_|$)")
POWERFUL = re.compile(r"role|admin|tier|level|limit|balance|score|status|verified|plan", re.IGNORECASE)
REPORTABLE = re.compile(r"/[A-Za-z0-9._~{}/@:-]{0,299}")
DESCRIPTIONS = ("/openapi.json", "/swagger.json", "/v3/api-docs")
TELLING = ("secret", "government ID", "internal", "health")  # never expected in a reply
BURST_READS, BURST_WRITES = 40, 15


class Skip(Exception):
    """This test cannot say anything here. The argument says why."""


def resolve(doc: dict, value: dict) -> dict:
    for _ in range(10):
        if "$ref" not in value:
            return value
        target = doc
        for part in value["$ref"][2:].split("/"):
            target = target[part.replace("~1", "/").replace("~0", "~")]
        value = target
    return {}


def names_in(value, depth: int = 0) -> Iterator[str]:
    """Every property name in a reply."""
    if depth > 10:
        return
    if isinstance(value, dict):
        for k, v in value.items():
            yield str(k)
            yield from names_in(v, depth + 1)
    elif isinstance(value, list):
        for v in value[:20]:
            yield from names_in(v, depth + 1)


def forged(headers: dict) -> list[dict]:
    """Variants of a token that only a backend without checks accepts."""
    kind, _, token = headers.get("authorization", "").partition(" ")
    parts = token.split(".")
    if kind.lower() != "bearer" or len(parts) != 3:
        return []
    none = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
    # Changing the start of the signature always changes its bytes.
    signature = ("A" if parts[2][:1] != "A" else "B") + parts[2][1:]
    return [
        {"authorization": f"Bearer {parts[0]}.{parts[1]}.{signature}"},
        {"authorization": f"Bearer {none}.{parts[1]}."},
    ]


def missing(value) -> str:
    """An identifier of the same form that nobody should have."""
    value = str(value)
    return re.sub(r"\d", "9", value) if re.search(r"[0-8]", value) else value + "9"


class Scan:
    def __init__(self, job: dict, session: Session, callbacks: Callbacks | None):
        self.job, self.s, self.callbacks = job, session, callbacks
        self.doc, self.who = job["document"], job["identities"]
        self.kinds = {k: re.compile(rf"(\w+_)?({p})") for k, p in job["sensitive"].items()}
        self.findings: dict[tuple, dict] = {}
        self.coverage: list[dict] = []
        self.leaking: dict[tuple, tuple] = {}  # operation: (request, status)
        self.called: set[tuple] = set()
        self.spent = False
        self.kept: dict[tuple, dict] = {}  # bodies that change nothing

    # --- results ---

    def found(self, test, method, path, confirmed, identity=None, statuses=(), fields=()) -> None:
        names = sorted({f for f in fields if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", f)})[:20]
        codes = [c for c in statuses if 100 <= c <= 599][:10]
        self.findings[test, method, path] = {
            "test": test, "method": method, "path": path, "confirmed": bool(confirmed),
            "evidence": {"identity": identity, "statuses": codes, "fields": names},
        }  # fmt: skip

    def note(self, test, method, path, outcome, reason=None) -> None:
        self.coverage.append(
            {"test": test, "method": method, "path": path, "outcome": outcome, "reason": reason}
        )

    # --- building requests ---

    def telling(self, reply: Reply) -> list[str]:
        def kind(name: str) -> str | None:
            words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower().replace("-", "_")
            return next((k for k, p in self.kinds.items() if p.fullmatch(words)), None)

        return sorted({n for n in names_in(reply.json) if kind(n) in TELLING})

    def schema(self, op: dict) -> dict:
        described = self.doc["paths"][op["path"]][op["method"].lower()]
        body = resolve(self.doc, described.get("requestBody", {}))
        return resolve(self.doc, body.get("content", {}).get("application/json", {}).get("schema", {}))

    def parameters(self, op: dict, where: str) -> list[dict]:
        item = self.doc["paths"][op["path"]]
        listed = [*item.get("parameters", []), *item[op["method"].lower()].get("parameters", [])]
        return [p for p in (resolve(self.doc, p) for p in listed) if p["in"] == where]

    def value(self, name: str, schema: dict, objects: dict):
        """A value for one parameter: the caller's object, or any that the schema permits."""
        if name in objects:
            return objects[name]
        schema = resolve(self.doc, schema)
        for source in ("example", "default"):
            if source in schema:
                return schema[source]
        if schema.get("enum"):
            return schema["enum"][0]
        kind = schema.get("type")
        if kind in ("integer", "number"):
            low = schema.get("minimum", 1)
            return low + 1 if schema.get("exclusiveMinimum") is True else low
        if kind == "boolean":
            return False
        if kind == "object":
            return self.body(schema, objects)
        if kind == "array":
            return [self.value(name, schema.get("items", {}), objects)] if schema.get("minItems") else []
        if kind == "string" and "pattern" not in schema and "format" not in schema:
            return "x" * max(schema.get("minLength", 1), 1)
        raise Skip("NO_TEST_VALUE")

    def body(self, schema: dict, objects: dict) -> dict:
        properties, needed = schema.get("properties", {}), list(schema.get("required", []))
        if not needed and schema.get("minProperties"):
            needed = [n for n in properties if n in objects][:1] or list(properties)[:1]
        return {n: self.value(n, properties.get(n, {}), objects) for n in needed}

    def path(self, op: dict, objects: dict) -> str:
        path = op["path"]
        for p in self.parameters(op, "path"):
            value = quote(str(self.value(p["name"], p.get("schema", {}), objects)), safe="")
            path = path.replace(f"{{{p['name']}}}", value)
        return path

    def call(self, op: dict, headers: dict, objects: dict, body=None, query: dict | None = None) -> Reply:
        path, query = self.path(op, objects), dict(query or {})
        for p in self.parameters(op, "query"):
            if p.get("required") and p["name"] not in query:
                query[p["name"]] = self.value(p["name"], p.get("schema", {}), objects)
        if query:
            path += "?" + "&".join(f"{quote(k)}={quote(str(v), safe='')}" for k, v in query.items())
        if body is None and op["method"] in ("PUT", "PATCH"):
            body = self.kept[op["path"], op["method"]]
        elif body is None and (schema := self.schema(op)):
            body = self.body(schema, objects)
        reply = self.s.send(op["method"], path, headers, body)
        self.called.add((op["method"], op["path"]))
        if reply.leaks:
            self.leaking.setdefault(
                (op["method"], op["path"]), ((op["method"], path, headers, body), reply.status)
            )
        if reply.status == 429:
            raise Skip("RATE_LIMITED")
        if reply.status == 0:
            raise Skip("UNREACHABLE")
        return reply

    # --- identities ---

    def headers(self, name: str) -> dict:
        if name not in self.who:
            raise Skip("NO_SUCH_IDENTITY")
        return self.who[name]["headers"]

    def objects(self, name: str) -> dict:
        own = self.who[name]["objects"] if name in self.who else {}
        return own or self.who["user_a"]["objects"]

    def user(self, op: dict) -> str:
        """Who may normally use this operation: user A, or the administrator."""
        roles = set(op["roles"])
        if op["public"] or not roles or roles & set(self.who["user_a"]["roles"]):
            return "user_a"
        if "admin" in self.who and roles & set(self.who["admin"]["roles"]):
            return "admin"
        raise Skip("NO_SUCH_IDENTITY")

    def valid(self, op: dict) -> str:
        """Sends the request as someone who may. Without this control, a refusal
        proves nothing."""
        who = self.user(op)
        if not self.call(op, self.headers(who), self.objects(who)).ok:
            raise Skip("VALID_REQUEST_REFUSED")
        return who

    def yes_to_anything(self, op: dict) -> bool:
        """Whether the backend also accepts nonsense. Then a yes proves nothing."""
        fake = re.sub(r"\{[^}]+\}", token_hex(4), op["path"]).rstrip("/") + "/" + token_hex(6)
        return self.s.send(op["method"], fake, self.headers("user_a")).ok

    # --- tests: each gets one operation and says whether it found something ---

    def objects_of_others(self, op: dict) -> bool:
        in_path = [p["name"] for p in self.parameters(op, "path")]
        # In a body, only what a policy calls owned: the receiver of a payment
        # is somebody else's account too.
        in_body = [n for n in self.schema(op).get("properties", {}) if n in op["owned"]]
        if op["public"] or not in_path + in_body or self.user(op) != "user_a":
            raise Skip("NOT_APPLICABLE")
        if "user_b" not in self.who:
            raise Skip("NO_SUCH_IDENTITY")
        mine, theirs = self.who["user_a"]["objects"], self.who["user_b"]["objects"]
        names = [n for n in in_path + in_body if n in mine and n in theirs and mine[n] != theirs[n]]
        if not names:
            raise Skip("NO_TEST_VALUE")
        self.valid(op)
        a, reading = self.headers("user_a"), op["method"] == "GET"
        for name in names:
            target = mine | {name: theirs[name]}
            body = self.unchanged(op, "user_b") if op["method"] in ("PUT", "PATCH") else None
            if body and name in in_body:
                body |= {name: theirs[name]}
            attack = self.call(op, a, target, body)
            if not attack.ok:
                continue
            if name in in_path:
                control = self.call(op, a, mine | {name: missing(theirs[name])}, body)
            else:
                control = self.call(op, a, mine, {})
            sure = self.call(op, a, target, body).ok and not control.ok
            if reading and str(theirs[name]) not in attack.text:
                owner = self.call(op, self.headers("user_b"), theirs)
                sure = sure and owner.ok and owner.text == attack.text
            test = "object_read" if reading else "object_change"
            self.found(test, op["method"], op["path"], sure, "user_a", [attack.status, control.status])
            return True
        return False

    def unchanged(self, op: dict, owner: str) -> dict:
        """A body with values that the owner's object has already, so that nothing
        is lost. Without them, only values that the operator chose are sent."""
        offered, objects = self.schema(op).get("properties", {}), self.who[owner]["objects"]
        now = None
        if "get" in self.doc["paths"][op["path"]]:
            now = self.call({"method": "GET", "path": op["path"]}, self.headers(owner), objects).json
        if not isinstance(now, dict):
            now = objects
        same = {k: v for k, v in now.items() if k in offered}
        if not same or set(self.schema(op).get("required", [])) - same.keys():
            raise Skip("NO_TEST_VALUE")
        return same if op["method"] == "PUT" else dict(list(same.items())[:1])

    def login(self, op: dict) -> bool:
        if op["public"]:
            raise Skip("NOT_APPLICABLE")
        objects = self.objects(self.valid(op))
        first = self.call(op, {}, objects)
        if first.ok:
            sure = self.call(op, {}, objects).ok and not self.yes_to_anything(op)
            self.found("no_login", op["method"], op["path"], sure, "anonymous", [first.status])
        return first.ok

    def tokens(self, op: dict) -> bool:
        if op["public"]:
            raise Skip("NOT_APPLICABLE")
        who = self.valid(op)
        objects = self.objects(who)
        variants = [("forged", h) for h in forged(self.headers(who))]
        if "outsider" in self.who:
            variants.append(("outsider", self.headers("outsider")))
        if not variants:
            raise Skip("NO_TEST_VALUE")
        if self.call(op, {}, objects).ok:
            raise Skip("NOT_APPLICABLE")  # needs no token at all, which is reported already
        for identity, headers in variants:
            first = self.call(op, headers, objects)
            if first.ok:
                sure = self.call(op, headers, objects).ok
                self.found("forged_token", op["method"], op["path"], sure, identity, [first.status])
                return True
        return False

    def fields(self, op: dict) -> bool:
        if op["method"] != "GET":
            raise Skip("NOT_APPLICABLE")
        who = self.user(op)
        reply = self.call(op, self.headers(who), self.objects(who))
        if not reply.ok:
            raise Skip("VALID_REQUEST_REFUSED")
        if names := self.telling(reply):
            self.found("sensitive_reply", "GET", op["path"], True, who, [reply.status], names)
        return bool(names)

    def functions(self, op: dict) -> bool:
        roles = set(op["roles"])
        if op["public"] or roles & set(self.who["user_a"]["roles"]):
            raise Skip("NOT_APPLICABLE")
        if not roles:
            raise Skip("NO_ROLES_KNOWN")
        a, objects = self.headers("user_a"), self.objects("user_a")
        first = self.call(op, a, objects)
        if not first.ok:
            self.valid(op)
            return False
        sure = self.call(op, a, objects).ok and not self.yes_to_anything(op)
        test = "function_read" if op["method"] == "GET" else "function_change"
        self.found(test, op["method"], op["path"], sure, "user_a", [first.status])
        return True

    def extra_properties(self, op: dict) -> bool:
        if op["method"] not in ("PUT", "PATCH") or "get" not in self.doc["paths"][op["path"]]:
            raise Skip("NOT_APPLICABLE")
        who = self.valid(op)
        headers, objects = self.headers(who), self.objects(who)

        def now() -> dict:
            value = self.call({"method": "GET", "path": op["path"]}, headers, objects).json
            return value if isinstance(value, dict) else {}

        before, offered = now(), self.schema(op).get("properties", {})
        spare = [k for k, v in before.items() if k not in offered and type(v) in (str, int)]
        spare = [k for k in spare if not re.search(r"(^|_)id$", k, re.IGNORECASE)]
        if not spare:
            raise Skip("NO_TEST_VALUE")
        name = next((k for k in spare if POWERFUL.search(k)), spare[0])
        old = before[name]
        new = old + 1 if isinstance(old, int) else f"{old}-check"
        base = self.kept[op["path"], op["method"]]
        reply = self.call(op, headers, objects, base | {name: new})
        if not reply.ok:
            return False
        try:
            changed = now().get(name) == new
        finally:
            self.call(op, headers, objects, base | {name: old})
        if changed:
            # Putting the old value back is the repetition.
            restored = now().get(name) == old
            self.found("undeclared_change", op["method"], op["path"], restored, who, [reply.status], [name])
        return changed

    def ranges(self, op: dict) -> bool:
        properties = {n: resolve(self.doc, p) for n, p in self.schema(op).get("properties", {}).items()}
        limited = {n: p["minimum"] for n, p in properties.items() if "minimum" in p}
        if not limited:
            raise Skip("NOT_APPLICABLE")
        who = self.valid(op)
        headers, objects = self.headers(who), self.objects(who)
        for name, least in limited.items():
            usual = self.kept.get((op["path"], op["method"])) or self.body(self.schema(op), objects)
            body = usual | {name: least - 1}
            first = self.call(op, headers, objects, body)
            if first.ok:
                sure = self.call(op, headers, objects, body).ok
                self.found("limit_ignored", op["method"], op["path"], sure, who, [first.status], [name])
                return True
        return False

    def addresses(self, op: dict) -> bool:
        in_body = [n for n in self.schema(op).get("properties", {}) if ADDRESS.search(n.lower())]
        in_query = [p["name"] for p in self.parameters(op, "query") if ADDRESS.search(p["name"].lower())]
        if not in_body + in_query:
            raise Skip("NOT_APPLICABLE")
        if not self.callbacks:
            raise Skip("NO_TEST_VALUE")
        who = self.user(op)
        for name in in_body + in_query:
            statuses, hits = [], 0
            for _ in range(2):
                key, url = self.callbacks.address()
                objects, body = self.objects(who) | {name: url}, None
                if name in in_body:
                    usual = self.kept.get((op["path"], op["method"])) or self.body(self.schema(op), objects)
                    body = usual | {name: url}
                query = {name: url} if name in in_query else None
                statuses.append(self.call(op, self.headers(who), objects, body, query).status)
                hits += key in self.callbacks.seen
                if not hits:
                    break
            if hits:
                self.found("forged_request", op["method"], op["path"], hits == 2, who, statuses, [name])
                return True
            if statuses[0] == 401:
                raise Skip("VALID_REQUEST_REFUSED")
        return False

    def origins(self, op: dict) -> bool:
        origin = "https://aegis-check.invalid"
        path = self.path(op, self.objects("user_a"))
        reply = self.s.send("GET", path, self.headers("user_a") | {"Origin": origin})
        trusted = reply.headers.get("access-control-allow-credentials", "").lower() == "true"
        if hit := trusted and reply.headers.get("access-control-allow-origin") == origin:
            self.found("any_origin", "GET", op["path"], True, "user_a", [reply.status])
        return hit

    def repetition(self, op: dict) -> bool:
        reading = op["method"] == "GET"
        count = BURST_READS if reading else BURST_WRITES
        if self.job["route"] == "gateway" and op["limit"] and op["limit"] > count:
            raise Skip("LIMIT_TOO_HIGH_TO_TEST")
        who = self.valid(op)
        try:
            for _ in range(count):
                self.call(op, self.headers(who), self.objects(who))
        except Skip as e:
            if e.args[0] == "RATE_LIMITED":
                return False
            raise
        # A higher limit than our number looks the same, so for reads this stays a guess.
        self.found("no_rate_limit", op["method"], op["path"], not reading, who, [200])
        return True

    def hidden(self) -> None:
        """Endpoints that discovery found, or that the backend's own description lists."""
        paths = {u["path"]: u["methods"] for u in self.job["undocumented"]}
        for place in DESCRIPTIONS:
            reply = self.s.send("GET", place)
            listed = reply.json.get("paths") if reply.ok and isinstance(reply.json, dict) else None
            if not isinstance(listed, dict):
                continue
            self.found("public_description", "GET", place, True, "anonymous", [reply.status])
            for path, item in list(listed.items())[:500]:
                shape = re.sub(r"\{[^}]+\}", "{}", path)
                if shape not in self.job["known"] and REPORTABLE.fullmatch(path) and isinstance(item, dict):
                    paths.setdefault(path, [m.upper() for m in item])
        for path, methods in paths.items():
            if (methods and "GET" not in methods) or "{" in path:
                # Known to exist, but a request could change something or lacks a value.
                verb = next((m for m in methods if m in ("POST", "PUT", "PATCH", "DELETE")), "GET")
                self.found("undocumented_closed", verb, path, False)
                continue
            reply = self.s.send("GET", path)
            if reply.status in (0, 404):
                continue  # not there by this route
            names = self.telling(reply) if reply.ok else []
            test = (
                "undocumented_data" if names else "undocumented_open" if reply.ok else "undocumented_closed"
            )
            sure = self.s.send("GET", path).status == reply.status
            self.found(test, "GET", path, sure, "anonymous", [reply.status], names)
        hit = any(test.startswith("undocumented") for test, _, _ in self.findings)
        self.note("undocumented_open", "GET", "/", "found" if hit else "passed")

    def errors(self) -> None:
        for (method, path), (request, status) in self.leaking.items():
            again = method in SAFE and self.s.send(*request).leaks
            self.found("error_details", method, path, again, None, [status])

    # --- order ---

    def run(self) -> None:
        tests = [
            ("object_read", self.objects_of_others), ("no_login", self.login), ("forged_token", self.tokens),
            ("sensitive_reply", self.fields), ("function_read", self.functions),
            ("undeclared_change", self.extra_properties), ("limit_ignored", self.ranges),
            ("forged_request", self.addresses),
        ]  # fmt: skip
        operations = sorted(self.job["access"], key=lambda o: (o["path"], o["method"]))
        self.within_budget(self.hidden, "undocumented_open", "GET", "/")
        for op in operations:
            for name, test in tests:
                self.attempt(name, test, op)
        for op in [op for op in operations if op["method"] == "GET"][:1]:
            self.attempt("any_origin", self.origins, op)
        for op in operations:  # last, because it uses up limits
            self.attempt("no_rate_limit", self.repetition, op)
        self.within_budget(self.errors, "error_details", "GET", "/")
        for op in operations:
            where = op["method"], op["path"]
            if where in self.called:
                self.note("error_details", *where, "found" if where in self.leaking else "passed")
        self.note("business_logic", "GET", "/", "not_tested", "NEEDS_A_PERSON")
        self.note("third_parties", "GET", "/", "not_tested", "NEEDS_A_PERSON")

    def within_budget(self, work, *where):
        try:
            return work()
        except Stop as e:
            if e.args[0] != "BUDGET_SPENT":
                raise
            self.spent = True
            self.note(*where, "not_tested", "BUDGET_SPENT")

    def prepared(self, test, op: dict) -> bool:
        key = op["path"], op["method"]
        if op["method"] in ("PUT", "PATCH") and key not in self.kept:
            self.kept[key] = self.unchanged(op, self.user(op))
        return test(op)

    def attempt(self, name: str, test, op: dict) -> None:
        if op["method"] != "GET":
            name = {"object_read": "object_change", "function_read": "function_change"}.get(name, name)
        where = name, op["method"], op["path"]
        if op["method"] != "GET" and not self.s.writes:
            return self.note(*where, "not_tested", "WRITES_NOT_PERMITTED")
        if op["method"] == "DELETE":  # there is no harmless way to try it
            return self.note(*where, "not_tested", "NEEDS_A_PERSON")
        try:
            hit = self.within_budget(lambda: self.prepared(test, op), *where)
        except Skip as e:
            return self.note(*where, "not_tested", e.args[0])
        if hit is not None:
            self.note(*where, "found" if hit else "passed")
