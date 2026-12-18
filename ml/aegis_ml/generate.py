"""Synthetic traffic, labelled by the scenario that produced it.

Every event looks like one the gateway writes, and is checked by the same code
that the event processor uses. Labels go to a separate file: our detection rules
never decide them, so a model cannot simply learn to copy the rules.

Everything comes from one seed. The same seed gives the same bytes.
"""

import json
import random
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

# The six classes of the specification's Model 2, without "Other".
CLASSES = (
    "normal", "authentication_abuse", "authorization_abuse", "request_flooding", "parameter_manipulation",
    "scanning",
)  # fmt: skip
# Never in training or validation: shows how the models handle what they never saw.
WITHHELD = "distributed_key_guessing"
# A Monday, so that the 14 days include two weekends and the end of a month.
START = datetime(2026, 3, 23, tzinfo=UTC)
DAYS = 14
GENERATOR_VERSION = 1

# Reason codes, event types and statuses exactly as the gateway uses them.
OUTCOMES = {
    "ALLOWED": ("REQUEST_ALLOWED", "INFO", 200),
    "TOKEN_INVALID": ("AUTHENTICATION_FAILURE", "MEDIUM", 401),
    "TOKEN_EXPIRED": ("AUTHENTICATION_FAILURE", "LOW", 401),
    "TOKEN_SIGNATURE_INVALID": ("AUTHENTICATION_FAILURE", "HIGH", 401),
    "API_KEY_INVALID": ("AUTHENTICATION_FAILURE", "MEDIUM", 401),
    "API_KEY_EXPIRED": ("AUTHENTICATION_FAILURE", "LOW", 401),
    "CREDENTIALS_MISSING": ("AUTHENTICATION_FAILURE", "LOW", 401),
    "OBJECT_NOT_OWNED": ("AUTHORIZATION_FAILURE", "HIGH", 403),
    "ROLE_REQUIRED": ("AUTHORIZATION_FAILURE", "HIGH", 403),
    "RATE_LIMITED": ("RATE_LIMIT_EXCEEDED", "MEDIUM", 429),
    "FLOOD": ("RATE_LIMIT_EXCEEDED", "MEDIUM", 429),
    "UNKNOWN_ENDPOINT": ("UNKNOWN_ENDPOINT", "MEDIUM", 404),
    "METHOD_NOT_ALLOWED": ("UNKNOWN_ENDPOINT", "LOW", 405),
    "PARAMETER_INVALID": ("SCHEMA_VIOLATION", "MEDIUM", 400),
    "BODY_SCHEMA_INVALID": ("SCHEMA_VIOLATION", "MEDIUM", 422),
    "BODY_PROPERTY_UNDECLARED": ("SCHEMA_VIOLATION", "HIGH", 422),
    "BODY_TOO_LARGE": ("SCHEMA_VIOLATION", "MEDIUM", 413),
}
ROUTES = {
    "branches": ("GET", "/api/v1/branches", "/api/v1/branches"),
    "account": ("GET", "/api/v1/accounts/{account_id}", "/api/v1/accounts/acc-{id}"),
    "customer": ("GET", "/api/v1/customers/{customer_id}", "/api/v1/customers/cust-{id}"),
    "update": ("PATCH", "/api/v1/customers/{customer_id}", "/api/v1/customers/cust-{id}"),
    "payment": ("POST", "/api/v1/payments", "/api/v1/payments"),
    "report": ("GET", "/api/v1/reports/{report_id}", "/api/v1/reports/rep-{id}"),
    "users": ("GET", "/api/v1/admin/users", "/api/v1/admin/users"),
    "freeze": (
        "POST",
        "/api/v1/admin/accounts/{account_id}/freeze",
        "/api/v1/admin/accounts/acc-{id}/freeze",
    ),
}
TENANTS = ("a1b2c3d4-0000-4000-8000-00000000000a", "a1b2c3d4-0000-4000-8000-00000000000b")
APIS = {t: str(uuid.UUID(int=i + 1, version=4)) for i, t in enumerate(TENANTS)}
BROWSERS = [f"Mozilla/5.0 browser {n}" for n in range(12)]
APPS = [f"BankApp/{v} (mobile)" for v in ("4.1", "4.2", "5.0")]


@dataclass
class World:
    rng: random.Random
    events: list = field(default_factory=list)
    labels: list = field(default_factory=list)
    runs: int = 0
    today: int = 0  # the day attacks are being made for

    def id(self) -> str:
        return str(uuid.UUID(int=self.rng.getrandbits(128), version=4))

    def emit(
        self,
        tenant,
        at,
        who,
        ip,
        route,
        reason,
        label,
        unit,
        *,
        agent=None,
        path=None,
        size=None,
        kind="user",
    ):
        method, template, shape = ROUTES.get(route, route)
        event_type, severity, status = OUTCOMES[reason]
        known = reason not in ("UNKNOWN_ENDPOINT", "METHOD_NOT_ALLOWED")
        anonymous = OUTCOMES[reason][0] == "AUTHENTICATION_FAILURE" or who is None
        event = {
            "schema_version": 1, "event_id": self.id(), "tenant_id": tenant,
            "occurred_at": at.isoformat(timespec="microseconds").replace("+00:00", "Z"),
            "event_type": event_type, "severity": severity, "action": "ALLOWED" if reason == "ALLOWED" else "BLOCKED",
            "reason_code": reason, "source_ip": ip,
            # A refused login has no principal: the gateway does not know who it was.
            "principal_kind": None if anonymous else kind, "principal_id": None if anonymous else who,
            "principal_roles": None if anonymous else (["service"] if kind == "api_key" else ["customer"]),
            "api_id": APIS[tenant] if known else None, "route": template if known else None,
            "http_method": method, "path": path or shape.format(id=self.rng.randint(1000, 1999)),
            "status_code": status, "policy_id": None, "request_id": self.id(),
            "gateway_id": f"gateway-{1 + self.rng.getrandbits(1)}", "latency_us": self.rng.randint(150, 2500),
        }  # fmt: skip
        if size is not None or method in ("POST", "PATCH", "PUT"):
            event["request_bytes"] = size if size is not None else self.rng.randint(80, 400)
        elif method == "GET":
            event["request_bytes"] = 0
        if agent:
            event["user_agent_hash"] = agent_hash(agent)
        self.events.append(event)
        self.labels.append(
            {"event_id": event["event_id"], "label": label[0], "family": label[1], "unit": unit}
        )


def agent_hash(agent: str) -> str:
    """As the gateway computes it."""
    import hashlib

    return hashlib.sha256(agent.encode()).hexdigest()[:16]


def day(n: int) -> datetime:
    return START + timedelta(days=n)


def busy(rng: random.Random, n: int, peak: tuple[int, ...], start=7, end=23) -> list[datetime]:
    """`n` moments in a day, around the peak hours."""
    times = []
    while len(times) < n:
        hour = rng.gauss(rng.choice(peak), 2.2)
        if start <= hour < end:
            times.append(timedelta(hours=hour))
    return sorted(times)


def ip4(prefix: str, n: int) -> str:
    return f"{prefix}.{n % 254 + 1}"


# -- People ------------------------------------------------------------------------------------------


def customer(w: World, tenant: str, n: int, mobile: bool):
    """Reads their own accounts, now and then pays. On a phone the address changes."""
    rng, who = w.rng, f"customer-{tenant[-1]}{n:03d}"
    mine = [rng.randint(1000, 1999) for _ in range(rng.randint(1, 3))]
    home = ip4("198.51.100", n) if tenant == TENANTS[0] else ip4("203.0.113", n)
    agent = rng.choice(APPS if mobile else BROWSERS)
    normal = ("normal", "mobile_customer" if mobile else "customer")
    for d in range(DAYS):
        weekend = day(d).weekday() >= 5
        for start in busy(
            rng, rng.choice((0, 1, 1, 2, 3)) if not weekend else rng.choice((0, 0, 1, 2)), (12, 19)
        ):
            at = day(d) + start
            ip = (
                ip4(f"100.{64 + rng.randint(0, 63)}.{rng.randint(0, 255)}", rng.randint(0, 999))
                if mobile
                else home
            )
            if mobile and rng.random() < 0.3:  # a token left over from yesterday
                for _ in range(rng.randint(1, 3)):
                    w.emit(tenant, at, who, ip, "account", "TOKEN_EXPIRED", normal, who, agent=agent)
                    at += timedelta(seconds=rng.uniform(0.3, 2))
            for _ in range(rng.randint(3, 14)):
                if mobile and rng.random() < 0.05:  # moved from one network to another
                    ip = ip4(f"100.{64 + rng.randint(0, 63)}.{rng.randint(0, 255)}", rng.randint(0, 999))
                route = rng.choices(
                    ("account", "customer", "branches", "payment", "report"), (6, 2, 1, 1, 1)
                )[0]
                path, reason = ROUTES[route][2].format(id=rng.choice(mine)), "ALLOWED"
                if agent == APPS[0] and rng.random() < 0.06:  # an old app still calls a removed path
                    route = path = f"/api/v1/accounts/acc-{rng.choice(mine)}/legacy"
                    route, reason = ("GET", path, path), "UNKNOWN_ENDPOINT"
                elif route == "account" and rng.random() < 0.015:  # an account they closed
                    path, reason = ROUTES[route][2].format(id=rng.randint(1000, 1999)), "OBJECT_NOT_OWNED"
                elif route == "payment" and rng.random() < 0.03:  # a typing mistake
                    reason = rng.choice(("PARAMETER_INVALID", "BODY_SCHEMA_INVALID"))
                w.emit(tenant, at, who, ip, route, reason, normal, who, agent=agent, path=path)
                at += timedelta(seconds=rng.lognormvariate(1.8, 0.8))


def forgetful(w: World, tenant: str, n: int):
    """Pastes an old token a few times before logging in again."""
    rng, who = w.rng, f"forgetful-{tenant[-1]}{n:03d}"
    ip, agent, label = ip4("198.51.100", 200 + n), rng.choice(BROWSERS), ("normal", "forgetful")
    for d in rng.sample(range(DAYS), 5):
        at = day(d) + busy(rng, 1, (10, 20))[0]
        for _ in range(rng.randint(2, 6)):
            w.emit(
                tenant,
                at,
                who,
                ip,
                "account",
                rng.choice(("TOKEN_INVALID", "TOKEN_EXPIRED")),
                label,
                who,
                agent=agent,
            )
            at += timedelta(seconds=rng.uniform(2, 15))
        for _ in range(rng.randint(2, 6)):
            w.emit(tenant, at, who, ip, "account", "ALLOWED", label, who, agent=agent)
            at += timedelta(seconds=rng.uniform(2, 20))


def business(w: World, tenant: str, n: int):
    """Many payments on working days, far more at the end of the month."""
    rng, who = w.rng, f"business-{tenant[-1]}{n:03d}"
    ip, agent, label = ip4("192.0.2", n), rng.choice(BROWSERS), ("normal", "business")
    for d in range(DAYS):
        if day(d).weekday() >= 5:
            continue
        month_end = (day(d) + timedelta(days=2)).month != day(d).month
        for start in busy(rng, rng.randint(2, 4) * (3 if month_end else 1), (10, 15), 8, 18):
            at = day(d) + start
            for _ in range(rng.randint(5, 25 if month_end else 12)):
                route = rng.choices(("payment", "account", "report"), (5, 3, 1))[0]
                reason = "ALLOWED"
                if month_end and rng.random() < 0.05:  # the rush hits a limit
                    reason = "RATE_LIMITED"
                elif route == "payment" and rng.random() < 0.02:
                    reason = "BODY_SCHEMA_INVALID"
                w.emit(
                    tenant, at, who, ip, route, reason, label, who, agent=agent, size=rng.randint(150, 900)
                )
                at += timedelta(seconds=rng.uniform(1.5, 12))


def support(w: World, tenant: str, n: int):
    """Opens many customers' records, as the job requires. Looks like enumeration, is not."""
    rng, who = w.rng, f"support-{tenant[-1]}{n:02d}"
    ip, agent, label = ip4("192.0.2", 100 + n), rng.choice(BROWSERS), ("normal", "support_agent")
    for d in range(DAYS):
        if day(d).weekday() >= 5:
            continue
        for start in busy(rng, rng.randint(8, 20), (10, 14), 9, 17):
            at = day(d) + start
            for _ in range(rng.randint(2, 8)):
                route, reason = rng.choice(("customer", "account")), "ALLOWED"
                if rng.random() < 0.02:  # a button meant for supervisors
                    route, reason = "freeze", "ROLE_REQUIRED"
                w.emit(tenant, at, who, ip, route, reason, label, who, agent=agent)
                at += timedelta(seconds=rng.uniform(3, 40))


def batch(w: World, tenant: str, n: int):
    """A night job: one report every few seconds for an hour. Fast, regular, at an odd hour.
    On the day its key is rotated it fails a dozen times, like someone guessing keys."""
    rng, who, ip = w.rng, f"key-batch-{tenant[-1]}{n}", ip4("192.0.2", 240 + n)
    label, rotation = ("normal", "batch_job"), rng.randrange(DAYS)
    for d in range(DAYS):
        if d == rotation:
            at = day(d) + timedelta(hours=1)
            for _ in range(rng.randint(8, 20)):
                w.emit(tenant, at, who, ip, "report", "API_KEY_EXPIRED", label, who, agent="batch-runner/2.3")
                at += timedelta(seconds=rng.uniform(4.5, 5.5))
        at, end = (
            day(d) + timedelta(hours=1, minutes=rng.randint(0, 20)),
            day(d) + timedelta(hours=2, minutes=20),
        )
        while at < end:
            w.emit(
                tenant, at, who, ip, "report", "ALLOWED", label, who, agent="batch-runner/2.3", kind="api_key"
            )
            at += timedelta(seconds=rng.uniform(4.5, 5.5))


def monitor(w: World, tenant: str, n: int):
    """A health check every minute, day and night."""
    rng, who, ip, label = (
        w.rng,
        f"key-monitor-{tenant[-1]}{n}",
        ip4("192.0.2", 230 + n),
        ("normal", "monitoring"),
    )
    at = day(0) + timedelta(seconds=rng.uniform(0, 30))
    while at < day(DAYS):
        w.emit(
            tenant, at, who, ip, "branches", "ALLOWED", label, who, agent="uptime-probe/1.0", kind="api_key"
        )
        at += timedelta(seconds=60 + rng.uniform(-0.5, 0.5))


# -- Attacks: each run gets fresh names and addresses, unless it uses a stolen account ---------------


def attack_time(w: World) -> datetime:
    """Each family attacks once a day, at any hour, so that every split has each."""
    return day(w.today) + timedelta(hours=w.rng.uniform(0, 23))


def new_run(w: World, family: str) -> str:
    w.runs += 1
    return f"run-{w.runs:04d}-{family}"


def attacker_ip(w: World, run: int) -> str:
    return f"2001:db8:{run:x}::{w.rng.randint(1, 0xFFFF):x}"


def key_guessing(w: World, tenant: str, stealth: bool):
    rng, unit = w.rng, new_run(w, "key_guessing")
    ip, at, label = attacker_ip(w, w.runs), attack_time(w), ("authentication_abuse", "key_guessing")
    for _ in range(rng.randint(40, 120) if stealth else rng.randint(150, 800)):
        reason = rng.choice(("API_KEY_INVALID", "TOKEN_INVALID", "TOKEN_SIGNATURE_INVALID"))
        w.emit(
            tenant,
            at,
            None,
            ip,
            rng.choice(("account", "report")),
            reason,
            label,
            unit,
            agent="python-requests/2.32",
        )
        at += timedelta(seconds=rng.uniform(5, 20) if stealth else rng.expovariate(rng.uniform(3, 20)))


def distributed_guessing(w: World, tenant: str):
    """The withheld family: many addresses, each trying only now and then."""
    rng, unit = w.rng, new_run(w, WITHHELD)
    start, label = attack_time(w), ("authentication_abuse", WITHHELD)
    addresses = [attacker_ip(w, w.runs) for _ in range(rng.randint(50, 200))]
    for ip in addresses:
        at = start + timedelta(minutes=rng.uniform(0, 90))
        for _ in range(rng.randint(1, 4)):
            w.emit(
                tenant, at, None, ip, "account", "API_KEY_INVALID", label, unit, agent=rng.choice(BROWSERS)
            )
            at += timedelta(minutes=rng.uniform(1, 10))


def enumeration(w: World, tenant: str, victims: list[str], style: str):
    """Asks for other customers' objects. Sometimes with an account stolen from a real customer."""
    rng, unit = w.rng, new_run(w, f"enumeration_{style}")
    stolen = victims and rng.random() < 0.3
    who = rng.choice(victims) if stolen else f"attacker-{w.runs}"
    ip, at, label = attacker_ip(w, w.runs), attack_time(w), ("authorization_abuse", f"enumeration_{style}")
    first, route = rng.randint(1000, 1500), rng.choice(("account", "customer", "report"))
    agent = rng.choice(BROWSERS + ["python-httpx/0.28"])
    for i in range(rng.randint(30, 60) if style == "slow" else rng.randint(60, 400)):
        n = first + i if style in ("sequential", "slow") else rng.randint(1000, 1999)
        reason = "ALLOWED" if rng.random() < 0.05 else "OBJECT_NOT_OWNED"
        w.emit(
            tenant, at, who, ip, route, reason, label, unit, agent=agent, path=ROUTES[route][2].format(id=n)
        )
        at += timedelta(seconds=rng.uniform(8, 25) if style == "slow" else rng.uniform(0.1, 1.5))


def admin_probing(w: World, tenant: str):
    rng, unit = w.rng, new_run(w, "function_level")
    who, ip, at = f"attacker-{w.runs}", attacker_ip(w, w.runs), attack_time(w)
    label = ("authorization_abuse", "function_level")
    for _ in range(rng.randint(15, 80)):
        route = rng.choice(("users", "freeze", "account"))
        reason = "ALLOWED" if route == "account" else "ROLE_REQUIRED"
        w.emit(tenant, at, who, ip, route, reason, label, unit, agent=rng.choice(BROWSERS))
        at += timedelta(seconds=rng.uniform(0.5, 6))


def flooding(w: World, tenant: str, spread: int):
    """Hundreds of requests a minute, from one or a few addresses."""
    rng, unit = w.rng, new_run(w, "flooding")
    who = f"attacker-{w.runs}" if rng.random() < 0.5 else None
    at, label = attack_time(w), ("request_flooding", "flooding" if spread == 1 else "spread_flooding")
    ips = [attacker_ip(w, w.runs) for _ in range(spread)]
    rate = rng.uniform(5, 15)  # per second
    for i in range(int(rate * rng.uniform(60, 120))):
        reason = "ALLOWED" if i < 40 else rng.choices(("RATE_LIMITED", "FLOOD", "ALLOWED"), (6, 2, 1))[0]
        if who is None and reason == "ALLOWED":
            reason = "FLOOD"
        w.emit(tenant, at, who, rng.choice(ips), "branches", reason, label, unit, agent="loadgen/1.0")
        at += timedelta(seconds=rng.expovariate(rate))


def manipulation(w: World, tenant: str, victims: list[str]):
    """Changes with fields that do not belong, wrong types, or huge bodies."""
    rng, unit = w.rng, new_run(w, "parameter_manipulation")
    who = rng.choice(victims) if victims and rng.random() < 0.3 else f"attacker-{w.runs}"
    ip, at, label = (
        attacker_ip(w, w.runs),
        attack_time(w),
        ("parameter_manipulation", "parameter_manipulation"),
    )
    agent = rng.choice(BROWSERS)
    for _ in range(rng.randint(15, 120)):
        route = rng.choice(("update", "payment", "account"))
        reason = rng.choices(
            (
                "BODY_PROPERTY_UNDECLARED",
                "BODY_SCHEMA_INVALID",
                "PARAMETER_INVALID",
                "BODY_TOO_LARGE",
                "ALLOWED",
            ),
            (4, 4, 3, 1, 2),
        )[0]
        size = rng.randint(2000, 70000) if reason == "BODY_TOO_LARGE" else rng.randint(40, 1500)
        w.emit(tenant, at, who, ip, route, reason, label, unit, agent=agent, size=size)
        at += timedelta(seconds=rng.uniform(1, 12))


def scanning(w: World, tenant: str, stealth: bool):
    """Tries paths that do not exist, with tools' own user agents."""
    rng, unit = w.rng, new_run(w, "scanning")
    who = f"attacker-{w.runs}" if rng.random() < 0.3 else None
    ip, at, label = (
        attacker_ip(w, w.runs),
        attack_time(w),
        ("scanning", "slow_scanning" if stealth else "scanning"),
    )
    words = [
        "admin",
        "backup",
        ".env",
        "debug",
        "v2",
        "internal",
        "swagger",
        "graphql",
        "config",
        "old",
        "test",
    ]
    agents = ["zgrab/0.x", "Nuclei", "sqlmap/1.8", "Mozilla/5.0 scanner"]
    for i in range(rng.randint(20, 60) if stealth else rng.randint(100, 800)):
        path = f"/api/v1/{rng.choice(words)}/{rng.choice(words)}{i}"
        method = rng.choice(("GET", "GET", "POST", "PUT", "DELETE", "OPTIONS"))
        reason = rng.choices(("UNKNOWN_ENDPOINT", "METHOD_NOT_ALLOWED"), (5, 1))[0]
        w.emit(
            tenant,
            at,
            who,
            ip,
            (method, path, path),
            reason,
            label,
            unit,
            agent=rng.choice(agents),
            path=path,
        )
        at += timedelta(seconds=rng.uniform(6, 20) if stealth else rng.uniform(0.05, 1))


def generate(seed: int, scale: float = 1.0) -> World:
    """`scale` shrinks the population for quick tests."""
    w = World(random.Random(seed))
    victims: dict[str, list[str]] = {}
    for tenant in TENANTS:
        people = max(2, int(250 * scale))
        for n in range(people):
            customer(w, tenant, n, mobile=n % 3 == 0)
        victims[tenant] = [f"customer-{tenant[-1]}{n:03d}" for n in range(people)]
        for n in range(max(1, int(20 * scale))):
            forgetful(w, tenant, n)
            business(w, tenant, n)
        for n in range(max(1, int(8 * scale))):
            support(w, tenant, n)
        for n in range(3):  # several, so that each split gets some
            batch(w, tenant, n)
            monitor(w, tenant, n)
    for today in [d for d in range(DAYS) for _ in range(3)]:
        w.today = today
        tenant = w.rng.choice(TENANTS)
        key_guessing(w, tenant, stealth=w.rng.random() < 0.3)
        enumeration(w, tenant, victims[tenant], w.rng.choice(("sequential", "random", "slow")))
        admin_probing(w, tenant)
        flooding(w, tenant, spread=w.rng.choice((1, 1, 3)))
        manipulation(w, tenant, victims[tenant])
        scanning(w, tenant, stealth=w.rng.random() < 0.3)
    for today in w.rng.sample(range(DAYS), 3):
        w.today = today
        distributed_guessing(w, w.rng.choice(TENANTS))
    return w


def write(w: World, folder: Path) -> None:
    """Events in time order, as a gateway would write them, and labels apart."""
    order = sorted(range(len(w.events)), key=lambda i: (w.events[i]["occurred_at"], w.events[i]["event_id"]))
    with (folder / "events.jsonl").open("w", encoding="utf-8", newline="\n") as events:
        for i in order:
            events.write(json.dumps(w.events[i], separators=(",", ":")) + "\n")
    with (folder / "labels.jsonl").open("w", encoding="utf-8", newline="\n") as labels:
        for i in order:
            labels.write(json.dumps(w.labels[i], separators=(",", ":")) + "\n")
