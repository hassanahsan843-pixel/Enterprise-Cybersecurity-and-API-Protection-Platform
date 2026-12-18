"""The attack graph around one incident (ADR 0021).

Built on request from rows Postgres already holds: the incident's alerts and
evidence give the starting identities and addresses, and their requests
around that time give what they called and from where. One hop out: other
identities that used the same addresses are shown, not followed further.
Bounded in time and size, so a busy tenant cannot make it slow.
"""

from datetime import datetime, timedelta

from sqlalchemy import Text, and_, case, cast, func, or_, select, tuple_

from app.tables import alerts, apis, events, evidence, incident_alerts

AROUND = timedelta(hours=1)  # before the first and after the last thing seen
LONGEST = timedelta(days=2)
GROUPS = 300  # distinct (who, from where, what) combinations read
MAX_NODES = 60
REFUSED = ("BLOCKED", "CHALLENGED")


def _when(value) -> datetime | None:
    if isinstance(value, datetime):
        return value
    try:
        return datetime.fromisoformat(value) if value else None
    except ValueError:
        return None


class Graph:
    def __init__(self) -> None:
        self.nodes: dict[str, dict] = {}
        self.edges: dict[tuple[str, str, str], dict] = {}
        self.truncated = False

    def node(self, kind: str, key: str, label: str, **extra) -> str | None:
        node_id = f"{kind}:{key}"
        if node_id not in self.nodes:
            if len(self.nodes) >= MAX_NODES:
                self.truncated = True
                return None
            self.nodes[node_id] = {"id": node_id, "kind": kind, "label": label, **extra}
        return node_id

    def edge(self, source: str | None, target: str | None, relation: str, count: int = 0, refused: int = 0):
        if source is None or target is None:
            return
        found = self.edges.setdefault(
            (source, target, relation), {"source": source, "target": target, "relation": relation}
        )
        if count:
            found["requests"] = found.get("requests", 0) + count
            found["refused"] = found.get("refused", 0) + refused

    def who(self, kind: str | None, key: str | None, address: str | None) -> str | None:
        if kind and key:
            return self.node("identity", f"{kind}:{key}", key, principal_kind=kind)
        return self.node("address", address, address) if address else None

    def result(self, **extra) -> dict:
        return {"nodes": list(self.nodes.values()), "edges": list(self.edges.values()),
                "truncated": self.truncated, **extra}  # fmt: skip


async def around(c, incident: dict) -> dict:
    g = Graph()
    root = g.node("incident", str(incident["id"]), incident["title"], severity=incident["severity"])
    people: set[tuple[str, str]] = set()
    addresses: set[str] = set()
    times: list[datetime] = []

    linked = (
        select(alerts)
        .join(incident_alerts, incident_alerts.c.alert_id == alerts.c.id)
        .where(incident_alerts.c.incident_id == incident["id"])
        .order_by(alerts.c.first_seen)
    )
    for a in (await c.execute(linked)).mappings():
        alert = g.node("alert", str(a["id"]), a["title"], severity=a["severity"], rule=a["rule"])
        g.edge(root, alert, "includes")
        times += [a["first_seen"], a["last_seen"]]
        if a["entity_kind"] == "endpoint":
            g.edge(alert, g.node("endpoint", a["entity_id"], a["entity_id"]), "about")
        elif a["entity_kind"] == "ip":
            addresses.add(a["entity_id"])
            g.edge(alert, g.who(None, None, a["entity_id"]), "about")
        else:
            people.add((a["entity_kind"], a["entity_id"]))
            g.edge(alert, g.who(a["entity_kind"], a["entity_id"], None), "about")

    kept = select(evidence.c.body).where(evidence.c.incident_id == incident["id"], evidence.c.kind == "event")
    for (body,) in (await c.execute(kept)).all():
        if when := _when(body.get("occurred_at")):
            times.append(when)
        kind, key, address = body.get("principal_kind"), body.get("principal_id"), body.get("source_ip")
        if kind and key:
            people.add((kind, key))
        if address:
            addresses.add(address)
        g.edge(root, g.who(kind, key, address), "evidence")

    if not times or not (people or addresses):
        return g.result(window=None)
    end = max(times) + AROUND
    start = max(min(times) - AROUND, end - LONGEST)

    e = events.c
    address = cast(e.source_ip, Text)
    window = and_(e.occurred_at >= start, e.occurred_at <= end)
    involved = []
    if people:
        theirs = tuple_(e.principal_kind, e.principal_id).in_(sorted(people))
        involved.append(theirs)
        # One hop: anyone else using the same addresses at the time.
        involved.append(address.in_(select(address).where(window, theirs).distinct()))
    if addresses:
        involved.append(address.in_(sorted(addresses)))
    refused = func.count().filter(e.action.in_(REFUSED))
    # The incident's own identities and addresses first: behind a shared address
    # (a proxy, a NAT) everyone is a neighbour, and the cap must drop them, not these.
    own = []
    if people:
        own.append(theirs)
    if addresses:
        own.append(address.in_(sorted(addresses)))
    first = case((or_(*own), 0), else_=1)
    q = (
        select(e.principal_kind, e.principal_id, address.label("ip"), e.api_id, e.http_method, e.route,
               func.count().label("n"), refused.label("refused"))
        .where(window, or_(*involved))
        .group_by(e.principal_kind, e.principal_id, address, e.api_id, e.http_method, e.route)
        .order_by(func.min(first), func.count().desc())
        .limit(GROUPS)
    )  # fmt: skip
    rows = (await c.execute(q)).mappings().all()
    ids = {r["api_id"] for r in rows if r["api_id"]}
    names = {}
    if ids:
        names = dict((await c.execute(select(apis.c.id, apis.c.name).where(apis.c.id.in_(ids)))).all())

    for r in rows:  # own first, then busiest first, so the cap drops quiet neighbours
        who = g.who(r["principal_kind"], r["principal_id"], r["ip"])
        if r["principal_id"] and r["ip"]:
            g.edge(who, g.node("address", r["ip"], r["ip"]), "from", r["n"], r["refused"])
        if r["route"]:
            route = f"{r['http_method']} {r['route']}"
            endpoint = g.node("endpoint", route, route)
            g.edge(who, endpoint, "called", r["n"], r["refused"])
            if r["api_id"]:
                g.edge(endpoint, g.node("api", str(r["api_id"]), names.get(r["api_id"], "API")), "part of")
        else:
            g.edge(who, g.node("endpoint", f"{r['http_method']} unknown", "unknown endpoints"), "called",
                   r["n"], r["refused"])  # fmt: skip
    return g.result(window={"from": start, "to": end})
