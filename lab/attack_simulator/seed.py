"""Registers the two banks through the control plane, as an administrator would."""

from lab.attack_simulator.world import GATEWAY, ISSUER, SPECS, http, identity, operator, tenants, wait_until


def allow(path, methods, roles=(), bind=(), public=False, when=()):
    return {
        "type": "authorization",
        "match": {"path": path, "methods": methods},
        "roles": list(roles),
        "bind": list(bind),
        "when": list(when),
        "public": public,
    }


def limit(path, methods, requests, seconds):
    return {
        "type": "rate_limit",
        "match": {"path": path, "methods": methods},
        "requests": requests,
        "window_seconds": seconds,
    }


def flow(path, methods, seconds, **rule):
    return {
        "type": "flow",
        "match": {"path": path, "methods": methods},
        "window_seconds": seconds,
        **rule,
    }


def risk(path, mode):
    return {
        "type": "risk",
        "mode": mode,
        "match": {"path": path},
        "challenge_at": 50,
        "block_at": 70,
        "acr_values": ["mfa"],
    }


ACCOUNT, CUSTOMER = "/api/v1/accounts/{account_id}", "/api/v1/customers/{customer_id}"
OWN_ACCOUNT = {"param": "account_id", "claim": "account_ids"}
OWN_PROFILE = {"param": "customer_id", "claim": "customer_id"}
REPLY_IS_OWN_PROFILE = {"response": "id", "claim": "customer_id"}
FROM_OWN_ACCOUNT = {"body": "from_account", "claim": "account_ids"}

POLICIES = {
    "Branches are public": allow("/api/v1/branches", ["GET"], public=True),
    "Customers read their own accounts": allow(ACCOUNT, ["GET"], ["customer"], [OWN_ACCOUNT]),
    "Reporting reads any account": allow(ACCOUNT, ["GET"], ["reporting"]),
    "Customers read their own profile": allow(CUSTOMER, ["GET"], ["customer"], [REPLY_IS_OWN_PROFILE]),
    "Customers change their own profile": allow(CUSTOMER, ["PATCH"], ["customer"], [OWN_PROFILE]),
    "Customers pay from own accounts": allow("/api/v1/payments", ["POST"], ["customer"], [FROM_OWN_ACCOUNT]),
    "Customers test webhooks": allow("/api/v1/webhooks/test", ["POST"], ["customer"]),
    "Customers read reports": allow("/api/v1/reports/{report_id}", ["GET"], ["customer"]),
    "Admins list users": allow("/api/v1/admin/users", ["GET"], ["bank_admin"]),
    "Senior admins freeze accounts": allow(
        "/api/v1/admin/accounts/{account_id}/freeze",
        ["POST"],
        ["bank_admin"],
        when=[{"claim": "clearance", "at_least": 2}],
    ),
    "Internal fields stay inside": {
        "type": "response",
        "match": {"path": "/*"},
        "fields": ["national_id", "internal_score"],
        "action": "remove",
    },
    "Only customers see phone numbers": {
        "type": "response",
        "match": {"path": "/*"},
        "fields": ["phone"],
        "action": "mask",
        "unless_roles": ["customer"],
    },
    "Payment limit": limit("/api/v1/payments", ["POST"], 10, 60),
    "Account read limit": limit(ACCOUNT, ["GET"], 1200, 60),
    "Payments per day": flow("/api/v1/payments", ["POST"], 86_400, total={"body": "amount", "limit": 50_000}),
    "New recipients": flow("/api/v1/payments", ["POST"], 600, distinct={"body": "to_account", "limit": 5}),
    "Reports only after looking at an account": flow(
        "/api/v1/reports/{report_id}", ["GET"], 600, after={"path": ACCOUNT, "methods": ["GET"]}
    ),
    # Only watches: the simulator attacks with the same customers all the time.
    "Risky callers": risk("/*", "monitor"),
    "Known attack patterns": {"type": "waf", "match": {"path": "/*"}},
    "Blocked network": {
        "type": "ip",
        "match": {"path": "/*"},
        "effect": "deny",
        "cidrs": ["203.0.113.0/24"],
    },
}


# Bank B keeps account lists out of its tokens, so its backend is asked.
ASK_BANK = {"owner_of": "accounts", "claim": "customer_id"}
# The partner's name server could one day answer with the last two.
OUTBOUND = {"api.partner.test": 8000, "metadata.partner.test": 80, "database.partner.test": 5432}


def outbound(*upstreams: str) -> dict:
    places = [{"host": host, "ports": [port]} for host, port in OUTBOUND.items()]
    return {"type": "egress", "upstreams": list(upstreams), "destinations": places}


BANK_A = {"Outbound connections": outbound("bank-a-customer")}
BANK_B = {
    "Customers read their own accounts": allow(
        ACCOUNT, ["GET"], ["customer"], [{"param": "account_id", **ASK_BANK}]
    ),
    "Customers pay from own accounts": allow(
        "/api/v1/payments", ["POST"], ["customer"], [{"body": "from_account", **ASK_BANK}]
    ),
}


def activate(admin, second, name: str, definition: dict, reason: str) -> None:
    body = {"name": name, "definition": definition, "reason": reason}
    policy = admin.post("/policies", json=body).raise_for_status().json()
    approve(second, policy["id"], policy["proposed"])
    admin.post(f"/policies/{policy['id']}/versions/1/activate").raise_for_status()


def backend(platform, slug: str, name: str, host: str, port: int = 8000) -> None:
    body = {"tenant_id": tenants()[slug], "name": name, "host": host, "port": port}
    platform.post("/platform/upstreams", json=body).raise_for_status()


def approve(who, policy_id: str, version: dict) -> None:
    body = {"content_hash": version["content_hash"]}
    who.post(f"/policies/{policy_id}/versions/{version['version']}/approve", json=body).raise_for_status()


def tenant(slug: str) -> None:
    issuer = {"issuer": f"{ISSUER}/{slug}", "audience": "bank-api", "jwks_url": f"{ISSUER}/{slug}/jwks"}
    body = {"slug": slug, "name": f"Fictional {slug}", "hosts": [f"{slug}.lab.test"], "issuers": [issuer]}
    platform = operator("platform-admin")
    reply = platform.post("/tenants", json=body)
    new = reply.status_code != 409
    if new:
        reply.raise_for_status()
    for who in ("admin", "reviewer", "analyst"):
        role = "security_analyst" if who == "analyst" else "security_admin"
        member = {"email": f"{slug}-{who}@aegis.test", "role": role, "tenant_id": tenants()[slug]}
        made = platform.post("/platform/members", json=member)
        if made.status_code != 409:  # already appointed
            made.raise_for_status()
    admin, second = operator(f"{slug}-admin"), operator(f"{slug}-reviewer")  # changes need two people
    for part in ("customer", "admin") if new else ():
        backend(platform, slug, f"{slug}-{part}", f"{slug}-{part}")
        body = {
            "name": f"{part}-api",
            "upstream": f"{slug}-{part}",
            "owner_team": "core banking",
            "classification": "confidential",
        }
        api = admin.post("/apis", json=body).raise_for_status().json()
        document = (SPECS / f"{part}.yaml").read_bytes()
        result = admin.post(f"/apis/{api['id']}/import-openapi", content=document).raise_for_status().json()
        print(f"{slug}: {part}-api registered with {result['endpoints']} endpoints")
    wanted = POLICIES | (BANK_B if slug == "bank-b" else BANK_A)
    # After an upgrade, only policies that are new in the lab are missing.
    have = {p["name"] for p in admin.get("/policies").raise_for_status().json()}
    for name in wanted.keys() - have:
        activate(admin, second, name, wanted[name], "Initial setup of the lab")
    print(f"{slug}: {len(wanted.keys() - have)} policies added")


def ready(slug: str, who: str, path: str = "accounts/acc-1001") -> bool:
    headers = {"Host": f"{slug}.lab.test", **identity(who)}
    # Several in a row, so both gateway replicas have loaded the policies.
    url = f"{GATEWAY}/api/v1/{path}"
    return all(http.get(url, headers=headers).status_code == 200 for _ in range(12))


def main() -> None:
    wait_until(lambda: tenants() is not None, what="control plane")
    for slug in ("bank-a", "bank-b"):
        tenant(slug)
    wait_until(lambda: ready("bank-a", "customer-100"), what="gateway to enforce bank-a")
    wait_until(lambda: ready("bank-a", "bank-admin", "admin/users"), what="the admin API of bank-a")
    wait_until(lambda: ready("bank-b", "bank-b-customer"), what="gateway to enforce bank-b")
    print("ready")
