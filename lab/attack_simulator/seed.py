"""Registers the two banks through the control plane, as an administrator would."""

from lab.attack_simulator.world import GATEWAY, ISSUER, SPECS, http, identity, operator, tenants, wait_until


def allow(path, methods, roles=(), bind=(), public=False):
    return {
        "type": "authorization",
        "match": {"path": path, "methods": methods},
        "roles": list(roles),
        "bind": list(bind),
        "public": public,
    }


def limit(path, methods, requests, seconds):
    return {
        "type": "rate_limit",
        "match": {"path": path, "methods": methods},
        "requests": requests,
        "window_seconds": seconds,
    }


ACCOUNT, CUSTOMER = "/api/v1/accounts/{account_id}", "/api/v1/customers/{customer_id}"
OWN_ACCOUNT = {"param": "account_id", "claim": "account_ids"}
OWN_PROFILE = {"param": "customer_id", "claim": "customer_id"}
FROM_OWN_ACCOUNT = {"body": "from_account", "claim": "account_ids"}

POLICIES = {
    "Branches are public": allow("/api/v1/branches", ["GET"], public=True),
    "Customers read their own accounts": allow(ACCOUNT, ["GET"], ["customer"], [OWN_ACCOUNT]),
    "Reporting reads any account": allow(ACCOUNT, ["GET"], ["reporting"]),
    "Customers manage their own profile": allow(CUSTOMER, ["GET", "PATCH"], ["customer"], [OWN_PROFILE]),
    "Customers pay from own accounts": allow("/api/v1/payments", ["POST"], ["customer"], [FROM_OWN_ACCOUNT]),
    "Customers test webhooks": allow("/api/v1/webhooks/test", ["POST"], ["customer"]),
    "Customers read reports": allow("/api/v1/reports/{report_id}", ["GET"], ["customer"]),
    "Admins only": allow("/api/v1/admin/*", [], ["bank_admin"]),
    "Payment limit": limit("/api/v1/payments", ["POST"], 10, 60),
    "Account read limit": limit(ACCOUNT, ["GET"], 1200, 60),
    "Blocked network": {
        "type": "ip",
        "match": {"path": "/*"},
        "effect": "deny",
        "cidrs": ["203.0.113.0/24"],
    },
}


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
    if not new:
        print(f"{slug}: already registered")
        return
    admin, second = operator(f"{slug}-admin"), operator(f"{slug}-reviewer")  # changes need two people
    for part in ("customer", "admin"):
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
    for name, definition in POLICIES.items():
        body = {"name": name, "definition": definition, "reason": "Initial setup of the lab"}
        policy = admin.post("/policies", json=body).raise_for_status().json()
        approve(second, policy["id"], policy["proposed"])
        admin.post(f"/policies/{policy['id']}/versions/1/activate").raise_for_status()
    print(f"{slug}: {len(POLICIES)} policies active")


def ready(slug: str, who: str) -> bool:
    headers = {"Host": f"{slug}.lab.test", **identity(who)}
    # Several in a row, so both gateway replicas have loaded the policies.
    url = f"{GATEWAY}/api/v1/accounts/acc-1001"
    return all(http.get(url, headers=headers).status_code == 200 for _ in range(12))


def main() -> None:
    wait_until(lambda: tenants() is not None, what="control plane")
    for slug in ("bank-a", "bank-b"):
        tenant(slug)
    wait_until(lambda: ready("bank-a", "customer-100"), what="gateway to enforce bank-a")
    wait_until(lambda: ready("bank-b", "bank-b-customer"), what="gateway to enforce bank-b")
    print("ready")
