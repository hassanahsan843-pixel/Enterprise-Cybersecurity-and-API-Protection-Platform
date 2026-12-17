# 0008: One embedded policy, backends that name owners, and checked routes

**Status:** accepted (G2)

## Context

Roles and token claims cannot express everything. Some tokens do not list what the user owns, some replies carry fields nobody should see, and a new backend needed a change to Envoy's file. All tenants also shared one list of backends, so a tenant could register another tenant's.

## Decision

**Policy engine.** Open Policy Agent runs inside the gateway, with one Rego policy that we wrote ([authz.rego](../../gateway/internal/authz/authz.rego)). Tenants supply data (roles, conditions, object rules), never Rego. The policy has no network or file functions.

**Who owns this object?** Three modes, chosen per rule:

| Mode | Example | Use when |
|---|---|---|
| Claim | `{"param": "account_id", "claim": "account_ids"}` | The token lists the objects |
| Lookup | `{"param": "account_id", "owner_of": "accounts", "claim": "customer_id"}` | The backend can answer `GET /_aegis/owner/accounts/{id}` with `{"owner": "…"}` |
| Reply | `{"response": "id", "claim": "customer_id"}` | Reads only: the reply itself names the owner |

No answer means no access. Answers are remembered for 5 seconds per tenant, and never for critical routes.

**Reply fields.** `response` policies remove or mask named JSON fields at any depth. The gateway holds such replies back until it has read them. What it cannot read, it refuses.

**Backends.** The platform administrator registers each backend for one tenant, enforced by a foreign key. A separate route server resolves the names and accepts only addresses in `AEGIS_UPSTREAM_NETWORKS`, checking again every 2 seconds. Envoy receives addresses, never names, so changing a DNS entry cannot lead it to our own database.

**Sockets, not ports.** The route server and the listener for ownership questions use Unix sockets in a volume shared only with Envoy and the gateway. The gateway itself stays off the backends' network.

**Dry run.** A gateway replays recent events against the current and the proposed policies, with the code that would enforce them. Events hold no tokens or bodies, so requests that depend on those are counted as unknown.

## Consequences

- A lookup adds a round trip to the backend, and the backend must be up for the decision. Its refusals look the same for foreign and missing objects.
- Reply mode lets the request reach the backend before it is refused. It is therefore allowed only for GET.
- Inspected replies are limited to 128 KB of uncompressed JSON. Larger ones fail. The client cannot stream them.
- If a backend's address is reused by another server, requests can reach the wrong one until the route server notices, normally within seconds. A backend that checks the assertion refuses them. Only TLS with verified names closes this gap (G7).
