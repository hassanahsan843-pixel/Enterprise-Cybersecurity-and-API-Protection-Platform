# Architecture

```mermaid
flowchart LR
  client([Client]) -->|HTTP| envoy[Envoy]
  envoy <-->|"ext_proc: may this pass?"| gw["Gateway ×2 (Go)"]
  envoy -->|only if allowed| bank[(Backend APIs)]
  gw <-->|shared counters| redis[(Redis)]
  gw -->|event batches| pg[(PostgreSQL)]
  gw -->|polls every 2 s| cp[Control plane, FastAPI]
  cp <--> pg
  admin([Administrator]) --> cp
```

| Part | Job | Never does |
|---|---|---|
| Envoy | Parses HTTP, refuses ambiguous requests, holds each request until the verdict | Choose a backend by itself |
| Gateway | Decides. Keeps policies in memory, so a decision needs only Redis | Trust a client header for tenant, address or backend |
| Control plane | Tenants, APIs, specifications, policies, keys, events | Take part in live traffic |
| PostgreSQL | Stores everything; row-level security separates tenants | Rely on the application to filter |
| Redis | Rate limit counters | Hold anything that must survive |

## One request

Checks run in this order, cheapest first, and stop at the first failure.

1. **Tenant** from the host name
2. **Flood limit** per address, in memory
3. **Path** decoded once; anything ambiguous is refused
4. **Route** from the OpenAPI document; undocumented means 404
5. **Address rules**
6. **Credentials**: signature, issuer, audience, type and expiry, or an API key
7. **Authorization**: a policy must allow the role and match the object to a token claim
8. **Rate limit**, shared by all replicas
9. **Parameters and body** against the schema; undeclared fields are refused
10. **Event** with a reason code; the client sees only a status and a request ID

The gateway sets `x-aegis-upstream`, and Envoy routes by that header alone. Without a decision there is no route, so a gateway failure cannot open access.

With each approved request the gateway sends `x-aegis-assertion`, a signed statement valid for 30 seconds and bound to that backend, method and path. The secured bank refuses requests without it, so a valid customer token alone does not get past the gateway.

## Operators

Operators log in through Keycloak with a password and a one-time code. Our own database decides their role and tenant ([ADR 0007](adr/0007-operator-login.md)). Keycloak has its own database on its own network.

## Changing a policy

1. Someone proposes a version. Nothing changes yet. Switching a policy off is a version too.
2. A **different** administrator approves that exact content, identified by its hash.
3. The version is activated. Gateways enforce it within seconds.

Versions never change. Returning to old content creates a new version that needs approval again. These rules are database constraints, so a fault in the application cannot skip them.

In an emergency one administrator can enforce a version alone, for at most 4 hours. Afterwards the approved version applies again.

Every administrative change is written to an audit log in which each entry contains the hash of the one before. `GET /api/v1/audit-logs/verify` finds altered or missing entries.

## Networks

| Network | Members | Reachable from the host |
|---|---|---|
| `edge` | Clients, Envoy | Port 18080 |
| `core` | Envoy, gateway, control plane, PostgreSQL, Redis, token issuer, Keycloak | Ports 18000 and 18081 |
| `identity` | Keycloak and its database | None |
| `lab` | Envoy, backends, token issuer; no internet route | No |

## When something stops

| Stopped | Effect |
|---|---|
| Redis | Critical routes return 503. Others use half the limit, counted per replica |
| Control plane, PostgreSQL | Enforcement continues, also after a gateway restart. Events wait in memory |
| Gateway | Every request fails, public ones included |
| Control plane, for over an hour | Critical routes return 503, because policies can no longer be confirmed. Others continue |
| Keycloak | Nobody can log in. Running sessions stop after 15 minutes. Gateways are not affected |
| Token issuer | Known signing keys keep working |

## Configuration safety

The control plane checks a policy against the imported specifications before activating it. If a gateway still cannot compile a tenant's configuration, it keeps that tenant's previous routes and policies but applies the new credentials, so a mistake cannot delay a revocation.

## Known limits

- Traffic inside the platform is plain HTTP. TLS comes in G7.
- A backend is protected from direct calls only if it checks the assertion, as the secured bank does. The assertion does not cover the body.
- "Two people" means two accounts. The platform administrator must make sure they belong to different people.
- The lab's operators share one password and one-time code secret. They are fictional; never reuse this setup.
- Keycloak's administration pages are reachable on the developer's machine. They must not be in production.
- Someone who controls the database owner account can rewrite the whole audit chain. Detecting that needs a copy kept elsewhere (G6).
- Object rules compare a path or body value with a token claim. Ownership lookups come in G2c.
- Responses are not inspected, except that backend errors are replaced. Field masking comes in G2c.
- Only OpenAPI 3.0 and JSON bodies up to 64 KB. Schemas using `allOf`, `anyOf` or `oneOf` keep undeclared fields unless they say `additionalProperties: false`.
- Events waiting in memory are lost if a gateway crashes. Kafka comes in G3.
