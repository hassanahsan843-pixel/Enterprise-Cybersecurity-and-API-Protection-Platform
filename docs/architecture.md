# Architecture (G1)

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

## Networks

| Network | Members | Reachable from the host |
|---|---|---|
| `edge` | Clients, Envoy | Port 18080 |
| `core` | Envoy, gateway, control plane, PostgreSQL, Redis, token issuer | Port 18000 |
| `lab` | Envoy, backends, token issuer; no internet route | No |

## When something stops

| Stopped | Effect |
|---|---|
| Redis | Critical routes return 503. Others use half the limit, counted per replica |
| Control plane, PostgreSQL | Enforcement continues, also after a gateway restart. Events wait in memory |
| Gateway | Every request fails, public ones included |
| Token issuer | Known signing keys keep working |

## Configuration safety

The control plane checks a policy against the imported specifications before activating it. If a gateway still cannot compile a tenant's configuration, it keeps that tenant's previous routes and policies but applies the new credentials, so a mistake cannot delay a revocation.

## Known limits

- Traffic inside the platform is plain HTTP, and backends trust the network. mTLS and a signed assertion come in G2, production TLS in G7.
- A token stays valid until it expires. Revocation comes in G2; API keys are revoked within seconds.
- Policy bundles are authenticated by a shared token but not signed (G2).
- Object rules compare a path or body value with a token claim. Ownership lookups come in G2.
- Responses are not inspected, except that backend errors are replaced. Field masking comes in G2.
- Only OpenAPI 3.0 and JSON bodies up to 64 KB. Schemas using `allOf`, `anyOf` or `oneOf` keep undeclared fields unless they say `additionalProperties: false`.
- Events waiting in memory are lost if a gateway crashes. Kafka comes in G3.
