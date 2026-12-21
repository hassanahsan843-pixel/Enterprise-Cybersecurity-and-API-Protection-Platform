# Architecture

```mermaid
flowchart LR
  client([Client]) -->|HTTP| envoy[Envoy]
  envoy <-->|"ext_proc: may this pass?"| gw["Gateway ×2 (Go)"]
  envoy -->|only if allowed| bank[(Backend APIs)]
  gw -.->|"who owns this? (through Envoy)"| bank
  routes[Route server] -->|checked addresses| envoy
  cp --> routes
  gw <-->|"counters, risk"| redis[(Redis)]
  gw -->|events| kafka[(Kafka)]
  kafka --> proc[Processor] --> pg[(PostgreSQL)]
  kafka --> det[Detector] -->|alerts, risk| pg
  det -->|risk scores| redis
  bank -->|"outbound, only to listed names"| envoy --> outside([Partners])
  gw -->|polls every 2 s| cp[Control plane, FastAPI]
  cp <--> pg
  admin([Administrator]) --> cp
  scan[Scanner] -->|fetches work, returns results| cp
  scan -->|tests, with the owner's permission| bank
  scan -->|the same tests| envoy
```

| Part | Job | Never does |
|---|---|---|
| Envoy | Parses HTTP, refuses ambiguous requests, holds each request until the verdict | Choose a backend by itself |
| Gateway | Decides. Keeps policies in memory, so a decision needs only Redis | Trust a client header for tenant, address or backend |
| Route server | Resolves names and gives Envoy only permitted addresses, inbound and outbound | Listen on the network |
| Control plane | Tenants, APIs, specifications, policies, keys, events | Take part in live traffic |
| Processor | Checks events and stores them | Decide about a request |
| Detector | Finds attacks that span several requests, and scores risk | Give anyone access |
| Scanner | Tests backends for weaknesses, and asks whether undocumented paths exist | Reach the database, Redis, Kafka or a gateway |
| Kafka | Holds events until they are stored and analysed | Delay a request |
| PostgreSQL | Stores everything; row-level security separates tenants | Rely on the application to filter |
| Redis | Rate and flow counters, copies of risk scores | Hold anything that must survive |

## One request

Checks run in this order, cheapest first, and stop at the first failure.

1. **Tenant** from the host name
2. **Flood limit** per address, in memory
3. **Path** decoded once; anything ambiguous is refused
4. **Route** from the OpenAPI document; undocumented means 404
5. **Address rules**
6. **Credentials**: signature, issuer, audience, type and expiry, or an API key
7. **Authorization**: a policy must allow the role and the caller's attributes
8. **Risk** of the caller, where a policy uses it: a new login is required, or the request is refused
9. **Rate limit**, shared by all replicas
10. **Parameters and body** against the schema; undeclared fields are refused
11. **Ownership** of the object: from the token, by asking the backend, or from the reply ([ADR 0008](adr/0008-authorization-depth.md))
12. **Business flow**: totals, different targets and order of steps over time ([ADR 0011](adr/0011-risk-and-flow-policies.md))
13. **Reply fields** are removed or masked where a policy says so
14. **Event** with a reason code; the client sees only a status and a request ID

The gateway sets `x-aegis-upstream`, and Envoy routes by that header alone. Without a decision there is no route, so a gateway failure cannot open access.

With each approved request the gateway sends `x-aegis-assertion`, a signed statement valid for 30 seconds and bound to that backend, method and path. The secured bank refuses requests without it, so a valid customer token alone does not get past the gateway.

## Outbound connections

Backends have no route to the outside except Envoy as their HTTP proxy. An `egress` policy lists the names and ports each one may use. The address is checked after the lookup, and Envoy connects to exactly that address. Internal addresses are refused even if a policy lists their name ([ADR 0012](adr/0012-outbound-control-and-firewall.md)).

## Firewall

Where a `waf` policy applies, the OWASP Core Rule Set examines allowed requests afterwards. It only records matches.

## Operators

Operators log in through Keycloak with a password and a one-time code. Our own database decides their role and tenant ([ADR 0007](adr/0007-operator-login.md)). Keycloak has its own database on its own network.

They work in the dashboard, which the control plane serves at its own address, `https://127.0.0.1:18000/` in the lab ([ADR 0019](adr/0019-dashboard.md)). The page may run only its own scripts and talk only to its own origin. Live traffic arrives as a server-sent event stream: exact counts from the database each second, and a sample of the newest events, shared by everyone watching a tenant.

Events are also copied into OpenSearch by `gateway indexer`, for search over 30 days ([ADR 0020](adr/0020-search-and-incidents.md)). Only the control plane queries it, adding the caller's tenant to every query. Incidents keep their evidence in a hash chain. A response, such as blocking an address or revoking access, needs a second administrator's approval. It then reaches gateways through the signed bundle, like any policy.

The dashboard has one page per area of the API: policies, inventory, scanner, identity, audit, settings and ML analytics for a tenant, plus tenants, system health and the model registry for the platform. A page appears only for roles whose permissions cover its routes. That is a convenience, not the control: the routes refuse anyone else. An incident's attack graph is computed on request from Postgres: its alerts and evidence, the requests of those involved around that time, and others on the same addresses, within fixed limits ([ADR 0021](adr/0021-attack-graph-and-browser-tests.md)).

## Changing a policy

1. Someone proposes a version. Nothing changes yet. Switching a policy off is a version too.
2. Optionally, a dry run shows what it would have done to recent requests.
3. A **different** administrator approves that exact content, identified by its hash.
4. The version is activated. Gateways enforce it within seconds.

Versions never change. Returning to old content creates a new version that needs approval again. These rules are database constraints, so a fault in the application cannot skip them.

In an emergency one administrator can enforce a version alone, for at most 4 hours. Afterwards the approved version applies again.

Every administrative change is written to an audit log in which each entry contains the hash of the one before. `GET /api/v1/audit-logs/verify` finds altered or missing entries.

## Detection

The detector reads every event and applies [rules](../gateway/internal/detect/rules.json) over time windows. Its reasons are in [ADR 0010](adr/0010-detection.md).

| Finding | Blamed |
|---|---|
| Several objects of others, or one object again and again | The user or API key |
| Functions of another role | The user or API key |
| Far above the rate limit, or far more traffic than usual | The user or API key |
| Many kinds of invalid requests | The user or API key |
| Keeps running into a business-flow limit | The user or API key |
| Tries to reach servers it may not talk to | The backend |
| API key refused repeatedly in a network that is new to it | The API key |
| Many invalid credentials | The address |
| Search for undocumented endpoints | The address |
| Deprecated endpoint in use, or an unusual surge | The endpoint |

`GET /api/v1/alerts` lists alerts, `/risk` the current scores with their causes, and `/rules` the rules. Analysts handle alerts; changing rules and suppressing findings needs an administrator. `POST /risk/resets` lifts a risk score that was wrong.

What a score does is decided by `risk` policies. The lab only records what they would do.

## Inventory

With discovery switched on for an API, the scanner checks paths that clients asked for and no specification mentions. Clients still get 404 ([ADR 0013](adr/0013-inventory-without-learning-mode.md)).

| Under `/api/v1/apis/{id}` | Shows |
|---|---|
| `PUT /discovery` | Switches discovery on for 1 to 30 days, or off |
| `GET /drift` | Documented endpoints that are used, unused or deprecated; undocumented ones that exist |
| `GET /specifications/{version}/changes` | Operations added, removed or changed since the version before |
| `GET /sensitive-data` | Fields that probably hold sensitive data |
| `GET /posture` | Security score, what lowers it, how to improve it, and its history |

## Vulnerability scans

A scan tests one API for the weaknesses of the OWASP API Security Top 10, directly at the backend or through the gateway. The backend must show that its owner agrees, and findings are proven with control requests ([ADR 0014](adr/0014-scanner.md)).

| Request | Purpose |
|---|---|
| `POST /api/v1/scan-targets` | Permits scans of a backend and returns the token it must show |
| `POST /api/v1/scans` | Starts a scan with the given test accounts |
| `GET /api/v1/scans/{id}` | Findings, and what was not tested and why |
| `GET /api/v1/scans/{id}/comparison?other=` | What the gateway stops, and what it leaves |
| `POST /api/v1/scans/{id}/cancel` | Stops a scan |
| `PUT /api/v1/platform/scanning` | Stops everything the scanner does, for all tenants |

A scan with `"tool": "zap"` runs OWASP ZAP. ZAP reaches nothing but the scanner, which passes its requests on within the same limits and adds the login ([ADR 0015](adr/0015-zap-issues-and-reports.md)).

| Under `/api/v1/apis/{id}` | Shows |
|---|---|
| `GET /issues` | Findings of all scans joined by place and weakness, with first and last seen, and whether fixed |
| `PUT /issues/{key}/decision` | Accepts a risk or calls it a false alarm, with a reason, for up to a year |
| `GET /report?format=html\|json\|sarif` | Score, issues, latest scans and what was not tested |

## Data for machine learning

`dev.py dataset` generates 14 days of labelled traffic from a seed, turns it into one row per client and minute with the gateway's own feature code, splits it by client, attack run and time, and fails on any leak it can detect. The result is a folder named by its content, with a report ([ADR 0016](adr/0016-ml-data.md)). Events carry the body size and a hash of the User-Agent for this; the text itself is never kept.

`dev.py train` trains three models on that folder, compares each with our detection rules on the same events, and exports them as ONNX candidates with a registry. ([ADR 0017](adr/0017-ml-models.md); [results](ml/evaluation-seed7.md)).

Live, `featurizer` computes the same rows from the event stream and publishes them to `features.v1`. `ml-worker` scores them with the models in the registry, checked by hash, and stores predictions. Its only networks are internal ones with Kafka and with the database.
- **Shadow first:** a model is first used in shadow, where its predictions are recorded and count nowhere.
- **Active:** once a second person approves it, the detector counts its flagged minutes in a risk category worth at most 10 points.
- **Enforcement never waits for it** ([ADR 0018](adr/0018-ml-scoring.md)).

## Networks

| Network | Members | Reachable from the host |
|---|---|---|
| `edge` | Clients, Envoy | Port 18080 |
| `core` | Envoy, gateway, route server, control plane, PostgreSQL, Redis, token issuer, Keycloak | Ports 18000 and 18081 |
| `events` | Gateway, Kafka, processor, detector | None |
| `identity` | Keycloak and its database | None |
| `scan` | Scanner, control plane | None |
| `zap` | ZAP, scanner | None |
| `lab` | Envoy, route server, backends, token issuer, scanner; no internet route | No |
| `outside` | Envoy, route server, a partner and an attacker's server: the lab's internet | No |

## When something stops

| Stopped | Effect |
|---|---|
| Redis | Critical routes, and routes with a flow limit, return 503. Others use half the limit, counted per replica, and ignore risk |
| Control plane, PostgreSQL | Enforcement continues, also after a gateway restart. Events wait in Kafka |
| Processor | Enforcement and detection continue. Events wait in Kafka |
| Detector | Enforcement continues with fading risk scores. Attacks in the meantime are reported after the restart |
| Kafka | Enforcement continues. Events about blocked requests go to disk, the others wait in memory ([ADR 0009](adr/0009-event-pipeline.md)) |
| Gateway | Every request fails, public ones included |
| Control plane, for over an hour | Critical routes return 503, because policies can no longer be confirmed. Others continue |
| Route server | Known backends keep working. New ones, and changed addresses, wait. Backends cannot connect out |
| Backend | Its own routes fail. Requests that need an ownership answer are refused with 503 |
| Keycloak | Nobody can log in. Running sessions stop after 15 minutes. Gateways are not affected |
| Token issuer | Known signing keys keep working |
| Scanner | No new finds. A running scan fails after two minutes. Nothing else is affected |
| ZAP | Its scans fail with `ZAP_UNAVAILABLE`. Our own scans continue |

## Configuration safety

The control plane checks a policy against the imported specifications before activating it. If a gateway still cannot compile a tenant's configuration, it keeps that tenant's previous routes and policies but applies the new credentials, so a mistake cannot delay a revocation.

## Known limits

- Every connection of the platform uses TLS from one lab authority ([ADR 0023](adr/0023-tls-everywhere.md)), except Envoy to the tenants' backends, Keycloak's management port and ZAP's API. Browsers outside the tests do not trust the lab authority.
- A backend is protected from direct calls only if it checks the assertion, as the secured bank does. The assertion does not cover the body.
- "Two people" means two accounts. The platform administrator must make sure they belong to different people.
- The lab's operators share one password and one-time code secret. They are fictional; never reuse this setup.
- Keycloak's administration pages are reachable on the developer's machine. They must not be in production.
- Someone who controls the database owner account can rewrite the whole audit chain. Detecting that needs a copy kept elsewhere (G6).
- Replies are inspected only on routes with a `response` policy or a reply rule, and only as uncompressed JSON up to 128 KB. Larger or other replies on those routes are refused.
- When a server's address is reused, requests can reach the wrong backend for a few seconds. Backends that check the assertion refuse them. TLS to backends with verified names would close this; it is not built (ADR 0023).
- A dry run covers at most the latest 5,000 requests, and cannot repeat decisions that depend on a token or body.
- Only OpenAPI 3.0 and JSON bodies up to 64 KB. Schemas using `allOf`, `anyOf` or `oneOf` keep undeclared fields unless they say `additionalProperties: false`.
- Outbound HTTPS is controlled by name and port only. Backends on one network can reach each other.
- Discovery finds only paths that someone asked for, on backends that answer `OPTIONS` in the usual way.
- The scanner tests business logic only for number ranges, and the use of third parties not at all. Severities are fixed per test.
- Issues are joined by weakness number (CWE). Findings of one weakness with unrelated numbers stay apart.
- The security score depends on how much the specification says, and its weights are judgement.
- Training data is synthetic, and its attacks are easier to tell apart than real ones.
- Risk thresholds are not calibrated until G5. Use monitor mode before enforcing them.
- Flow limits start again from zero when Redis restarts, and count per caller, not per person.
- Detection misses attackers who stay below every threshold or change address for each attempt.
- Events still in memory are lost if a gateway crashes, and events about allowed requests also if it restarts while Kafka is down.
