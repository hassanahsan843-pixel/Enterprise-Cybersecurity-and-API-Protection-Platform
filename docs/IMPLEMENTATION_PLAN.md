# Enterprise Cybersecurity & API Protection Platform: Implementation Plan

Status: approved · 17 December 2026 · G0 experiment results are in [experiments/g0](../experiments/g0/README.md) · Versions and licences were checked on this date.

**How to use this.** Sections 1–3 are the decisions to approve. Sections 4–11 are the design. Section 12 is the build order with exit gates. Section 13 lists where the project can get stuck. Section 17 maps every part of the original specification to this plan.

**Labels.** "Target" means a goal we must measure, not a claim. "Estimate" means my judgement, unmeasured.

---

## 1. The plan in brief

We build an inline API security platform. Envoy handles connections and HTTP parsing. A Go service makes every allow, block or challenge decision. A FastAPI control plane manages policy. Detection, scanning, ML and the SOC dashboard are built around that core and can fail without weakening it.

Work is split into a foundation phase (G0) plus the seven generations from the specification. Each ends in a working demo and a gate that must pass before the next begins.

**Five rules that never bend**

1. The gateway is in the request path, and backends are unreachable except through it.
2. Authorization is synchronous and deterministic. No ML result, risk score or async event can turn a deny into an allow.
3. Every tenant-owned row, cache key, message and search query carries a tenant ID derived on the server.
4. Failure of any detection, telemetry or ML component never disables enforcement.
5. No claim without evidence. Every number in the README links to a reproducible test.

---

## 2. Problems found in the specification, and the fixes

These would have caused rework or a wrong result if built literally.

| # | Issue | Fix in this plan |
|---|---|---|
| 1 | **The risk formula cannot block on one strong signal.** With weights 0.30/0.25/0.20/0.15/0.10, a certain object-authorization attack (B=100, rest 0) scores 25: "allow and monitor". The spec's own sample event shows 85. | `score = max(weighted_sum, highest rule floor)`. Each high-confidence rule carries a floor, e.g. confirmed BOLA = 85. The weighted sum still handles many weak signals. |
| 2 | **Two different user populations are mixed.** Customer, Employee and Manager use the *protected* APIs. Security Analyst, Security Admin and Super Admin operate *our* platform. | Separate Keycloak realms: `platform` for operators and `lab-bank` for the fictional bank. Each tenant registers its own trusted issuer. |
| 3 | `POST /auth/login` and `/auth/mfa/verify` suggest we collect passwords and codes. RFC 9700 rules out the password grant. | Login starts Authorization Code + PKCE. Keycloak alone sees the password and OTP. The MFA endpoint becomes a step-up trigger. |
| 4 | "An application communicates with a malicious external service" is listed as a problem, but an inbound gateway cannot see outbound calls, and no generation covers it. | Add an **egress listener** in Envoy with a destination allowlist and reputation signal (G3). |
| 5 | Kafka, OpenSearch and response automation appear in the architecture but in no generation. | Kafka in G3, OpenSearch and response automation in G6. |
| 6 | Schema validation is in G1 but OpenAPI import is in G4. | Minimal spec loading in G1. Full import, inventory and drift in G4. |
| 7 | Authentication is in G1 but Keycloak is in G2. | G1 validates tokens from a small test issuer through standard OIDC discovery. G2 changes only the issuer. The test issuer remains for automated tests. |
| 8 | Multi-tenancy is in G2. Retrofitting it onto tables is expensive and error-prone. | `tenant_id` and Row-Level Security from the first migration. G2 adds the management features. |
| 9 | CI/CD is in G7, after most code exists. | CI from G0. G7 adds delivery, signing and rollback. |
| 10 | Rate limiting runs only after authentication, so anonymous floods consume token-verification CPU. | Add a coarse per-IP limit in Envoy before authentication, plus the identity-based limit after it. |
| 11 | "CHALLENGE" is undefined for APIs, which cannot show a CAPTCHA. | Users get `401` with an RFC 9470 step-up hint. Machine clients get `403` or a stricter limit. |
| 12 | Response inspection can only stop the *reply*. For a POST, the action has already happened. | Response checks protect data exposure only. Writes must be authorized before forwarding. |
| 13 | The ML features cannot distinguish "parameter manipulation", because nothing describes parameters. | Feature set v1 follows the spec. v2 adds schema-violation ratio and object-ID features. We report both. |
| 14 | The six classes differ between sections ("Other" vs "parameter manipulation"). | Use the Model 2 list; no "Other" class. |
| 15 | Per-event Python processing at 10,000 events/s is risky. | Go handles the event stream. Python scores per-identity time windows, which are far fewer. |

---

## 3. Technology decisions

### 3.1 Stack

| Component | Choice | Version seen | Notes |
|---|---|---|---|
| Proxy | Envoy | 1.40.2 | Must stay patched: 2026 had use-after-free flaws in both external filters |
| Gateway, stream processors | Go | 1.27.5 | Runs in a container |
| Control plane, ML, scanner | Python + FastAPI | **3.13** / 0.168 | Pin 3.13 through `uv` for widest wheel support |
| Identity | Keycloak | 26.8.3 | Organizations feature for operator tenants |
| Policy engine | OPA, embedded as a Go library | 1.23.3 | No network hop |
| Database | PostgreSQL | **18.7** | 19.0 is one month old; too new for this |
| Cache | Redis | 8.12.2 | Valkey (BSD) is the fallback if licensing matters |
| Broker | **Apache Kafka (KRaft)** | 4.4.0 | Replaces Redpanda; see 3.2 |
| Search | OpenSearch | 3.10.1 | |
| Frontend | React, Vite, Tailwind, TanStack Query, ECharts | 19.3 / 8.4 / 4.3 | |
| TypeScript | **6.0.x** | | 7.0.2 exists, but `typescript-eslint` supports only `<6.1` |
| ML | scikit-learn, XGBoost, PyTorch, ONNX Runtime | 1.10 / – / 2.15 / – | CPU is enough |
| Scanning | OWASP ZAP, Schemathesis, own test engine | 2.17.1 | |
| Load / E2E | k6 / Playwright | 2.4 / 1.66 | |
| Observability | OpenTelemetry, Prometheus, Grafana, Tempo | | |
| Infrastructure | Docker Compose → kind → Helm, OpenTofu | | OpenTofu is MPL; Terraform files stay compatible |
| Supply chain | Semgrep, Trivy, Gitleaks, Syft, Cosign | | |

All images are pinned by digest, all dependencies by lockfile, and Renovate proposes upgrades.

### 3.2 Decisions that deserve an explanation

**Kafka, not Redpanda.** Redpanda's main repository was archived in November 2026. Releases from 26.3.1 are binary-only under a community licence capped at 50 cores per organization. Kafka is Apache-2.0, and our clients use the standard protocol, so switching back remains possible.

**Envoy `ext_proc` connects Envoy to our Go service.**

| Option | Verdict |
|---|---|
| `ext_authz` | Good for allow/deny, but never sees responses |
| Go reverse proxy behind Envoy | Simple, but we own a second HTTP parser, which invites parser mismatch |
| Go or Wasm filter inside Envoy | Fast, but a crash or leak takes down the proxy |
| **`ext_proc` gRPC stream** | **Chosen.** One pipeline covers request and response, and the security service is isolated |

It fails closed by default, with a 200 ms default timeout. We set our own timeout and forbid `failure_mode_allow: true` through a CI check, since past Envoy bypasses depended on that setting.

**Tenants never write Rego.** Arbitrary Rego can consume CPU or make network calls. Administrators write validated JSON policies. Our own reviewed Rego evaluates them as data, with `http.send` and similar functions disabled.

**ML is never called in the request path.** Scores are written to Redis and copied into gateway memory. A dead ML service adds no latency and no failures.

**Modular, not eight microservices.** We deploy these processes: Envoy, gateway, control plane, stream processor, ML worker, scanner worker, frontend. Split further only when a measurement justifies it.

### 3.3 Development environment

The reference machine is a 6-core laptop with 32 GB of RAM running Windows 11 and Docker Desktop.

| Constraint | Consequence |
|---|---|
| Limited memory | Do not run everything at once; use the profiles below. WSL2 takes half the RAM by default |
| Smart App Control blocks unsigned programs, including Go and locally compiled files | Leave it on. Go, Python tests and scanners run in containers ([ADR 0005](adr/0005-development-environment.md)) |
| Paths may contain spaces | GNU Make and some scripts break on this. Use `scripts/dev.py` as the runner, with a thin Makefile for Linux. Quote every path |
| Windows line endings | `.gitattributes` forces LF, or shell scripts fail inside containers |
| Common ports are often taken | Compose projects are named `aegis-*` and use host ports 18000–18999 |
| Small GPU | Irrelevant to our small models; limits local LLMs for the Copilot |

**Compose profiles and estimated memory**

| Profile | Contents | Estimate |
|---|---|---|
| `core` | Envoy, gateway, control plane, Postgres, Redis, lab APIs | 1.5 GB |
| `identity` | Keycloak | 1 GB |
| `events` | Kafka, stream processor | 1.3 GB |
| `search` | OpenSearch (1 GB heap) | 2 GB |
| `ml` | ML worker | 0.5 GB |
| `obs` | Collector, Prometheus, Grafana, Tempo | 1 GB |
| `scan` | ZAP and scanner, on demand | 2 GB |

### 3.4 Repository

The repository is **public**, with default branch `main`. Standard GitHub-hosted runners are free for public repositories. It also means:

- One leaked secret is public permanently. Secret scanning runs before the first push, not after.
- The vulnerable lab is visible to everyone. It carries prominent warnings, binds only to localhost, and is never published as a ready-to-run image.
- The licence is Apache-2.0.

---

## 4. Architecture

```
 Client ──TLS──> ENVOY (edge listener)
                   │  strict HTTP parsing, path normalization,
                   │  coarse per-IP limit, size and time limits
                   │ ext_proc (gRPC, fail closed)
                   ▼
                 GO GATEWAY ── in memory: signed policy bundle, JWKS, risk cache
                   │   └────── Redis: counters, revocations, risk
                   ▼
            ALLOW / BLOCK / CHALLENGE
                   │ allow: forwarded by Envoy over mTLS + signed gateway assertion
                   ▼
              Protected APIs ──outbound──> ENVOY (egress listener) ──> Internet

 Gateway ─events─> Kafka ─> Go stream processor ─> rules, windows, risk ─> alerts (Postgres)
                     │                 └─ features topic ─> Python ML worker ─> scores
                     ├─> OpenSearch (search)
                     └─> raw archive (compressed files, S3 interface later)

 React ─> FastAPI control plane (BFF + admin API) ─> Postgres / OpenSearch / Keycloak admin
                     └─ signed policy bundles ─> Gateway;  route config (xDS) ─> Envoy
```

**Data plane** (Envoy, gateway, Redis) and **control plane** deploy independently. The gateway keeps serving from its last valid bundle when the control plane is down.

### 4.1 Trust boundaries

| Boundary | Control |
|---|---|
| Internet → Envoy | TLS 1.2+, strict parsing, inbound `x-internal-*` headers removed |
| Envoy → gateway | Private network or Unix socket; mTLS on Kubernetes |
| Envoy → backend | mTLS plus a short-lived signed assertion naming tenant, user and request ID. Backends reject requests without it |
| Control plane → gateway | Signed bundles with increasing version numbers, so an attacker cannot replay an older policy |
| Operator browser → control plane | HttpOnly session cookie and CSRF token. Access tokens never reach JavaScript |
| Tenant ↔ tenant | Server-side tenant context, RLS, per-tenant cache keys, message and search filters |
| Scanner → targets | Verified-ownership allowlist and an isolated network |

### 4.2 Threats against the platform itself

A security product is a prime target. `docs/security/threat-model.md` (STRIDE) starts in G0 and includes:

- Reaching backends directly, skipping the gateway.
- Forging identity headers or the client IP through `X-Forwarded-For`.
- SSRF through *our* features: upstream registration, remote `$ref` in OpenAPI files, the scanner, webhooks.
- Stored XSS: attackers control paths and user agents that analysts later view. Also formula injection in CSV exports.
- A malicious administrator disabling protections or erasing audit history.
- Poisoning baselines slowly until an attack looks normal.
- **Locking out a victim** by generating failures in their name, turning our blocking into a denial-of-service tool.
- Regular-expression and schema complexity attacks through imported specifications.
- Prompt injection into the Copilot through event fields.
- Compromised dependencies, images or CI actions.

---

## 5. System designs

### 5.1 System 1: Gateway

**Pipeline.** The right-hand column says where each step runs.

| Step | Action on failure | Where |
|---|---|---|
| 1. Parse HTTP; reject conflicting `Content-Length` and `Transfer-Encoding` | 400 | Envoy |
| 2. Enforce header, body and time limits; coarse IP limit | 413/431/408/429 | Envoy |
| 3. Normalize path; reject encoded slashes, dot segments, bad encodings | 400 | Envoy, rechecked in Go |
| 4. Assign request ID and trace ID; discard client-supplied ones | – | Envoy/Go |
| 5. Match host and path to tenant and route | 404 + discovery event | Go |
| 6. Global and IP/geo policy | 403 | Go |
| 7. Authenticate: JWT or API key | 401 | Go |
| 8. Check token tenant equals route tenant | 403 | Go |
| 9. Check revocation | 401 | Go + Redis |
| 10. Authorize: function (RBAC), attributes (ABAC), object | 403 | Go + OPA |
| 11. Identity rate limit | 429 + `Retry-After` | Go + Redis |
| 12. Validate parameters, then body against OpenAPI | 400/415/422 | Go |
| 13. Property-level write check (mass assignment) | 422 | Go |
| 14. Inline detection: signatures and cached risk score | by policy | Go |
| 15. Combine results into one decision | – | Go |
| 16. Forward with signed assertion | 502/504, generic body | Envoy |
| 17. Inspect response: schema, sensitive fields, size, error leakage | mask or 502 | Go |
| 18. Emit event with decision and reason | buffer | Go |

Steps 5–11 need only headers, so most rejected requests never have their body read.

**Decision combination.** Explicit deny wins, then challenge, then rate limit, then allow. Nothing matching means deny. Every policy can run in `monitor` mode (record only) or `enforce`.

**Detail that matters**

- *Strict JSON.* Go's standard decoder accepts duplicate keys and matches field names case-insensitively. Backends may read such a body differently. We reject duplicate keys, excessive depth, trailing data and invalid UTF-8.
- *Compressed request bodies* are refused unless enabled, then decompressed with a ratio and size cap.
- *Large bodies.* Experiment S1 showed Envoy's buffer limit can be ignored or hang, so the gateway checks `Content-Length` itself, requires it on inspected routes, and Envoy has a request timeout. Routes declare a limit; upload and streaming routes are header-checked only and marked as such in the inventory.
- *Responses.* Inspect JSON under a size cap. For larger or compressed responses, the route policy states whether to block or pass with an event.
- *Local replies.* Responses Envoy generates itself may skip our filter. The Envoy access log supplies those events. A reconciliation metric compares Envoy's request count with gateway decisions; any gap raises an alert. That is how "100% decision coverage" is proven.
- *Out of scope for v1:* WebSocket, gRPC and GraphQL inspection. These are denied by default and need explicit opt-in as "not inspected".

**Latency budget** (p95 target under 15 ms; starting allocations, to be measured)

| Part | Budget |
|---|---|
| Envoy and gRPC hops | 2 ms |
| JWT verification (cached by token hash, until expiry) | 1 ms |
| Policy evaluation | 1 ms |
| Redis (one pipelined call) | 2 ms |
| Schema validation | 2 ms |
| Response inspection | 3 ms |
| Headroom | 4 ms |

Overhead is measured as the difference between through-gateway and direct requests, and from Envoy's own upstream timing.

### 5.2 System 2: Identity and access

**Tokens.** Check algorithm allowlist, signature, issuer, audience, expiry, not-before, token type and tenant binding. Allow 30 seconds of clock skew. Signing keys are cached and refreshed on an unknown key ID, at most once per interval, so forged key IDs cannot flood Keycloak.

**Revocation.** A signed JWT stays valid until it expires, so this must be designed:

- 5-minute access tokens, with refresh-token rotation and reuse detection.
- A Redis denylist by session, token and user, with entries expiring alongside the token.
- Keycloak back-channel logout feeds the denylist. Disabling a user through our platform writes it immediately.
- Changes made directly in Keycloak's console are picked up by polling its admin events. The delay is measured and documented.
- `critical` routes may use live token introspection, trading latency for immediacy.

**MFA.** TOTP and WebAuthn in Keycloak, mandatory for operators. Step-up uses the `acr` claim.

**API keys.** Format `aegis_<env>_<id>_<secret>` with a 256-bit random secret, shown once. We store an HMAC-SHA-256 with a server-side pepper. Slow password hashes are unnecessary for random secrets and would break the latency budget. Keys have scopes, expiry, optional IP limits, last-used time and overlapping rotation.

**RBAC and ABAC.** The six roles from the spec are seeded, split across the two realms. Attributes (department, location, clearance, classification) come from verified claims or the resource registry, never from request headers.

**Object-level authorization** has three modes, because the gateway cannot know each application's data:

| Mode | How | Use |
|---|---|---|
| Claim binding | Path or query value must match a token claim | `/customers/{id}` |
| Ownership resolver | Ask a registered, authenticated backend endpoint; short cache | `/accounts/{id}` |
| Response verification | Compare an owner field before releasing the reply | Reads only, as a fallback |

A resolver failure denies. Denials return the same body whether or not the object exists. The secured lab API also enforces ownership in its SQL, proving both layers.

**Tenancy rules**

- Tenant comes from issuer, organization and host, verified together.
- The application connects to Postgres as a non-owner role without `BYPASSRLS`; tables use `FORCE ROW LEVEL SECURITY`.
- Context is set with `SET LOCAL` inside each transaction. A plain `SET` can leak to the next user of a pooled connection.
- With no context set, queries return zero rows.
- Foreign keys include `tenant_id`, so a row cannot reference another tenant's row.
- Super Admin cross-tenant access uses a separate audited path, not a disabled policy.

### 5.3 System 3: Policy engine

| Role | Component |
|---|---|
| Administration (PAP) | Control plane |
| Decision (PDP) | Gateway library with embedded OPA |
| Enforcement (PEP) | Envoy with the gateway |
| Information (PIP) | Token claims, resource registry, ownership resolver, risk cache, geo database |

All ten policy types have their own typed JSON Schema: authentication, authorization, rate limit, IP, geo, API schema, sensitive data, risk, business flow and response.

**Lifecycle:** `DRAFT → VALIDATED → PENDING_APPROVAL → APPROVED → ACTIVE → SUPERSEDED`

- Versions are immutable. Each records author, previous version, reason, approval, activation time and content hash.
- Rollback creates a *new* version with old content, so history is never rewritten.
- High-impact changes need two people. A database constraint enforces that the approver is not the author, and the approval covers a specific content hash. Edits after approval invalidate it.
- A tenant with one administrator cannot self-approve. They may use a time-limited, alerted break-glass action.
- **Dry run:** replay recent recorded decisions against a draft and show what would change. This prevents outages caused by a bad policy.
- **Distribution:** compile → sign → publish → gateways pull, verify, swap atomically and report their version. The last valid bundle is kept on disk. Past a configured age, critical routes deny and others continue with an alert.

**Geo policy** is off by default and used only where location rules are lawful for the tenant.

**Business-flow policy** (API6): per-user step sequence, velocity and cumulative limits, e.g. "no more than three new payees and then a transfer within ten minutes".

### 5.4 System 4: Threat detection

**Inline** (gateway): invalid token, denials, schema violations, limits, cached risk, and optional Coraza WAF with the OWASP Core Rule Set. The WAF begins in monitor mode because default rules produce false positives on JSON APIs.

**Near real time** (stream processor, target p95 under 2 s): windowed rules with condition, threshold, window, severity, confidence, suppression, cooldown and version. Rules are data, not code.

| Initial rule | Signal |
|---|---|
| Brute force / credential stuffing | Failures per account; failures across many accounts from one source |
| BOLA enumeration | Several denied objects for one identity; sequential IDs |
| Function-level abuse | Non-admin repeatedly calling admin routes |
| Rate-limit violation, repeated denials | Counts in a window |
| Schema probing, scanning | Many violations; many 404s or distinct routes |
| Deprecated or unknown endpoint | Inventory lookup |
| Credential anomaly | API key used from new network *plus* another signal |
| Egress violation | Destination outside the allowlist |

**Statistical.** EMA with variance and Z-score per identity and endpoint. We use hour-of-week baselines and robust statistics (median/MAD) because traffic is seasonal and skewed. Minimum-history and minimum-volume limits prevent alerts on users with three requests. The anomaly signal also requires an absolute threshold.

**Profiles** for user, API key, application, IP, tenant and endpoint. New identities inherit a peer-group baseline until they have enough history.

**Risk engine**

- Corrected formula from Section 2, with signals normalized to 0–100.
- Scores **decay**, with a half-life of about 15 minutes to start.
- Denials caused by our own risk block are excluded. Otherwise blocking raises the score and locks the user out permanently.
- Unauthenticated failures raise risk for the *source*, not for the claimed account. Accounts get step-up, not a block.
- IP, location or device change alone can never reach the challenge band.
- Every score stores its contributing signals, so analysts can see why.

**Alerts** are deduplicated by tenant, rule, identity and endpoint within a window. Repeats increment a counter.

**Egress control.** Allowlisted destinations only. Private, loopback, link-local and cloud-metadata addresses are always blocked, and the address is checked *after* DNS resolution to defeat DNS rebinding. Without decryption, HTTPS inspection is limited to host and volume.

### 5.5 System 5: Discovery and inventory

- **Import:** OpenAPI 3.0/3.1 with size, depth and reference limits. Remote `$ref` is disabled to prevent SSRF.
- **Runtime discovery:** gateway events are grouped into path templates (`/users/123` → `/users/{id}`).
- **Version detection:** path, header or query, plus deprecated and sunset dates.
- Inventory stores all eleven spec fields, plus the inspection mode and first-seen time.

| State | Meaning |
|---|---|
| Registered and observed | Normal |
| Registered, not observed | Possibly unused ("zombie") |
| Observed, not registered | **Shadow API**: alert, not assumed malicious |
| Deprecated but still used | Inventory violation |

Only paths that a backend actually answered count as shadow APIs. Otherwise every scanner's 404s pollute the inventory. New-path counts are capped per tenant, since attackers can generate infinite unique paths. Unknown routes are denied by default, so discovery uses an explicit `learn` mode per API.

**Posture score** (advanced feature 2) is computed here from specification coverage, authentication, policies, findings and drift. The formula is documented and each deduction is explained.

**Sensitive-data discovery** (advanced feature 3) uses field names, patterns and checksums such as Luhn. It stores the *classification and location*, never the matched value.

### 5.6 System 6: Vulnerability scanner

Follows the spec's flow: extract endpoints → set up identities → generate cases → send controlled requests → analyse → verify → classify → report.

Identities per scan: anonymous, user A and B in one tenant, a user in another tenant, and an administrator. Most authorization flaws can only be found by comparing identities, which generic scanners cannot do alone.

| OWASP 2023 | Method | Honest limit |
|---|---|---|
| API1 BOLA | Replay A's object IDs as B; compare bodies | Needs seeded objects |
| API2 Authentication | Expired, altered, wrong audience/issuer, `none` algorithm, weak throttling | |
| API3 Property level | Extra properties on write; undocumented fields on read | Needs an accurate schema |
| API4 Resources | Page size, payload size and rate probes with strict caps | Never a real denial of service |
| API5 Function level | Call admin operations as a normal user | Needs role mapping |
| API6 Business flow | Configured flow scripts | Not generically detectable |
| API7 SSRF | Canary server on the lab network | Lab only |
| API8 Misconfiguration | Headers, CORS, methods, errors, TLS | ZAP contributes here |
| API9 Inventory | Compare specification with observed | |
| API10 Unsafe consumption | Lab third party returns hostile data | Mostly lab and checklist |

- **Verification** repeats a finding and uses a control request before confirming. Findings carry confidence and redacted evidence.
- **Severity** uses CVSS 4.0 plus data classification.
- **Two scan modes:** direct to the backend (is it vulnerable?) and through the gateway (is it protected?). The difference is our strongest demonstration.
- **Safety:** allowlist with proof of ownership, safe methods by default, request budget, kill switch, and network isolation.
- Scanner traffic is marked with a *signed* tag so it does not train baselines. An unsigned header would be a bypass for attackers.
- **Recommendations** (advanced feature 5): each finding type maps to finding, affected endpoint, fix and re-test step.

### 5.7 System 7: Event pipeline

**Schema.** The spec's fields plus `schema_version`, `policy_id` and version, `reason_code`, `route_id`, `gateway_id`, `trace_id` and `latency_us`. Defined once in JSON Schema, generating Go, Python and TypeScript types. CI rejects incompatible changes.

| Topic | Key | Use |
|---|---|---|
| `events.raw.v1` | tenant + identity | Every decision |
| `events.enriched.v1` | same | Geo, inventory and severity added |
| `features.v1` | tenant + identity | Windowed features for ML |
| `signals.v1` | same | Rule and ML signals |
| `alerts.v1` | tenant | Alert changes |
| `*.dlq` | original | Failed messages, with reason |

**Reliability**

- At-least-once delivery. `event_id` is the deduplication key, with unique constraints in Postgres and document IDs in OpenSearch. We do not claim end-to-end exactly-once.
- Offsets are committed only after the write succeeds.
- Alerts and audit changes use a transactional outbox, avoiding a database write without its message.
- When Kafka is down: bounded memory buffer, then a bounded disk log for critical events. Ordinary allow events drop first, and every drop is counted.
- Failed messages retry with backoff and jitter, then go to the DLQ, which has a replay command.
- Late events are accepted within a fixed allowance.

**Storage**

| Store | Holds | Default retention |
|---|---|---|
| Postgres | Security-relevant events, alerts, incidents, audit. Daily partitions | 90 days; audit 1 year |
| OpenSearch | Searchable events | 30 days |
| Raw archive | Compressed original events | 90 days |

Ordinary allowed requests do not go to Postgres. They go to aggregates and OpenSearch.

**Redaction at the source.** Authorization headers, cookies, tokens, keys and bodies never enter an event. Query values are redacted unless allowlisted.

### 5.8 System 8: SOC

- **Alert view:** everything in the spec's example plus the request lifecycle, applied policy version and risk breakdown.
- **Incident states** exactly as specified, enforced on the server, with reopen allowed and recorded.
- Assignment, notes, evidence (hash-checked, size and type limited), related events, severity changes, closure reason and post-incident report.
- Optimistic locking stops two analysts overwriting each other.

**Response actions:** revoke credential, block key temporarily, disable account, increase monitoring, temporary rate limit, escalate.

- Each has a required permission, an approval level, an expiry and an undo.
- Automatic actions are limited to temporary, reversible ones, with a cap per hour and protected identities, so detection errors cannot lock out a whole tenant.

**Audit log.** Append-only, with update and delete revoked. Each entry includes the previous entry's hash, and the latest hash is regularly written outside the database. This makes tampering *detectable*, not impossible, and we say so.

---

## 6. Database

All 23 tables from the specification are included. These are added because a required feature needs them:

| Added table | Reason |
|---|---|
| `role_permissions`, `tenant_memberships` | Join tables |
| `tenant_issuers`, `upstream_services`, `resource_attributes` | Trusted issuers, targets, ABAC data |
| `policy_approvals` | Two-person approval |
| `policy_bundles`, `gateway_nodes` | Distribution and version reporting |
| `detection_rule_versions`, `suppressions` | Rule versioning |
| `observed_endpoints`, `posture_snapshots` | Drift and posture history |
| `incident_notes`, `incident_evidence` | Investigation |
| `response_actions` | Approval, expiry, undo |
| `outbox`, `processed_messages` | Reliable messaging |
| `scan_targets` | Ownership proof |
| `reports` | Generated reports |

**Rules**

- `roles`, `permissions` and `model_registry` may hold global rows with a null tenant. They are read-only to tenants.
- UUIDv7 keys, UTC timestamps, constraints for states.
- **Partition trap:** RLS on a parent does not protect direct access to a partition. The application gets no rights on partitions.
- **View trap:** normal views run with the owner's rights. Use `security_invoker`, and avoid materialized views for tenant data.
- Separate roles: migration, application, worker, read-only, backup.
- TLS connections, encrypted backups, parameterized queries only.
- Alembic owns migrations. Use expand → migrate → contract so old and new versions run together during rollout. CI tests upgrade and data compatibility.
- A CI test lists every table with `tenant_id` and fails if RLS, FORCE or a policy is missing.

---

## 7. API surface

All endpoints in the specification are implemented under `/api/v1`. Changes and additions:

| Area | Change |
|---|---|
| Auth | `login` returns the OIDC redirect; add `callback` and `backchannel-logout`; `mfa/verify` triggers step-up |
| APIs | Add `/apis/{id}/drift`, `/apis/{id}/posture`, `/apis/{id}/mode` |
| Policies | Add `GET /policies/{id}`, `/versions`, `/validate`, `/simulate`, `/submit`, `/approve`, `/reject` |
| Events | Add `/events/stream` (SSE) |
| Scans | Add `/scan-targets`, `/scans/{id}/cancel` |
| Incidents | Add `/notes`, `/evidence`, `/assign`, `/transition`, `/report` |
| New groups | `/rules`, `/credentials`, `/users`, `/roles`, `/tenants`, `/actions`, `/audit-logs`, `/models`, `/reports`, `/system/health`, `/copilot` |

**Conventions:** RFC 9457 errors, cursor pagination, idempotency keys on create, ETags on update, rate limits on our own API, and a permission declared on every route. A test fails if any route lacks one. Static paths such as `/events/search` are declared before `/events/{id}`, or FastAPI treats "search" as an ID.

---

## 8. Machine learning

### 8.1 Data

| Source | Use |
|---|---|
| Traffic generator with user personas, daily and weekly patterns, and legitimate bursts | Normal traffic |
| Attack simulator with varied speed, spread and stealth | Labelled attacks |
| Hard negatives: batch jobs, mobile networks changing IP, month-end peaks, a user with a forgotten password | Realistic false-positive testing |

Labels come from the generator's scenario, **not** from our rules. Otherwise the model only learns to copy the rules.

**Features.** v1, ten inputs: request frequency, failed-auth ratio, unique endpoints, average request size, unique IPs, denied ratio, mean interval, unusual-hour flag, response-status entropy, distinct user agents. v2 adds schema-violation ratio, distinct object IDs, ID sequentiality and interval variability.

Features are computed once, by the Go stream processor. Training and live scoring read the same topic, which removes the most common cause of models that work in training and fail live.

**Splitting.** By identity, time and scenario run, never random rows. One attack family is withheld completely to test unseen behaviour, which supports demonstration step 10. The test set is used once.

### 8.2 Models

| Model | Method | Baseline to beat |
|---|---|---|
| 1. Anomaly | Isolation Forest, calibrated on validation data; trained per peer group | Z-score/EMA |
| 2. Classification | Logistic Regression, Random Forest, XGBoost, neural network | Rules engine |
| 3. Behavioural risk | Rolling statistics + Isolation Forest + gradient boosting + rule signals | Model 1 alone |
| Campaign clustering | DBSCAN/HDBSCAN, hourly batch per tenant, size-capped | – |

**Neural network.** 10 → 32 → 16 → 6 with ReLU, 982 parameters (1,110 for v2).

1. Written from scratch in NumPy: forward pass, softmax with cross-entropy, backpropagation, Adam.
2. Verified by numerical gradient checking.
3. Repeated in PyTorch, checking both agree given identical weights.
4. Compared honestly. On small tabular data, tree models often win; if so, we deploy the tree model and report it.

### 8.3 Evaluation and serving

- Report every metric in the spec (precision, recall, F1, confusion matrix, ROC-AUC, PR-AUC, false-positive and false-negative rate, detection latency), with confidence intervals, per class, and by attack intensity.
- Target recall ≥ 90% on the controlled set, with false-positive rate beside it. Also state **false alerts per day**, which is what analysts experience: 1% of 100,000 windows is 1,000 alerts.
- A perfect score is treated as a data leak until disproved.
- Registry stores version, data hash, code commit, metrics, threshold and approver. States: `candidate → shadow → active → retired`. Shadow comes first.
- Models are served through ONNX Runtime and checked by hash. Python pickle files can execute code and are never loaded from untrusted places.
- Drift monitoring, retraining only by approval, and confirmed-attack windows excluded from training.
- Analyst "dismiss" feedback is stored, but biased, since only alerts get reviewed.

---

## 9. Frontend

React with a BFF session. Dense, dark-first, accessible, with a light theme. Server-side pagination and virtualized tables.

| Pages (all 17) | Built in |
|---|---|
| Login, Overview, API Inventory, API Explorer, Traffic Monitor, Threat Detection, Security Policies, Vulnerability Scanner, Event Explorer, Incident Management, Identity Management, Tenant Management, ML Analytics, Reports, System Health, Audit Logs, Settings | G6 |

- **Live data:** SSE, as traffic is one-way and reconnection is built in. Events are sampled and batched on the server; 1,000 rows per second would freeze a browser. Counters come from aggregates, not the sample. Streams re-check authorization periodically.
- **Policy editor:** form plus JSON view, validation, dry-run difference, approval.
- **Attack graph** (advanced feature 1): stored as relationships in Postgres, limited to a few hops and nodes around one incident. No graph database.
- **Security:** strict CSP, no raw HTML rendering of event data, escaped exports. Permissions hide controls; the server enforces them.
- **Geography:** lab IPs are reserved documentation addresses with no real location, so the lab uses a synthetic mapping labelled as such.

**Copilot** (advanced feature 6, optional, last). Read-only, limited to the user's tenant and permissions, with redacted input. Event text is treated as hostile. It has no tools that change state, its output is marked as AI-generated and cites event IDs. A model provider interface supports Claude or a local model; the platform is complete without it.

---

## 10. Testing

| Layer | Tools | Covers |
|---|---|---|
| Unit | Go test, pytest, Vitest | Authentication, authorization, policy, risk, limits, events, tokens, inputs |
| Property and fuzz | Go fuzzing, Hypothesis | Path and JSON normalization, policy evaluation |
| Contract | Schema checks | Event schemas, API clients |
| Integration | Testcontainers | All seven interactions in spec 17.3 |
| Security regression | Attack simulator | All 14 scenarios, plus tenant isolation |
| API fuzzing | Schemathesis | Our own API |
| End to end | Playwright | The spec 17.4 workflow |
| Static, dependency, image, secrets | Semgrep, Trivy, Gitleaks | Every pull request |
| Dynamic | ZAP | Nightly, against our platform as well as the lab |
| Load | k6 | Section 11 |
| Failure | Toxiproxy, Chaos Mesh | Section 11 |

**Authorization matrix test.** Every role × every route × own tenant/other tenant/anonymous, generated from the route list. A new route without an expected result fails CI. This is its own required check and cannot be offset by other passing tests.

**Every security test asserts three things:** the response, that the backend received *nothing*, and that the correct event exists. A 403 alone does not prove the backend was untouched.

**The 14 scenarios by generation**

| Scenario | Ready |
|---|---|
| Other user's account | G1 basic, G2 full |
| Other tenant's records | G1, extended G2 |
| Expired token; invalid token | G1 |
| Admin endpoint as ordinary user | G1 |
| Too many requests | G1 |
| Malformed JSON; unexpected properties; oversized payload | G1 |
| Undocumented endpoint | G1 blocked, G4 alert |
| Policy change without permission | G2 |
| Repeated authentication failures | G3 |
| Business-flow abuse | G3 |
| SSRF input | G1 schema-based, G3 egress block |

**The lab.** A fictional bank with customer and admin APIs, separate databases, a vulnerable and a secured version, and synthetic data. A mock third party and canary server support API7 and API10. Containers have no internet route and bind only to `127.0.0.1`.

**Attack simulator** (advanced feature 4) starts in G1 as a command-line tool with YAML scenarios. It is the regression suite, the ML data source and the final demo in one.

---

## 11. Performance and failure behaviour

### 11.1 Benchmarks

| Test | Target |
|---|---|
| Gateway throughput / simulated users | 1,000 req/s / 1,000 |
| Overhead p50 / p95 / p99 | < 5 / < 15 / < 30 ms |
| Error rate, normal load | < 0.1% |
| Inventory size | 10,000 endpoints |
| Event pipeline, separate test | 10,000 events/s |
| Event processing and detection p95 | < 2 s |
| Authorization and tenant regression | 100% |

All eight k6 traffic types from the spec are covered. Each load test also sends known-bad requests and **fails if even one is allowed**.

Honesty rules: k6 and the platform share one laptop, so results state the hardware and are not presented as capacity. Use constant *arrival rate*, not looping users, since a slow server otherwise reduces its own load and hides latency. Report percentiles after warm-up, over several runs.

### 11.2 When a dependency fails

| Failure | Behaviour |
|---|---|
| **Redis** | Critical routes deny. Standard routes use a conservative local limit. Public reads continue with the local limit. Revocation unavailable: critical routes use introspection or deny |
| **Kafka** | Enforcement unaffected. Memory buffer → disk for critical events → counted drops |
| **Control plane** | Gateways use the cached signed bundle up to its maximum age |
| **Gateway process** | Envoy returns an error (fail closed) and uses other replicas |
| **Keycloak** | Existing tokens work until expiry with cached keys. New logins fail |
| **Postgres** | Gateway continues. Administration unavailable |
| **OpenSearch** | Alerts continue from Postgres. Search shows as degraded; consumers catch up |
| **ML** | Rules and statistics continue. Stale scores expire |
| **Backend API** | 502/504 with generic body and request ID; circuit breaker |
| **Gateway crash or deploy** | Replicas, readiness checks, connection draining |
| **Clock drift** | Monitored, as token checks depend on it |
| **Disk full** | Alert early; critical logs protected before ordinary ones |

Route class (`critical`, `standard`, `public`) decides the behaviour. There is no universal setting. Every row gets an automated test.

### 11.3 Observability

One trace ID runs from request through event to alert. Metrics follow rate, errors and duration, plus decisions by reason, coverage gap, events dropped, consumer lag, bundle age and denylist delay. Tenant and route are permitted labels; user ID and raw path are not, since they overwhelm Prometheus. Alerts link to runbooks.

---

## 12. Build order

Sizes are rough estimates of the code and text to be written.

| Phase | Rough output |
|---|---|
| G0 Foundation | 25k tokens |
| G1 Core gateway | 180k |
| G2 Identity and policy | 250k |
| G3 Detection | 200k |
| G4 Assessment | 200k |
| G5 ML | 130k |
| G6 SOC dashboard | 320k |
| G7 Production | 180k |

Each generation ends with a tagged release, updated documents and a demo script.

### G0: Foundation

**Build**
1. Install missing tools; start Docker; set WSL memory.
2. Repository: `.gitattributes`, `.gitignore`, `.editorconfig`, licence, README, `SECURITY.md`, `scripts/dev.py`, Makefile wrapper, pre-commit with Gitleaks.
3. CI: lint, test, secret scan, Semgrep, Trivy. Actions pinned by commit hash, minimum permissions.
4. Protect `main` with required checks.
5. First threat model and decision records (ADRs) for Section 3.
6. Four experiments below.

**Experiments, which must be proven before building on them**

| Test | Question | If it fails |
|---|---|---|
| S1 | With `ext_proc` buffered bodies, does the backend receive **zero bytes** before the body verdict? Can we choose body mode per route? | Go reverse proxy behind Envoy |
| S2 | Which Envoy-generated replies skip our filter? | Cover them from the access log |
| S3 | Does RLS context stay isolated across pooled async connections under load? | One transaction wrapper with forced reset |
| S4 | What does an empty `ext_proc` hop cost on this laptop? | Adjust budget or use a Unix socket |

**Gate:** CI green on a trivial change; a planted fake secret is blocked; S1–S4 recorded.

### G1: Core API protection

**Build, in this order**
1. Event schema and first migration: tenants, users, APIs, endpoints, specifications, policies, events, audit, **with RLS**.
2. Lab: vulnerable and secured bank APIs, synthetic data, test token issuer.
3. Envoy edge configuration and an empty Go `ext_proc` server with a default-deny route table.
4. Normalization, request IDs, route matching.
5. JWT authentication; API keys; basic role and claim-binding authorization.
6. Redis rate limiting with an atomic Lua script (GCRA) using Redis server time.
7. OpenAPI and strict JSON validation; size limits.
8. FastAPI control plane: tenants, APIs, specification loading, basic policies, bundle endpoint.
9. Event sink behind an interface, writing batches to Postgres (Kafka replaces it in G3).
10. Simulator with the G1 scenarios; first k6 baseline; basic metrics and traces.

**Gate:** the nine scenarios marked G1 in Section 10 pass, undocumented routes and malformed SSRF input are refused, and the same attacks succeed directly against the vulnerable API; backends unreachable from the host except by the lab test profile; two gateway replicas share one limit; p95 measured; killing the gateway yields errors, never open access.

**Result: gate passed.** Evidence and limits are in [testing.md](testing.md). Differences from the plan:
- Distributed tracing moved to G3, when a second service joins the path. Until then the request ID links response, event and log.
- Policy change without permission (scenario 14) is already covered.
- The route decision uses a header that only the gateway can set, so a missing decision leaves no route at all.

**Likely to get stuck:** `ext_proc` streaming semantics, token issuer addresses, OpenAPI edge cases.

### G2: Identity and policies

Delivered in three parts, because together they are too large to review:

| Part | Items below | State |
|---|---|---|
| G2a | 6 (without dry run), 7, 8, 10, and the signed backend assertion | Complete |
| G2b | 1–4 and the break-glass action | Complete |
| G2c | 5, 9 and policy dry run | Complete |

Revocations travel in the signed bundle instead of Redis; see [ADR 0006](adr/0006-signed-policy-bundles.md). Roles and tenants live in our database instead of Keycloak; see [ADR 0007](adr/0007-operator-login.md).

**Build**
1. Keycloak with realm configuration in code; two realms; clients with PKCE and exact redirect URIs.
2. BFF login, sessions, refresh rotation, logout, back-channel logout.
3. MFA and step-up.
4. Tenant issuers and organization mapping; management of tenants, users, roles.
5. Embedded OPA: RBAC, ABAC, all three object modes; response field masking by role.
6. Policy schemas, lifecycle, versions, approvals, rollback, dry run.
7. Signed bundle distribution, node reporting, staleness rules.
8. Revocation.
9. Dynamic Envoy routes through xDS, with upstream address checks.
10. Hash-chained audit; generated authorization matrix test.

**Gate:** full matrix and tenant isolation pass at API, SQL and cache levels; revoked token refused within a measured time; author cannot approve their own policy; rollback works; a tampered or older bundle is refused; signed-but-wrong-audience token refused.

### G3: Threat detection

**Build**
1. Kafka, topics, gateway producer with buffer and disk fallback.
2. Go stream processor: validation, deduplication, enrichment, DLQ, replay.
3. Rule engine and initial rules.
4. EMA, Z-score, robust baselines, profiles.
5. Risk engine with floors, decay and explanation; Redis to gateway sync.
6. Alerts with deduplication, suppression, cooldown.
7. CHALLENGE and risk policy; business-flow policy.
8. Egress listener; Coraza in monitor mode.

Delivered in four parts:

| Part | Items above | State |
|---|---|---|
| G3a | 1 and 2, without enrichment, which comes with the rules that use it | Complete |
| G3b | 3 to 6, without the copy of risk scores for the gateway, which comes with the policy that uses it | Complete |
| G3c | 7 | Complete |
| G3d | 8 | Complete |

Distributed tracing moves to G7, with the tools to view it. The request ID links response, event and log.

**Gate:** scenarios detected within the target; duplicate messages create one alert; stopping Kafka leaves enforcement unchanged and critical events are recovered; normal traffic with hard negatives stays under an agreed false-alert limit; a victim cannot be locked out by others' failures; risk 0 never allows an unauthorized request.

### G4: Vulnerability assessment

**Build**
1. Full OpenAPI import, versions, difference view.
2. Runtime discovery, path templates, shadow and deprecated detection.
3. Scan targets with ownership proof; isolated scanner worker with job queue.
4. Tests for the ten OWASP categories; ZAP automation; result merging.
5. Verification, severity, recommendations, HTML/JSON/SARIF reports.
6. Sensitive-data discovery; posture score.

**Gate:** a manifest lists every planted weakness; the scanner's findings are scored for detections and misses. The secured API yields no confirmed high findings. Unapproved targets are refused. Direct versus through-gateway comparison is published.

Delivered in three parts:

| Part | Build items | State |
|---|---|---|
| G4a | 1, 2 and 6, without a learning mode ([ADR 0013](adr/0013-inventory-without-learning-mode.md)) and without looking at real replies, which comes with G4b | Complete |
| G4b | 3, and 4 and 5 for our own tests. No mark on scan traffic ([ADR 0014](adr/0014-scanner.md)) | Complete |
| G4c | ZAP, result merging and reports from 4 and 5. ZAP runs behind our forwarder ([ADR 0015](adr/0015-zap-issues-and-reports.md)) | Complete |

### G5: ML

**Build**
1. Personas, traffic generation, hard negatives, withheld attack family.
2. Dataset versioning, feature reports, leakage checks.
3. Model 1 with calibration; Model 2 comparisons; NumPy network; PyTorch network; Model 3; clustering.
4. Evaluation report, registry, ONNX export.
5. Scoring worker in shadow mode, then as a signal; drift metrics.

**Gate:** results reproducible from one command and seed; gradient check passes; ML compared with rules on the same test set; withheld family reported even if poor; stopping the ML service changes no enforcement result.

Delivered in three parts:

| Part | Build items | State |
|---|---|---|
| G5a | 1 and 2. Features computed by the gateway's code for training and live use ([ADR 0016](adr/0016-ml-data.md)) | Complete |
| G5b | 3 and 4. Every model compared with our rules on the same events; ONNX candidates ([ADR 0017](adr/0017-ml-models.md)) | Complete |
| G5c | 5. Live features, scoring worker in shadow, a second person to activate, a capped signal, drift ([ADR 0018](adr/0018-ml-scoring.md)) | Complete |

### G6: SOC dashboard

**Build**
1. Design system, shell, login, permission-aware navigation.
2. OpenSearch indexing with templates, retention and mandatory tenant filter. Users never submit raw query language.
3. Overview, traffic, events, threats.
4. Incidents, evidence, response actions with approval.
5. Policies, inventory, scanner, identity, tenants.
6. ML analytics, reports, health, audit, settings.
7. Attack graph; optional Copilot.

**Gate:** Playwright workflow passes; hostile event strings do not execute; direct API calls by a low role are refused; live view stable at 1,000 req/s; accessibility checks pass.

Delivered in four parts:

| Part | Build items | State |
|---|---|---|
| G6a | 1 and 3. Dashboard served by the control plane under a strict page policy; overview, live traffic, events, threats ([ADR 0019](adr/0019-dashboard.md)) | Complete |
| G6b | 2 and 4. OpenSearch with a mandatory tenant filter; incidents, chained evidence, response actions with a second person's approval ([ADR 0020](adr/0020-search-and-incidents.md)) | Complete |
| G6c | 5 and 6. Policies, inventory, scanner, identity, tenants, ML analytics, reports, health, audit, settings, each shown only to roles allowed to read it | Complete |
| G6d | 7 and the gate. Attack graph from Postgres around one incident; Playwright workflow, hostile strings, low roles, WCAG 2.2 AA, live view under 1,000 req/s offered ([ADR 0021](adr/0021-attack-graph-and-browser-tests.md)) | Complete |

**Gate result:** the workflow, hostile strings, low roles and accessibility pass. The live view stays stable while 1,000 req/s are offered. On the development laptop the gateways completed 770 to 820 req/s at that offer, so the section 11 throughput target remains open for G7. The optional Copilot was not built.

### G7: Production engineering

**Build**
1. Helm charts: non-root, read-only file systems, resource limits, probes, disruption budgets, autoscaling, default-deny network policies, restricted pod security.
2. Operators for stateful parts (CloudNativePG, Strimzi); external database option.
3. OpenTofu for the cluster and dependencies; External Secrets or SOPS; cert-manager.
4. Delivery: build once, SBOM, sign, scan, deploy to staging by digest, E2E and load, manual approval, production, monitored rollback.
5. Full dashboards, service objectives, alerts, runbooks.
6. Load suite; chaos suite covering every row in 11.2.
7. Backup and **restore** drill. Initial targets: 15 minutes maximum data loss, 1 hour recovery.
8. ASVS 5.0 mapping at Level 2, hardening, review package.

**Gate:** full deployment from an empty cluster by documented commands; rollback shown; restore shown with integrity checks; ASVS mapping with evidence and stated gaps.

Staging is an ephemeral kind cluster. "Production" is the same chart with production values. A real cloud deployment needs an account and budget, and is optional.

Delivered in parts:

| Part | Build items | State |
|---|---|---|
| G7a | 6, first half. Load suite with the specification's eight kinds of traffic, each request with a known right answer; a connection cap per backend; failure drills for the identity provider, the database alone and search | Complete |
| G7b | 6, second half. Rolling gateway deploy with no failed requests (drain and Envoy health checks), clock drift reported, disk full and spool priority, backend failure body with request ID | Complete |
| G7c | 7. Backup and restore drill with WAL archiving; integrity checked through the audit and evidence chains; data loss and recovery time measured ([backup and recovery](backup-recovery.md)) | Complete |
| G7d | 1 to 4. Helm chart on kind from an empty cluster, with the database operator; images built once, SBOM, scanned, signed and deployed by digest; smoke test inside the cluster; bad release and rollback ([deployment](deployment.md)) | Complete |
| G7e | 5. Prometheus, Alertmanager and Grafana; service objectives with burn-rate alerts; a runbook for every alert; alert drill ([operations](operations.md), [runbooks](runbooks.md), [ADR 0022](adr/0022-monitoring.md)) | Complete |
| G7f | 8 and the gate. ASVS 5.0 Level 2 mapping with evidence and gaps ([asvs](security/asvs.md)); OpenSearch security plugin with certificates and a user per client; encrypted, append-only backups copied off the machine and restored from alone ([backup and recovery](backup-recovery.md)) | Complete |

**G7a result** (`dev.py capacity`, one laptop with 12 logical CPUs running k6, the platform and 17 containers of other projects). At about 600 requests per second of all eight kinds together, with 500 new logins at once: no attack allowed, no wrong answer, no failed request. Time in gateway logic p50 at most 2 ms, p95 at most 10 ms, p99 at most 30 ms, against 5, 15 and 30. Detection delay p95 at most 250 ms, against 2 s. At the full offer of 1,000 requests per second with 1,000 new logins, no attack was allowed, but the machine fell behind: about 600 to 775 requests per second completed and some failed with 500, Envoy's answer when a decision is late. The lab bank is one Python process and, with the other projects, competes for the same CPUs. **The 1,000 requests per second target is still not shown on this machine;** the suite is ready for one that can show it.

**G7b result.** Every row of 11.2 now has an automated drill in `dev.py attack`. Both gateways were replaced one after the other under 300 requests per second, about 18,500 requests, with no failed or wrong answer. A stopped backend gets a generic answer with the request ID; after five failures Envoy takes it out and the next answers take a few milliseconds. With Kafka stopped and a 256 KiB event directory, requests were decided as usual (16 ms each, one client in a loop) while the dashboard warned at 99 % full. Clock offsets of gateways and database are on the health page; in the lab they are 2 to 4 ms, which includes the network.

**G7c result.** `dev.py restore-drill`, part of every `e2e`, kills Postgres under traffic, deletes its volume, and restores from the newest base backup and the WAL archive. Last run: 23 s of writes lost (target 15 minutes), service back after 18 s (target 1 hour), incident evidence chains identical to before, audit chains of both tenants intact. Backups sit on the same machine; keeping them elsewhere and encrypted moved to G7e.

**G7d result** ([deployment](deployment.md)). Run from an empty machine (cluster deleted first): `kube-up` built the cluster, registry and operator in 105 s; the release became ready 119 s after it started; `kube-smoke` took 98 s. The image steps in between (build, push, SBOM, scan, sign) were not timed, as the laptop slept during them. What it set up: a three-node kind cluster, 11 images pushed, scanned from their SBOMs (no critical vulnerability with a fix in any), signed with an attested SBOM and verified, then installed by digest under the restricted Pod Security level, default-deny network policies generated from Compose's networks, and an admission policy that refuses any image not given by digest from the staging registry. The attack simulator, run by `helm test` inside the cluster, signed in, registered both banks and passed all 80 checks it can run there; the two that need the lab's "internet" are skipped and still run with Compose. A release with the gateway pointed at the wrong image never became ready: the autoscaler had grown the gateways to four, the bad one replaced only the last, and the other three kept deciding requests. `helm rollback` restored the last good digest in 19 s; 0 of 3,222 requests sent through it all went undecided. Signatures are checked by the deployment script, not yet by the cluster.

**G7e result** ([operations](operations.md)). Prometheus scrapes the gateways and workers on networks that reach nothing else, and records four objectives: requests answered with a decision (99.9 %), decisions within 15 ms (99 %), alerts within 2 s (99 %), events stored within 5 s (99 %). Each has a fast (critical) and slow (warning) burn-rate alert; security properties (uninspected requests, lost important events) alert at the first occurrence. 27 alerts in all, each with a runbook section, which lint requires, and 10 promtool tests covering when they fire and when they must not. Grafana has three dashboards (objectives, gateway, event pipeline) whose 48 queries lint checks. The first live run found that worker processes export the gateway's policy-contact metric as zero, which would have paged falsely; the rules now look at gateways only, and a test keeps it so. `dev.py alert-drill`, now part of `e2e`, stopped a gateway: `AegisGatewayDown` reached Alertmanager after 150 s (2 minutes of it the alert's own wait) and cleared 30 s after the gateway returned. No tracing collector, and Envoy, the control plane and the databases have no metrics of their own yet.

**G7f result.**

- **Search.** OpenSearch runs with its security plugin: TLS on both ports from a lab certificate authority that `dev.py env` creates, no anonymous access, and users `indexer` (write events), `reader` (the control plane: read only) and `tester` (`test-*` only). Tests show refusals for no login, a wrong password, an untrusted certificate, plain HTTP, and access outside a user's indices. Turning the plugin on silently stopped the 30-day retention policy from attaching to new indices; the indexer needed one more permission, and a test now checks it.
- **Backups off the machine.** Every minute, restic copies the backup volume, encrypted and authenticated, over TLS 1.3 to an append-only store that refuses deletions. The restore drill now deletes the database **and** the local backups, and restores from the encrypted copy alone. It first checks that the store holds no readable backup file, refuses a deletion, and opens nothing with a wrong key. Last run: every pack and every restored file verified, 31.8 s of writes lost, service back in 27 s. The store stands on the same laptop, since the lab has no second machine; only its address would change.
- **ASVS 5.0.** All 253 Level 1 and 2 requirements are mapped with evidence or a stated gap: 145 met, 52 partial, 14 gaps, 42 not applicable. `dev.py lint` keeps the mapping complete and every cited file present. Checking each citation found four rows that cited tests not proving what they claimed; they were corrected. The largest gaps:
  - no TLS at the edge, and plaintext to Postgres, Redis, Kafka and Keycloak;
  - no secrets manager;
  - no common- or breached-password checks;
  - missing operator session controls.

  This is a self-assessment; no independent review has happened.
- **The gate.**
  - *Deployment from an empty cluster by documented commands* (no cluster before `kube-up`): `kube-up` took 96 s; `kube-deploy` took 447 s to build, SBOM, scan (no fixable critical in 11 images), sign and verify; the release was ready in 39 s; `kube-smoke` gave 80 PASS, 0 FAIL, 1 SKIP in 96 s. OpenSearch in the cluster refused anonymous access, and the control plane read 3,001 events as `reader` and was refused a write.
  - *Rollback:* `kube-rollback` put a broken gateway release on one of four replicas and rolled back in 18 s; 0 of 3,739 requests went undecided.
  - *Restore with integrity checks:* above; the full `dev.py check` repeated it (41.2 s lost, back in 22 s) with 209 attack checks passed, none failed, and the control plane's 660 tests, the alert drill, load and browser tests passing.
  - *ASVS mapping with evidence and stated gaps:* above.

  The gate run found two faults from G7d's switch of the tools image to a non-root user. Files the image had written as root, the SBOMs and the signing key, could no longer be overwritten or read. The deploy now writes SBOMs afresh and passes the encrypted key to cosign through the environment.

**After G7: TLS on every connection** ([ADR 0023](adr/0023-tls-everywhere.md)). The largest gap in the ASVS mapping is closed:

- **Edge.** Envoy, the console, Keycloak, Prometheus, Alertmanager and Grafana serve HTTPS only, with `Strict-Transport-Security`. `dev.py attack` checks every published port: TLS 1.2 or later with the lab's certificate, and no answer to plain HTTP or TLS 1.1.
- **Inside.** Postgres (both, in Compose and through the operator), Redis, Kafka (SASL inside TLS), Keycloak, the gateways' gRPC, admin and metrics ports and the workers' metrics all use TLS. Clients trust only the lab authority, check names and never fall back to plaintext. Live tests prove that Postgres, Redis and Kafka refuse plaintext, TLS 1.1 and other authorities. In the cluster, every database connection read TLS 1.3.
- **Still plaintext:** Envoy to the tenants' backends, Keycloak's management port (health only) and ZAP's API. The edge certificates come from a private authority. The ASVS count moved from 145 met, 52 partial, 14 gaps to 150, 50, 11.
- **Gate.** From an empty cluster: `kube-up` 99 s; `kube-deploy` 458 s (no fixable critical in 11 images), release ready in 143 s; upgrade 30 s; `kube-smoke` 97 s with 80 checks passed; rollback in 28 s with 0 of 3,700 requests undecided. The full `dev.py check` passed with everything on TLS: 210 attack checks passed, none failed; the control plane's 661 tests, the scanner's 39 and the scoring worker's 42; the restore drill (54.1 s of writes lost, serving again in 25 s); the alert drill (an alert 160 s after a gateway stopped, cleared 45 s after it came back); load and browser tests. Hardware: one laptop; not a capacity figure.
- **Faults found:**
  - the key file mask stopped a fresh Postgres from starting;
  - attack probes used plain sockets or the system's authorities;
  - the scanner could not verify the gateway;
  - the migration job had no writable `/tmp` in the cluster;
  - Node checks the edge's certificate against the `Host` header, so the certificate now also names `*.lab.test`;
  - the restore drill's fixed wait could end before any heartbeat reached the off-site copy. It now waits for evidence;
  - the deploy copied the authority's private key into the cluster. It now stays on the issuing machine.

**After G7: passwords, sessions, Keycloak's backup, TLS to backends** ([ADR 0024](adr/0024-operator-passwords-and-sessions.md), ADR 0023 "Later"). The ASVS count is now 162 met, 47 partial, 2 gaps: a secrets manager and publicly trusted certificates.

- **Built.** Keycloak refuses short, leaked and guessable passwords. Operators see and end their own sessions. Keycloak's database is backed up off the machine and restored in the drill. Envoy, the gateway, the scanner and ZAP use TLS with checked names towards backends, issuers and each other.
- **Verified in CI** (GitHub runner, commit 639e6f9): the control plane's 687 tests, the scanner's 41 and the models' 42; 190 end-to-end checks passed, none failed. Of 60 payments at once with a limit of 10, exactly 10 were allowed. Restore drill: 18.2 s and 14.9 s of writes lost, serving again in 30 s. Alert drill: an alert 130 s after a gateway stopped, cleared 15 s after it came back. Load and browser tests passed; the runner's load limit is 500 ms at p95, not the laptop's 100. Not a capacity figure.
- **Kubernetes gate, now in CI** (`dev.py kube-gate`, commit 0d5ab14): `kube-up` 100 s; `kube-deploy` 424 s, with no fixable critical in 11 images and the release ready in 128 s; upgrade 28 s; 82 checks passed from inside the cluster, 1 skipped (outbound connections, Compose only); rollback in 22 s with 0 of 3,208 requests undecided.
- **Not verified:** the full suite on the development laptop, which ran out of memory beside other clusters before the platform started.
- **Faults found:** the gateway fetched signing keys over plain HTTP, and the documents had not listed it; bursts waited for TLS handshakes to Redis; the secret scan said "no leaks" about files it could not read.

**After G7: secrets in a vault** ([ADR 0025](adr/0025-secrets-vault.md)). OpenBao holds what `.env` held; `dev.py` reads it for Compose and the cluster. The ASVS count is 163 met, 47 partial, 1 gap (publicly trusted certificates). Services have no vault logins of their own yet.

- **Verified in CI** (GitHub runners, commit cf14b90): all nine jobs. 190 end-to-end checks passed, none failed; of 60 payments at once with a limit of 10, exactly 10 were allowed. Restore drill: 46.8 s and 45.5 s of writes lost, serving again in 20 s. Alert drill: 140 s to the alert, cleared 30 s after the gateway came back. Kubernetes: 82 passed, 1 skipped; 0 of 3,393 requests undecided through a bad release and its rollback, and none in 24 repeats. Not a capacity figure.
- **Faults found:** Redis connections were reopened only on demand after an outage; a backend connection that took over a second failed every request waiting for one. Both had been there before the vault.
- **Not automated:** moving an old `.env`, and recovery from a lost volume or key folder. Both were tried by hand.

---

## 13. Where the project can get stuck

Impact: **H** blocks progress or breaks security, **M** causes rework, **L** is an annoyance.

### Gateway

| Complication | Impact | Prevention |
|---|---|---|
| Body streamed to the backend before the verdict | H | Experiment S1; permanent test |
| Gateway and backend parse a request differently | H | Reject ambiguity; fuzz both and compare |
| Direct access to backends | H | Isolated networks, mTLS, signed assertion, tested |
| `failure_mode_allow` enabled during debugging | H | CI refuses the setting |
| Envoy filter vulnerabilities | H | Pin, scan, upgrade quickly |
| Forged client IP | H | Configure exact trusted proxy count |
| Response inspection stalls streaming | M | Per-route mode |
| Large policy sets slow evaluation | M | Index by route; benchmark in CI |
| OpenAPI 3.0/3.1 library differences | M | Compatibility test set; reject unsupported features clearly |
| Regex denial of service in schemas | M | Go's linear-time engine; complexity limits |

### Identity and tenancy

| Complication | Impact | Prevention |
|---|---|---|
| **Issuer mismatch**: browser sees `localhost`, containers see `keycloak` | H | Fix the public hostname and allow a separate internal key URL. Very common time sink |
| Tenant context leaking in the pool | H | Experiment S3; transaction wrapper is the only database entry |
| Tests run as a superuser, hiding RLS faults | H | Tests connect as the application role |
| Organization claim missing unless the right scope is requested | M | Fixed client scopes; integration test; missing claim means deny |
| Background jobs without tenant context | H | Tenant required in every job payload |
| Tenant missing from cache keys | H | One key-building function; lint for direct use |
| Key rotation causes an outage | M | Overlap; refresh on unknown ID |
| Keycloak starts slowly, failing CI | L | Health check; cached image |

### Distributed systems

| Complication | Impact | Prevention |
|---|---|---|
| One busy tenant overloads a partition | M | Key on tenant + identity; quotas |
| Rate-limit counters race between replicas | H | Single atomic script |
| Clock differences between replicas | M | Redis time |
| Retry storms | H | Backoff, jitter, retry budget, circuit breakers |
| One bad message blocks a partition | M | DLQ after limited retries |
| Redis and gateway memory disagree briefly | M | Short lifetimes; documented delay |
| OpenSearch fills its disk and becomes read-only | M | Retention and watermark alerts |
| Field explosion in OpenSearch | M | Strict mappings |

### Detection and ML

| Complication | Impact | Prevention |
|---|---|---|
| Alert fatigue | H | Deduplication, cooldown, false-alert budget |
| Permanent block loop | H | Decay; ignore our own denials |
| Attackers lock out victims | H | Source-based risk; step-up for accounts |
| Shared IPs punish many users | M | IP is never decisive alone |
| Baseline poisoning | M | Slow updates, absolute limits, peer comparison |
| No data for new users | M | Peer baseline |
| Unrealistically good ML results | H | Scenario splits, hard negatives, withheld family |
| Synthetic data does not represent reality | H | State this limit next to every result |

### Scanner

| Complication | Impact | Prevention |
|---|---|---|
| Scanner used against third parties | H | Ownership proof; allowlist at network level |
| Scans change data | M | Safe default; lab reset command |
| BOLA false positives on shared objects | M | Ownership metadata and control requests |
| ZAP is slow or memory-hungry | L | Baseline on pull requests, full scan nightly |

### Delivery and people

| Complication | Impact | Prevention |
|---|---|---|
| **Scope too large** | H | Gates; cut order below |
| Secrets in public history | H | Pre-commit and CI scan. If leaked, revoke first; deleting is not enough |
| Compromised CI action | H | Pin by hash, minimal token rights, no secrets for forks |
| Laptop memory limits | M | Profiles |
| Windows paths and line endings | M | Section 3.3 |
| Port conflicts | L | Ports 18000–18999, configurable |
| CI too slow | M | Path filters, caching, nightly heavy jobs |
| Failing scans from unfixable CVEs | M | Expiring, documented exceptions |
| Documentation falls behind | M | Part of each gate |

**If time runs short, cut in this order:** Copilot → attack graph → clustering → Coraza → Model 3 → Chaos Mesh (keep Toxiproxy) → cloud deployment. Never cut authorization, tenancy, fail-closed tests or the simulator.

---

## 14. Security and compliance boundaries

- The platform follows the spec's YES/NO capability table. It is not an antivirus, network IDS, full SIEM, endpoint detection tool, penetration-testing replacement or cloud posture manager. Integration points: SARIF, JSON export, signed webhooks.
- It is not certified for PCI DSS, HIPAA or SOC 2, and will not say so.
- Data minimization, retention and tenant deletion are supported. Deletion must cover Postgres, OpenSearch, cache and archive; backups expire on schedule.
- Assurance is stated at its real level: controlled lab → automated tests → independent review → deployment evidence. The independent review must come from a qualified person outside the project.

---

## 15. Final acceptance

| Category | Evidence | Gate |
|---|---|---|
| Gateway | Coverage gap is zero; direct access fails | G1 |
| Authentication | Invalid, expired, revoked tests | G1–G2 |
| Authorization | Object, function, property matrix | G2 |
| Multi-tenancy | Isolation suite | G2 |
| Rate limiting | Multi-replica test | G1 |
| Policy engine | Versions, approval, rollback | G2 |
| Threat detection | Scenario report | G3 |
| API inventory | Drift report | G4 |
| Vulnerability scanning | Planted-weakness scorecard | G4 |
| Event processing | Duplicate and replay tests | G3 |
| ML | Evaluation report | G5 |
| Dashboard | Playwright | G6 |
| Performance | k6 reports with hardware | G1, G7 |
| Reliability | Chaos report | G3, G7 |
| Deployment | Deploy and rollback record | G7 |
| Security | ASVS mapping **and independent review** | G7 + reviewer |

**Final demonstration** (one command prepares it)

| Step | Shown from |
|---|---|
| 1. Bank APIs registered | G4/G6 |
| 2. Keycloak login for customer and admin | G2 |
| 3–4. Customer tries another account; blocked | G1/G2 |
| 5. Event in the pipeline | G3 |
| 6. Correlation with other behaviour | G3 |
| 7–8. Alert, investigation, resolution | G6 |
| 9. Scanner finds another weakness | G4 |
| 10. ML flags the withheld pattern | G5 |
| 11. Enforcement holds under load | G7 |

Step 10 depends on real results. If the model misses the withheld pattern, we show that honestly and explain why.

---

## 16. Decisions

| Decision | Outcome or recommendation | Needed by |
|---|---|---|
| Kafka instead of Redpanda; the fixes in Section 2 | Approved | Done |
| Licence | Apache-2.0 | Done |
| Public repository | Yes, with the lab warnings | Done |
| Product name | Open; `aegis` is a placeholder in code | G2 |
| Geo database | Synthetic in the lab; a real one needs an account or attribution | G3 |
| Copilot provider | Open; a hosted model has usage costs | G6 |
| Install Helm and OpenTofu | Open | G7 |
| Cloud deployment | Skip without a budget | G7 |
| Independent reviewer | Open; must be a qualified person outside the project | G7 |

---

## 17. Traceability to the specification

| Specification | Covered in |
|---|---|
| Part 1 Product and scenario; the eight stated problems | 1, 2 (#4 egress), 4, 5 |
| Part 2 Architecture and stack | 3, 4 |
| Part 3 Systems 1–8 (§4–11) | 5.1–5.8 |
| Part 4 Database | 6 |
| Part 5 ML, forward and backpropagation | 8, G5 |
| Part 6 APIs | 7 |
| Part 7 Frontend | 9, G6 |
| Part 8 Testing | 10 |
| Part 9 CI/CD | G0, G7 |
| Part 10 Failure scenarios A–F | 11.2 |
| Part 11 Boundaries | 14 |
| Part 12 Advanced features 1–6 | 9, 5.5, 5.5, 10, 5.6, 9 |
| Part 13 Performance | 11.1 |
| Part 14 Deployment | 3.3, G7 |
| Part 15 Seven generations | 12 |
| Part 16 Acceptance and documents | 15, 18 |
| Part 17 Repository structure | 18 |
| Part 18 References | 19 |

---

## 18. Repository and documents

The specification's structure is kept, with the repository root as the top folder. Changes:

- `schemas/` added for shared event and policy definitions.
- `stream-processor/` (Go) holds live rules, features and risk. It replaces `detection-engine/`. Python anomaly models live in `ml/`.
- `tests/` added at the root for cross-service, load and failure tests.
- CI files live in `.github/workflows`, because GitHub requires it.
- Go module folders avoid underscores (`ratelimit`, not `rate_limiter`).
- Folders appear only when they have content.

| Documents | Written in |
|---|---|
| system-architecture, gateway-architecture, data-flow, threat-model, security-boundaries, test-strategy, ADRs | G0–G1 |
| authorization-model, security-policies, api-security-tests | G2 |
| threat-detection-architecture, failure-testing | G3 |
| dataset-documentation, feature-engineering, model-training, model-evaluation, ml-evaluation | G5 |
| incident-response | G6 |
| deployment-architecture, deployment, monitoring, backup-recovery, runbooks, performance-tests, asvs-mapping | G7, drafts earlier |

**Workflow:** short branches, pull requests, conventional commits, squash merge, a tag per generation. **Done** means code, tests, failure behaviour, telemetry, authorization entry and documentation are all present.

---

## 19. References

- [OWASP API Security Project](https://owasp.org/www-project-api-security/): the 2023 edition is the latest listed
- [OWASP ASVS](https://github.com/OWASP/ASVS): 5.0.0 release
- [RFC 9700, OAuth 2.0 Security](https://datatracker.ietf.org/doc/html/rfc9700)
- [Envoy ext_proc filter](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_proc_filter) and [edge best practices](https://envoyproxy.io/docs/envoy/latest/configuration/best_practices/edge)
- [Envoy fail-open bypass advisory](https://github.com/envoyproxy/envoy/security/advisories/GHSA-9g5w-hqr3-w2ph) and [encoded-slash bypass, CVE-2021-29492](https://nvd.nist.gov/vuln/detail/CVE-2021-29492)
- [Istio 2026-005 bulletin](https://istio.io/latest/news/security/ISTIO-SECURITY-2026-005/), covering 2026 Envoy filter flaws
- [Redpanda repository notice](https://github.com/redpanda-data/redpanda) and [licence](https://www.redpanda.com/legal/redpanda-community-edition-license)
- [Keycloak organizations](https://docs.redhat.com/en/documentation/red_hat_build_of_keycloak/26.0/html/server_administration_guide/managing_organizations)
- [GitHub Actions 2026 pricing](https://github.blog/changelog/2026-01-01-reduced-pricing-for-github-hosted-runners-usage/)
- [Open Policy Agent](https://www.openpolicyagent.org/docs/), [OWASP ZAP](https://www.zaproxy.org/docs/automate/automation-framework/), [OpenTelemetry](https://opentelemetry.io/docs/)
