# OWASP ASVS 5.0 Level 2: mapping, evidence and gaps

Every Level 1 and Level 2 requirement of the
[OWASP Application Security Verification Standard 5.0.0](https://github.com/OWASP/ASVS/tree/master/5.0/en),
with what this project does about it. The topic column is a short reminder in our
own words; read the standard for each requirement's text.

**Scope.** The platform: the gateway and Envoy, the control plane and its console,
the event pipeline, search, the identity provider as configured here, and how they
are deployed. Not the deliberately vulnerable banks in `lab/`, which are the
platform's test targets.

**Status.** *Met*: done, with evidence that a reviewer can run or read. *Partial*:
done in part, or done but not shown; the note says which part is missing. *Gap*:
not done. *N/A*: the platform has no such feature; the note says why.

**This is a self-assessment.** Nobody independent has checked it. "Met" means we
believe the requirement is satisfied and point at the evidence; it is not a
certification, and the plan's security review by someone else (section 13) has not
happened.

`dev.py lint` checks that every requirement appears once, that each status is one of
the four, and that every linked file exists.

## Summary

<!-- summary: written by `dev.py asvs`; checked by `dev.py lint` -->
| Chapter | Met | Partial | Gap | N/A |
|---|---|---|---|---|
| V1 Encoding and Sanitization | 14 | 2 | 0 | 11 |
| V2 Validation and Business Logic | 6 | 4 | 0 | 1 |
| V3 Web Frontend Security | 16 | 2 | 0 | 1 |
| V4 API and Web Service | 2 | 2 | 0 | 6 |
| V5 File Handling | 3 | 3 | 0 | 3 |
| V6 Authentication | 25 | 4 | 0 | 6 |
| V7 Session Management | 16 | 2 | 0 | 0 |
| V8 Authorization | 5 | 2 | 0 | 0 |
| V9 Self-contained Tokens | 6 | 1 | 0 | 0 |
| V10 OAuth and OIDC | 20 | 3 | 0 | 6 |
| V11 Cryptography | 11 | 3 | 0 | 0 |
| V12 Secure Communication | 5 | 2 | 1 | 1 |
| V13 Configuration | 10 | 3 | 0 | 0 |
| V14 Data Protection | 5 | 4 | 0 | 0 |
| V15 Secure Coding and Architecture | 7 | 6 | 0 | 0 |
| V16 Security Logging and Error Handling | 12 | 4 | 0 | 0 |
| V17 WebRTC | 0 | 0 | 0 | 7 |
| **All** | **163** | **47** | **1** | **42** |

The one gap left: **publicly trusted certificates** at the edge (12.2.2), which need a public name.

## Cryptographic inventory (11.1.2)

| What | Algorithm | Where the key lives | Rotation |
|---|---|---|---|
| Policy bundle signatures | Ed25519 | `AEGIS_BUNDLE_SIGNING_KEY` (control plane); public half in gateways | New key pair, gateways restarted ([ADR 0006](../adr/0006-signed-policy-bundles.md)) |
| Gateway identity assertions to backends | Ed25519 | `AEGIS_ASSERTION_KEY` (gateway) | New key pair, backends updated |
| Tenants' token signatures (checked) | RS256, PS256, ES256, EdDSA only | Tenants' issuers, fetched from their key sets | The issuer's |
| Operator sessions, login state | Random 256-bit identifiers; sealed login cookie (HMAC-SHA256) | `AEGIS_SESSION_KEY` | Change the key: open sessions end |
| API key storage | HMAC-SHA256 with a pepper | `AEGIS_KEY_PEPPER` | Keys reissued |
| Operator passwords | Keycloak's default password hashing | Keycloak database | Keycloak upgrades rehash on login |
| Operator second factor | TOTP, HMAC-SHA1, 6 digits, 30 s | Keycloak | Re-enrolment |
| Search and off-site store logins | bcrypt | Hashes written at container start from the vault's value | `dev.py rotate`, recreate the volume (search) or restart (off-site) |
| TLS on every connection ([ADR 0023](../adr/0023-tls-everywhere.md)) | ECDSA P-256 certificates from one lab authority; TLS 1.2 and 1.3 (the off-site store 1.3 only) | `AEGIS_CA_*` and `AEGIS_<SERVER>_CERT`/`_KEY` in the vault and Kubernetes Secrets; the authority's key in the vault only | Leaf certificates last 825 days; `dev.py rotate` with both names, recreate its users |
| Off-site backups | restic: AES-256-CTR with Poly1305-AES, key derived with scrypt | `AEGIS_BACKUP_PASSWORD`, and `AEGIS_IDENTITY_BACKUP_PASSWORD` for Keycloak's database; must also be kept off the machine | New repository |
| Container images | cosign ECDSA P-256 signatures, SPDX SBOM attestations | `deploy/out/cosign.key`, `COSIGN_PASSWORD` | New key pair, images re-signed |
| Secrets vault ([ADR 0025](../adr/0025-secrets-vault.md)) | AES-256-GCM storage; TLS 1.3 | `.vault/bootstrap.json`, outside the vault's volume | Not automated |
| Audit and incident chains | SHA-256 hash chains | Database | None needed |

## V1 Encoding and Sanitization

| ID | L | Topic | Status | Evidence or gap |
|---|---|---|---|---|
| 1.1.1 | 2 | Decode input once, to a canonical form, before use | Met | Envoy normalizes paths and rejects escaped slashes ([envoy.yaml](../../gateway/envoy/envoy.yaml)); the gateway refuses double slashes and re-encoded paths ([normalize_test.go](../../gateway/internal/normalize/normalize_test.go)) |
| 1.1.2 | 2 | Encode output last, for its interpreter | Met | The console renders through React; APIs answer JSON built by serializers |
| 1.2.1 | 1 | Context-aware output encoding for HTML/XML | Met | React escaping; hostile event strings never execute ([hostile.spec.ts](../../e2e/tests/hostile.spec.ts)); reports escape every value ([reports.py](../../control-plane/app/reports.py)) |
| 1.2.2 | 1 | Encode untrusted data in URLs; safe schemes only | Met | Query strings built with `urlencode` ([oidc.py](../../control-plane/app/oidc.py)); scan targets must be approved `http(s)` addresses ([ADR 0014](../adr/0014-scanner.md)) |
| 1.2.3 | 1 | Encode when building JavaScript or JSON | Met | JSON only through serializers; no script is built from data |
| 1.2.4 | 1 | Parameterized database queries | Met | SQLAlchemy Core ([tables.py](../../control-plane/app/tables.py)) and pgx parameters; Semgrep in `dev.py sast` |
| 1.2.5 | 1 | No OS command injection | Met | No service runs a shell with request data; Semgrep in `dev.py sast` |
| 1.2.6 | 2 | LDAP injection | N/A | No LDAP |
| 1.2.7 | 2 | XPath injection | N/A | No XPath |
| 1.2.8 | 2 | LaTeX injection | N/A | No LaTeX |
| 1.2.9 | 2 | Escape regular expression metacharacters | Met | Users never write query language; search builds queries from named fields ([search.py](../../control-plane/app/search.py)); the attack suite sends query syntax as text ([incident.py](../../lab/attack_simulator/incident.py)) |
| 1.3.1 | 1 | Sanitize HTML from rich-text editors | N/A | No rich-text input |
| 1.3.2 | 1 | No `eval` or dynamic code execution | Met | None in the code; Semgrep rules in `dev.py sast` |
| 1.3.3 | 2 | Sanitize data before dangerous contexts | Partial | Request fields are validated against schemas before use; no systematic review of every sink |
| 1.3.4 | 2 | Sanitize user-supplied SVG | N/A | No SVG input |
| 1.3.5 | 2 | Sanitize Markdown, CSS, XSL and similar | N/A | No such input; reports are generated, escaped, and served sandboxed ([reports.py](../../control-plane/app/reports.py)) |
| 1.3.6 | 2 | Prevent server-side request forgery | Met | The gateway refuses internal and malformed addresses in tenant traffic; outbound calls only through the egress allowlist ([ADR 0012](../adr/0012-outbound-control-and-firewall.md), [egress_test.go](../../gateway/internal/egress/egress_test.go)); unapproved scan targets refused ([ADR 0014](../adr/0014-scanner.md)) |
| 1.3.7 | 2 | Template injection | N/A | No templates built from input |
| 1.3.8 | 2 | JNDI injection | N/A | No Java code of ours |
| 1.3.9 | 2 | Memcache injection | N/A | No memcache; Redis keys are built from validated identifiers ([ratelimit_test.go](../../gateway/internal/ratelimit/ratelimit_test.go)) |
| 1.3.10 | 2 | Format string attacks | Met | Go format strings are constants (`go vet` in `dev.py lint`); Python uses f-strings, never user formats |
| 1.3.11 | 2 | SMTP or IMAP injection | N/A | No mail |
| 1.4.1 | 2 | Memory-safe string and buffer handling | Met | Go and Python are memory-safe; no cgo |
| 1.4.2 | 2 | Prevent integer overflows | Partial | Sizes and counts are bounded at the edge (body limits, schemas); Go integers wrap silently and are not checked everywhere |
| 1.4.3 | 2 | Release memory; no dangling pointers | Met | Garbage-collected languages only |
| 1.5.1 | 1 | XML parsers without external entities | N/A | No XML parsing |
| 1.5.2 | 2 | Safe deserialization of untrusted data | Met | JSON into declared models only; models are ONNX files, never pickles ([ADR 0017](../adr/0017-ml-models.md)) |

## V2 Validation and Business Logic

| ID | L | Topic | Status | Evidence or gap |
|---|---|---|---|---|
| 2.1.1 | 1 | Documented input validation rules | Met | Each tenant API's OpenAPI document defines what the gateway accepts ([ADR 0013](../adr/0013-inventory-without-learning-mode.md)); control plane models refuse unknown fields ([models.py](../../control-plane/app/models.py)) |
| 2.1.2 | 2 | Documented checks of combined data items | Partial | Done for policies (author, approver, versions); not written down as rules |
| 2.1.3 | 2 | Documented business limits, per user and global | Partial | Rate limits and alert budgets are configured per tenant and rule ([ADR 0011](../adr/0011-risk-and-flow-policies.md), [ADR 0010](../adr/0010-detection.md)); no single document of all limits |
| 2.2.1 | 1 | Positive validation of input | Met | Undocumented routes, methods and parameters are refused by the gateway ([routes_test.go](../../gateway/internal/routes/routes_test.go)) |
| 2.2.2 | 1 | Validation at a trusted service layer | Met | Gateway and control plane; the console's checks are convenience only |
| 2.2.3 | 2 | Combinations of data items are reasonable | Partial | Enforced for policies and scans; not reviewed everywhere |
| 2.3.1 | 1 | Business flows in order, without skipped steps | Met | Policies go draft, approved by someone else, published; the author cannot approve ([test_governance.py](../../control-plane/tests/test_governance.py)); flow policies enforce step order in tenant APIs ([ADR 0011](../adr/0011-risk-and-flow-policies.md)) |
| 2.3.2 | 2 | Business limits enforced as documented | Partial | Rate limits and alert budgets enforced; see 2.1.3 for the missing document |
| 2.3.3 | 2 | Transactions: all or nothing | Met | Each request is one database transaction ([db.py](../../control-plane/app/db.py)) |
| 2.3.4 | 2 | Locking for limited resources | N/A | Nothing is booked or limited in quantity |
| 2.4.1 | 2 | Anti-automation against excessive calls | Met | Rate limits shared by all gateways through Redis ([ratelimit_test.go](../../gateway/internal/ratelimit/ratelimit_test.go)); Keycloak locks out repeated failures |

## V3 Web Frontend Security

| ID | L | Topic | Status | Evidence or gap |
|---|---|---|---|---|
| 3.2.1 | 1 | Browsers never render responses in the wrong context | Met | `X-Content-Type-Options: nosniff` and explicit types on every response ([main.py](../../control-plane/app/main.py)); reports served with a sandboxing policy ([reports.py](../../control-plane/app/reports.py)) |
| 3.2.2 | 1 | Text rendered as text, never as HTML | Met | React text rendering; no raw HTML insertion ([hostile.spec.ts](../../e2e/tests/hostile.spec.ts)) |
| 3.3.1 | 1 | Cookies `Secure`, with a `__Host-` or `__Secure-` name | Met | `__Host-aegis` and `__Host-aegis-login`, `Secure`, now that the console is HTTPS ([security.py](../../control-plane/app/security.py)); the lab's login uses those names ([login.py](../../lab/attack_simulator/login.py)) |
| 3.3.2 | 2 | `SameSite` set for each cookie's purpose | Met | `SameSite=Lax`, needed for the login callback ([auth.py](../../control-plane/app/api/auth.py)) |
| 3.3.3 | 2 | `__Host-` prefix unless shared | Partial | As 3.3.1: on HTTPS only |
| 3.3.4 | 2 | `HttpOnly` for cookies scripts need not read | Met | Session and login cookies ([auth.py](../../control-plane/app/api/auth.py)) |
| 3.4.1 | 1 | `Strict-Transport-Security` on all responses | Met | `Strict-Transport-Security: max-age=31536000` from the console ([main.py](../../control-plane/app/main.py), [test_dashboard.py](../../control-plane/tests/test_dashboard.py)) and from Envoy on every answer, refusals included ([envoy.yaml](../../gateway/envoy/envoy.yaml)) |
| 3.4.2 | 1 | CORS origin fixed or allowlisted | Met | No CORS headers at all: the console is served from the API's own origin ([main.py](../../control-plane/app/main.py)) |
| 3.4.3 | 2 | Content Security Policy | Met | Strict policy, no inline scripts ([dashboard.py](../../control-plane/app/dashboard.py)) |
| 3.4.4 | 2 | `X-Content-Type-Options: nosniff` everywhere | Met | [main.py](../../control-plane/app/main.py) |
| 3.4.5 | 2 | Referrer policy | Met | `no-referrer` ([main.py](../../control-plane/app/main.py)) |
| 3.4.6 | 2 | `frame-ancestors` on every response | Partial | In the console's policy ([dashboard.py](../../control-plane/app/dashboard.py)); API responses carry `X-Frame-Options: DENY` instead |
| 3.5.1 | 1 | Cross-origin requests to sensitive functions refused | Met | Every change needs a per-session CSRF token and a matching `Origin` ([security.py](../../control-plane/app/security.py), [test_login.py](../../control-plane/tests/test_login.py)) |
| 3.5.2 | 1 | No sensitive call that skips the CORS preflight | Met | As 3.5.1: the token is required whatever the request looks like |
| 3.5.3 | 1 | Sensitive functions use unsafe methods | Met | Changes are `POST`, `PUT`, `PATCH`, `DELETE`; `GET` never changes state |
| 3.5.4 | 2 | Separate applications on separate hostnames | Met | Console and API on one origin; tenants' APIs on their own hostnames through the gateway |
| 3.5.5 | 2 | `postMessage` origins checked | N/A | Not used |
| 3.7.1 | 2 | Only supported client technologies | Met | React 19 and a current browser target; no plugins |
| 3.7.2 | 2 | Redirects to other domains only from an allowlist | Met | The only redirect off-site is to the configured identity provider ([oidc.py](../../control-plane/app/oidc.py)) |

## V4 API and Web Service

| ID | L | Topic | Status | Evidence or gap |
|---|---|---|---|---|
| 4.1.1 | 1 | `Content-Type` matching the body, with charset | Partial | Correct types everywhere; JSON responses carry no `charset` parameter |
| 4.1.2 | 2 | Only user-facing endpoints redirect HTTP to HTTPS | Met | No endpoint redirects: plain HTTP gets a refusal or nothing on every published port, never a page or a redirect; `dev.py attack` checks every published port ([dev.py](../../scripts/dev.py)) |
| 4.1.3 | 2 | Headers set by intermediaries cannot be overridden by users | Met | Envoy trusts no forwarding hops and strips internal headers ([envoy.yaml](../../gateway/envoy/envoy.yaml)); the gateway overwrites any client-sent copy of its upstream, decision and assertion headers ([extproc.go](../../gateway/internal/proxy/extproc.go)) |
| 4.2.1 | 2 | Consistent HTTP message boundaries (no smuggling) | Partial | Envoy is the only parser facing clients and backends see only what it forwards; no request-smuggling test |
| 4.3.1 | 2 | GraphQL query limits | N/A | No GraphQL |
| 4.3.2 | 2 | GraphQL introspection off | N/A | No GraphQL |
| 4.4.1 | 1 | WebSockets over TLS | N/A | No WebSockets; the live view uses server-sent events |
| 4.4.2 | 2 | WebSocket `Origin` checked | N/A | No WebSockets |
| 4.4.3 | 2 | WebSocket session tokens | N/A | No WebSockets |
| 4.4.4 | 2 | WebSocket tokens from the HTTPS session | N/A | No WebSockets |

## V5 File Handling

| ID | L | Topic | Status | Evidence or gap |
|---|---|---|---|---|
| 5.1.1 | 2 | Documented file types and sizes per upload | Partial | The one upload, an OpenAPI document, has a size limit and accepted formats in code ([openapi_import.py](../../control-plane/app/openapi_import.py)); not written in the docs |
| 5.2.1 | 1 | File size limits | Met | `MAX_BYTES` on OpenAPI imports ([apis.py](../../control-plane/app/api/apis.py)) |
| 5.2.2 | 1 | Extension and content checked | Met | The document must parse as OpenAPI or it is refused ([openapi_import.py](../../control-plane/app/openapi_import.py)) |
| 5.2.3 | 2 | Compressed files checked before unpacking | N/A | Archives are not accepted |
| 5.3.1 | 1 | Uploaded files never executed | Met | Imports are parsed and stored as data, never served as files |
| 5.3.2 | 1 | No user-supplied file names in paths | N/A | No file is stored under a name from a user |
| 5.4.1 | 2 | File names validated; `Content-Disposition` set | Partial | Reports are generated with names of our own; not reviewed for every download |
| 5.4.2 | 2 | File names encoded in headers | Partial | As 5.4.1 |
| 5.4.3 | 2 | Antivirus on untrusted files | N/A | No untrusted files are served |

## V6 Authentication

Operators sign in through Keycloak ([ADR 0007](../adr/0007-operator-login.md), [realm](../../identity/keycloak/aegis-realm.json)). Tenants' users are authenticated by tenants' own issuers; the gateway checks their tokens (V9, V10).

| ID | L | Topic | Status | Evidence or gap |
|---|---|---|---|---|
| 6.1.1 | 1 | Documented defenses against credential attacks | Met | Lockout after 5 failures and second factor ([ADR 0007](../adr/0007-operator-login.md)); gateway rate limits for tenants' traffic |
| 6.1.2 | 2 | Documented list of context-specific words | Met | Listed in [ADR 0024](../adr/0024-operator-passwords-and-sessions.md) |
| 6.1.3 | 2 | All authentication pathways documented | Met | Operators: Keycloak only. Gateways and scanner: shared tokens. Tenants' users: their issuers ([ADR 0007](../adr/0007-operator-login.md)) |
| 6.2.1 | 1 | Passwords of at least 8 characters | Met | At least 14 ([realm](../../identity/keycloak/aegis-realm.json)) |
| 6.2.2 | 1 | Users can change their password | Partial | Through Keycloak's account console; not exercised by a test |
| 6.2.3 | 1 | Change needs the current password | Partial | Keycloak's behaviour; not exercised by a test |
| 6.2.4 | 1 | Checked against the top 3,000 passwords | Met | Shorter than 14 characters, or on the list of leaked ones: refused ([realm](../../identity/keycloak/aegis-realm.json)); tried live by the [attack suite](../../lab/attack_simulator/__main__.py) |
| 6.2.5 | 1 | No composition rules | Met | Length and "not the username or email" only ([realm](../../identity/keycloak/aegis-realm.json)) |
| 6.2.6 | 1 | Password fields masked | Met | Keycloak's login page |
| 6.2.7 | 1 | Paste and password managers allowed | Met | Keycloak's login page; nothing blocks them |
| 6.2.8 | 1 | Password checked exactly as typed | Met | Keycloak |
| 6.2.9 | 2 | Passwords of 64 characters or more allowed | Met | No maximum length configured |
| 6.2.10 | 2 | No periodic password rotation | Met | No expiry policy |
| 6.2.11 | 2 | Context-specific words refused | Met | [realm](../../identity/keycloak/aegis-realm.json); tried live by the [attack suite](../../lab/attack_simulator/__main__.py) |
| 6.2.12 | 2 | Checked against breached passwords | Met | The 17,074 passwords of 14 characters or more among the million most common leaked ones ([ADR 0024](../adr/0024-operator-passwords-and-sessions.md)); tried live by the [attack suite](../../lab/attack_simulator/__main__.py) |
| 6.3.1 | 1 | Credential stuffing and brute force controls | Met | Keycloak brute-force protection ([realm](../../identity/keycloak/aegis-realm.json)) |
| 6.3.2 | 1 | No default accounts | Partial | No default passwords anywhere (all generated by `dev.py env`), and OpenSearch's demo users are gone; but administrator accounts named `admin` or `postgres` exist in Keycloak, Grafana and Postgres |
| 6.3.3 | 2 | Multi-factor authentication required | Met | A TOTP second factor for every operator ([realm](../../identity/keycloak/aegis-realm.json), [login.py](../../lab/attack_simulator/login.py)) |
| 6.3.4 | 2 | No undocumented authentication pathways | Met | The control plane accepts only its own sessions and the two service tokens ([security.py](../../control-plane/app/security.py), [test_login.py](../../control-plane/tests/test_login.py)) |
| 6.4.1 | 1 | Initial passwords and activation codes random and short-lived | Partial | Lab operators get a generated password; there is no activation flow, and the password does not expire |
| 6.4.2 | 1 | No password hints or secret questions | Met | None |
| 6.4.3 | 2 | Password reset that keeps MFA | N/A | No self-service reset; an administrator resets in Keycloak |
| 6.4.4 | 2 | Lost factor: identity proofing as at enrolment | Met | [Written process](processes.md): call back, two checks, a second administrator |
| 6.5.1 | 2 | One-time codes usable once | Met | `otpPolicyCodeReusable: false` ([realm](../../identity/keycloak/aegis-realm.json)) |
| 6.5.2 | 2 | Stored lookup secrets hashed | N/A | No recovery codes |
| 6.5.3 | 2 | Codes and seeds from a CSPRNG | Met | Keycloak; the lab seed comes from Python's `secrets` ([dev.py](../../scripts/dev.py)) |
| 6.5.4 | 2 | At least 20 bits of entropy in codes | Met | 6 digits |
| 6.5.5 | 2 | Defined lifetime for codes | Met | 30-second TOTP period |
| 6.6.1 | 2 | SMS or phone codes only when needed | N/A | None |
| 6.6.2 | 2 | Out-of-band codes bound to their request | N/A | None |
| 6.6.3 | 2 | Out-of-band codes rate limited | N/A | None |
| 6.8.1 | 2 | One identity provider cannot spoof another's users | Met | Each tenant's tokens are accepted only from its own issuers, and identities are issuer plus subject ([ADR 0002](../adr/0002-tenant-isolation.md), [test_isolation.py](../../control-plane/tests/test_isolation.py)) |
| 6.8.2 | 2 | Signatures on assertions always checked | Met | Gateway token checks ([auth.go](../../gateway/internal/auth/auth.go)); the control plane checks ID tokens ([oidc.py](../../control-plane/app/oidc.py)) |
| 6.8.3 | 2 | SAML assertions used once | N/A | No SAML |
| 6.8.4 | 2 | Required authentication strength or recency checked | Met | Sensitive actions need a fresh login ([auth.py](../../control-plane/app/api/auth.py)) |

## V7 Session Management

| ID | L | Topic | Status | Evidence or gap |
|---|---|---|---|---|
| 7.1.1 | 2 | Inactivity and absolute timeouts documented | Met | 30 minutes idle, 8 hours absolute ([ADR 0007](../adr/0007-operator-login.md), [security.py](../../control-plane/app/security.py)) |
| 7.1.2 | 2 | Concurrent sessions defined | Met | Five per person; one more ends the longest idle ([ADR 0024](../adr/0024-operator-passwords-and-sessions.md), [test_login.py](../../control-plane/tests/test_login.py)) |
| 7.1.3 | 2 | Federated session systems documented | Met | [ADR 0007](../adr/0007-operator-login.md) |
| 7.2.1 | 1 | Session tokens verified by the backend | Met | Server-side session table ([security.py](../../control-plane/app/security.py)) |
| 7.2.2 | 1 | Dynamic session tokens, not static keys | Met | Created at each login |
| 7.2.3 | 1 | Reference tokens unique and from a CSPRNG | Met | `secrets` ([security.py](../../control-plane/app/security.py)) |
| 7.2.4 | 1 | New token at each authentication | Met | The login callback replaces the session ([auth.py](../../control-plane/app/api/auth.py)) |
| 7.3.1 | 2 | Inactivity timeout | Met | 30 minutes ([security.py](../../control-plane/app/security.py), [test_login.py](../../control-plane/tests/test_login.py)) |
| 7.3.2 | 2 | Absolute session lifetime | Met | 8 hours ([security.py](../../control-plane/app/security.py)) |
| 7.4.1 | 1 | Ended sessions unusable | Met | Logout deletes the server-side session ([auth.py](../../control-plane/app/api/auth.py)) |
| 7.4.2 | 1 | Disabled accounts lose all sessions | Met | An operator removed here loses access at once, one disabled in Keycloak within 5 minutes ([test_login.py](../../control-plane/tests/test_login.py)); tenants' revoked tokens are refused within a measured time ([testing](../testing.md)) |
| 7.4.3 | 2 | Option to end other sessions after a factor change | Met | *Your account* ends all other sessions and says to do so after a change ([Account.tsx](../../frontend/src/pages/Account.tsx), [test_login.py](../../control-plane/tests/test_login.py)); the change itself happens in Keycloak |
| 7.4.4 | 2 | Visible logout | Met | In the console's header ([Shell.tsx](../../frontend/src/components/Shell.tsx)) |
| 7.4.5 | 2 | Administrators can end users' sessions | Met | *Log out everywhere* for a member of the tenant, and for anyone by the platform administrator ([members.py](../../control-plane/app/api/members.py), [test_login.py](../../control-plane/tests/test_login.py)) |
| 7.5.1 | 2 | Reauthentication before changing authentication attributes | Partial | Those attributes live in Keycloak, which asks for the password; not tested |
| 7.5.2 | 2 | Users can see and end their sessions | Met | Listed and ended on *Your account*; ending needs a password and code from the last 10 minutes ([test_login.py](../../control-plane/tests/test_login.py)) |
| 7.6.1 | 2 | Relying party and provider sessions behave as documented | Partial | Documented; not tested end to end |
| 7.6.2 | 2 | Sessions only by an explicit user action | Met | A session starts only from the login callback with matching state ([oidc.py](../../control-plane/app/oidc.py)) |

## V8 Authorization

| ID | L | Topic | Status | Evidence or gap |
|---|---|---|---|---|
| 8.1.1 | 1 | Function and data access rules documented | Met | [ADR 0002](../adr/0002-tenant-isolation.md), [ADR 0008](../adr/0008-authorization-depth.md), [threat model](threat-model.md) |
| 8.1.2 | 2 | Field-level rules documented | Partial | Field rules for tenants' APIs exist ([ADR 0008](../adr/0008-authorization-depth.md)); the control plane's own responses are not described field by field |
| 8.2.1 | 1 | Function-level access needs explicit permission | Met | Role checks on every route ([test_authorization.py](../../control-plane/tests/test_authorization.py), [roles.spec.ts](../../e2e/tests/roles.spec.ts)) |
| 8.2.2 | 1 | Data-level access needs explicit permission (IDOR, BOLA) | Met | Object ownership checks in the gateway ([owners_test.go](../../gateway/internal/owners/owners_test.go)), the attack suite's matrix ([testing](../testing.md)) |
| 8.2.3 | 2 | Field-level access (BOPLA) | Partial | Enforced for tenants' APIs where policies name fields ([ADR 0008](../adr/0008-authorization-depth.md)); not for every control plane response |
| 8.3.1 | 1 | Authorization at a trusted layer | Met | Gateway and control plane; never the client, never the asynchronous pipeline ([ADR 0001](../adr/0001-envoy-ext-proc.md)) |
| 8.4.1 | 2 | Cross-tenant controls | Met | Row-level security forced in Postgres, tenant-keyed caches, tested at API, SQL and cache levels ([test_isolation.py](../../control-plane/tests/test_isolation.py)) |

## V9 Self-contained Tokens

| ID | L | Topic | Status | Evidence or gap |
|---|---|---|---|---|
| 9.1.1 | 1 | Signature or MAC checked before use | Met | [auth.go](../../gateway/internal/auth/auth.go) |
| 9.1.2 | 1 | Only allowlisted algorithms | Met | RS256, PS256, ES256, EdDSA ([auth.go](../../gateway/internal/auth/auth.go)) |
| 9.1.3 | 1 | Keys only from the issuer's configured source | Met | Key sets from each tenant's registered issuer; token headers cannot name keys elsewhere ([auth.go](../../gateway/internal/auth/auth.go)) |
| 9.2.1 | 1 | Validity period enforced | Met | Expiry and not-before, 30 s leeway ([auth.go](../../gateway/internal/auth/auth.go)) |
| 9.2.2 | 2 | Token type and purpose checked | Met | Access tokens only (`typ`) ([auth.go](../../gateway/internal/auth/auth.go)) |
| 9.2.3 | 2 | Audience checked | Met | A signed token for another audience is refused ([auth.go](../../gateway/internal/auth/auth.go); attack scenario in [scenarios.yaml](../../lab/attack_simulator/scenarios.yaml)) |
| 9.2.4 | 2 | Audience-restricted tokens when one key serves many audiences | Partial | The lab's issuer sets an audience per API; tenants' own issuers are their responsibility, but the gateway refuses tokens without the right audience |

## V10 OAuth and OIDC

| ID | L | Topic | Status | Evidence or gap |
|---|---|---|---|---|
| 10.1.1 | 2 | Tokens only to components that need them | Met | Backend for frontend: the browser holds a session cookie, never a token ([ADR 0007](../adr/0007-operator-login.md)) |
| 10.1.2 | 2 | Only values from a flow this client started | Met | State, nonce and PKCE verifier sealed in a cookie ([oidc.py](../../control-plane/app/oidc.py)) |
| 10.2.1 | 2 | CSRF protection in the code flow | Met | State and PKCE ([oidc.py](../../control-plane/app/oidc.py)) |
| 10.2.2 | 2 | Defense against mix-up attacks | N/A | One authorization server |
| 10.3.1 | 2 | Resource server checks audience | Met | See 9.2.3 |
| 10.3.2 | 2 | Decisions from delegated claims | Met | Policies match on roles and bind path parameters to claims ([engine_test.go](../../gateway/internal/engine/engine_test.go)) |
| 10.3.3 | 2 | Users identified by issuer and subject | Met | [ADR 0002](../adr/0002-tenant-isolation.md) |
| 10.3.4 | 2 | Required authentication strength in tokens checked | N/A | No tenant function requires a particular strength |
| 10.4.1 | 1 | Redirect URIs matched exactly | Met | One exact URI ([realm](../../identity/keycloak/aegis-realm.json)) |
| 10.4.2 | 1 | Authorization codes used once | Met | Keycloak |
| 10.4.3 | 1 | Short-lived codes | Met | Keycloak's default, under 10 minutes |
| 10.4.4 | 1 | Only the grants a client needs | Met | Code flow only; implicit and password grants off ([realm](../../identity/keycloak/aegis-realm.json)) |
| 10.4.5 | 1 | Refresh token replay mitigated | Met | Rotation with no reuse (`revokeRefreshToken`, `refreshTokenMaxReuse: 0`); the client is confidential ([realm](../../identity/keycloak/aegis-realm.json)) |
| 10.4.6 | 2 | PKCE required | Met | S256 ([realm](../../identity/keycloak/aegis-realm.json)) |
| 10.4.7 | 2 | Unauthenticated dynamic registration controlled | Partial | Keycloak's default registration policies; not reviewed |
| 10.4.8 | 2 | Refresh tokens expire absolutely | Met | 8-hour maximum session ([realm](../../identity/keycloak/aegis-realm.json)) |
| 10.4.9 | 2 | Tokens revocable by users | Met | Keycloak's consoles |
| 10.4.10 | 2 | Confidential clients authenticated | Met | Client secret ([oidc.py](../../control-plane/app/oidc.py)) |
| 10.4.11 | 2 | Only required scopes assigned | Partial | Keycloak's default client scopes are left in place |
| 10.5.1 | 2 | ID token replay mitigated (nonce) | Met | [oidc.py](../../control-plane/app/oidc.py) |
| 10.5.2 | 2 | Users identified by `sub` | Met | [oidc.py](../../control-plane/app/oidc.py) |
| 10.5.3 | 2 | Authorization server metadata checked | Met | The issuer is configured, not discovered from tokens ([config.py](../../control-plane/app/config.py)) |
| 10.5.4 | 2 | ID token audience checked | Met | [oidc.py](../../control-plane/app/oidc.py) |
| 10.5.5 | 2 | Back-channel logout protected | N/A | Not used |
| 10.6.1 | 2 | Provider allows only safe response modes | Partial | Keycloak's defaults; the client uses `code` only |
| 10.6.2 | 2 | Forced logout mitigated | Met | Keycloak asks for confirmation without an ID token hint |
| 10.7.1 | 2 | Consent for each authorization request | N/A | The console is the provider's own first-party client |
| 10.7.2 | 2 | Clear consent information | N/A | As 10.7.1 |
| 10.7.3 | 2 | Consents reviewable and revocable | N/A | As 10.7.1 |

## V11 Cryptography

| ID | L | Topic | Status | Evidence or gap |
|---|---|---|---|---|
| 11.1.1 | 2 | Documented key management policy and lifecycle | Partial | Keys and rotation listed in the inventory above; no policy following a standard such as NIST SP 800-57 |
| 11.1.2 | 2 | Cryptographic inventory | Met | [Inventory above](#cryptographic-inventory-1112) |
| 11.2.1 | 2 | Industry-validated implementations | Met | Go's crypto packages, Python `cryptography`, the JDK, restic, Keycloak |
| 11.2.2 | 2 | Crypto agility | Partial | Algorithms are lists in one place each (tokens, TLS) but changing them needs a release |
| 11.2.3 | 2 | At least 128 bits of security | Met | Ed25519, P-256, AES-256, SHA-256 |
| 11.3.1 | 1 | No ECB or weak padding | Met | None used |
| 11.3.2 | 1 | Only approved ciphers and modes | Met | TLS with the runtime defaults; restic's AES-256-CTR with Poly1305-AES |
| 11.3.3 | 2 | Encrypted data authenticated | Met | TLS; restic authenticates every blob; sealed cookies carry an HMAC |
| 11.4.1 | 1 | Only approved hash functions | Partial | SHA-256 throughout; TOTP uses HMAC-SHA1 for compatibility with authenticator apps |
| 11.4.2 | 2 | Passwords stored with a password hashing function | Met | Keycloak; bcrypt for search and off-site logins |
| 11.4.3 | 2 | Collision-resistant hashes for integrity | Met | SHA-256 hash chains, SHA-256 image digests |
| 11.4.4 | 2 | Key derivation from passwords with stretching | Met | restic derives its key with scrypt |
| 11.5.1 | 2 | CSPRNG for unguessable values | Met | Python `secrets`, Go `crypto/rand` |
| 11.6.1 | 2 | Approved public-key algorithms | Met | Ed25519, ECDSA P-256, RSA from tenants' issuers |

## V12 Secure Communication

| ID | L | Topic | Status | Evidence or gap |
|---|---|---|---|---|
| 12.1.1 | 1 | Only TLS 1.2 and 1.3 | Met | TLS 1.2 or 1.3 on every server and client ([labtls.go](../../gateway/internal/labtls/labtls.go), [envoy.yaml](../../gateway/envoy/envoy.yaml), [compose.yaml](../../compose.yaml)); TLS 1.1 refused by Postgres, Redis and Kafka ([labtls_test.go](../../gateway/internal/labtls/labtls_test.go)) and by every published port (`dev.py attack` checks every published port ([dev.py](../../scripts/dev.py))); the off-site store takes 1.3 only |
| 12.1.2 | 2 | Recommended cipher suites | Partial | Runtime defaults (Go, OpenSSL, JDK, BoringSSL in Envoy), all with forward secrecy for TLS 1.3; not pinned or tested per suite |
| 12.1.3 | 2 | mTLS client certificates checked | N/A | No mTLS |
| 12.2.1 | 1 | TLS for all external-facing HTTP | Met | Envoy, the console, Keycloak, Prometheus, Alertmanager and Grafana serve HTTPS only ([ADR 0023](../adr/0023-tls-everywhere.md)); `dev.py attack` checks every published port ([dev.py](../../scripts/dev.py)); the browser tests reach the console and Keycloak over HTTPS, accepting exactly their two certificates ([playwright.config.ts](../../e2e/playwright.config.ts)) |
| 12.2.2 | 1 | Publicly trusted certificates | Gap | The lab's edge certificates come from its own authority, since 127.0.0.1 has no public name; a deployment replaces the three (Envoy, console, Keycloak) with publicly trusted ones ([ADR 0023](../adr/0023-tls-everywhere.md)) |
| 12.3.1 | 2 | Encryption for all inbound and outbound connections | Partial | TLS on every connection of the platform, to the tenants' backends and to their issuers; plaintext, other authorities and other names refused ([labtls_test.go](../../gateway/internal/labtls/labtls_test.go), [routes_test.go](../../gateway/internal/routes/routes_test.go), [keys_test.go](../../gateway/internal/auth/keys_test.go), [ADR 0023](../adr/0023-tls-everywhere.md)). Still plain HTTP: the call a scanned backend makes to the scanner, which carries a random word only |
| 12.3.2 | 2 | TLS clients validate certificates | Met | Clients trust only the lab authority and check names: Go (`labtls`, no pgx fallback), the control plane ([tls.py](../../control-plane/app/tls.py)), libpq and JDBC with `verify-full`, Envoy matching `gateway`, Prometheus and Grafana; a certificate from another authority is refused ([labtls_test.go](../../gateway/internal/labtls/labtls_test.go)) |
| 12.3.3 | 2 | TLS between internal HTTP services | Met | Every internal HTTP service, ZAP's API included; Keycloak's health port listens inside its container only ([compose.yaml](../../compose.yaml)) |
| 12.3.4 | 2 | Trusted certificates internally | Met | Every internal certificate is issued by the lab authority, from `dev.py env` ([dev.py](../../scripts/dev.py)); the databases' also name the operator's services |

## V13 Configuration

| ID | L | Topic | Status | Evidence or gap |
|---|---|---|---|---|
| 13.1.1 | 2 | All communication needs documented | Met | [Architecture](../architecture.md); every network and who is on it in [compose.yaml](../../compose.yaml); network policies in the chart ([networkpolicy.yaml](../../deploy/helm/aegis/templates/networkpolicy.yaml)) |
| 13.2.1 | 2 | Backend communication authenticated | Partial | Postgres roles, Kafka SASL, Redis password, search users, off-site login, service tokens; metrics endpoints answer anyone on their isolated networks |
| 13.2.2 | 2 | Least privilege for service accounts | Met | A database role per service under row-level security, Kafka ACLs per client, search roles per client ([roles.yml](../../search/security/roles.yml)), an append-only off-site login |
| 13.2.3 | 2 | No default credentials between services | Met | All generated by `dev.py env` |
| 13.2.4 | 2 | Allowlist of external systems | Met | Egress through an allowlisting proxy only ([ADR 0012](../adr/0012-outbound-control-and-firewall.md)) |
| 13.2.5 | 2 | Server allowlist for outbound requests | Met | As 13.2.4; internal networks have no route out |
| 13.3.1 | 2 | Secrets manager | Met | OpenBao creates versions of, stores, limits, records and destroys them ([ADR 0025](../adr/0025-secrets-vault.md)); proven on the running vault by `dev.py vault-check` ([vault.py](../../scripts/vault.py)). In the cluster they are also Kubernetes Secrets |
| 13.3.2 | 2 | Least privilege for secrets | Partial | Each container receives only its own; the authority's key is apart from the deploying role. That role reads all others: services have no vault logins of their own |
| 13.4.1 | 1 | No source control metadata deployed | Met | Images are built from `.dockerignore`d contexts; nothing serves the repository |
| 13.4.2 | 2 | Debug modes off | Met | No debug flags in any service |
| 13.4.3 | 2 | No directory listings | Met | The console serves named files only ([dashboard.py](../../control-plane/app/dashboard.py)) |
| 13.4.4 | 2 | No HTTP `TRACE` | Met | Methods not in a route's OpenAPI document are refused by the gateway ([routes_test.go](../../gateway/internal/routes/routes_test.go)); the control plane answers 405 |
| 13.4.5 | 2 | Internal documentation and monitoring not exposed | Partial | Prometheus, Alertmanager and Grafana listen on 127.0.0.1 only; the control plane's `/docs` is open in the lab |

## V14 Data Protection

| ID | L | Topic | Status | Evidence or gap |
|---|---|---|---|---|
| 14.1.1 | 2 | Sensitive data identified and classified | Partial | Assets in the [threat model](threat-model.md); sensitive fields in tenants' traffic classified ([sensitive.py](../../control-plane/app/sensitive.py)); no full classification of the platform's own data |
| 14.1.2 | 2 | Protection requirements per level | Partial | As 14.1.1 |
| 14.2.1 | 1 | No sensitive data in URLs | Met | Keys and tokens in headers; the one exception is the OIDC code, single-use by design |
| 14.2.2 | 2 | Sensitive data not cached by servers | Met | `Cache-Control: no-store` by default ([main.py](../../control-plane/app/main.py)) |
| 14.2.3 | 2 | No sensitive data to third parties | Met | No third-party scripts; the content policy allows only the console's own origin ([dashboard.py](../../control-plane/app/dashboard.py)) |
| 14.2.4 | 2 | Controls applied per the data's protection level | Partial | Retention (30 days in search), encryption of backups, masking in events; not tied to a written classification |
| 14.3.1 | 1 | Authenticated data cleared from the browser at logout | Partial | The session cookie is removed; no `Clear-Site-Data` header |
| 14.3.2 | 2 | Anti-caching headers | Met | `no-store` ([main.py](../../control-plane/app/main.py)) |
| 14.3.3 | 2 | No sensitive data in browser storage | Met | Local storage holds the colour theme only ([Shell.tsx](../../frontend/src/components/Shell.tsx)) |

## V15 Secure Coding and Architecture

| ID | L | Topic | Status | Evidence or gap |
|---|---|---|---|---|
| 15.1.1 | 1 | Documented remediation time frames | Met | [Written time frames](processes.md) |
| 15.1.2 | 2 | Software bill of materials | Met | An SPDX SBOM per image, attached as a signed attestation ([deployment](../deployment.md)) |
| 15.1.3 | 2 | Resource-heavy functions documented | Partial | Scans, search and load limits in their ADRs ([ADR 0014](../adr/0014-scanner.md), [ADR 0020](../adr/0020-search-and-incidents.md)); no single list |
| 15.2.1 | 1 | Components within remediation time frames | Partial | No fixable critical vulnerabilities in any image or lock file (`dev.py deps`); see 15.1.1 |
| 15.2.2 | 2 | Defenses against resource exhaustion | Met | CPU and memory limits per container, bounded queues, scan and search limits, rate limits ([compose.yaml](../../compose.yaml)) |
| 15.2.3 | 2 | No extraneous functionality in production | Partial | Lab services are in separate Compose profiles and chart values; the control plane's `/docs` stays on |
| 15.3.1 | 1 | Only the required fields returned | Partial | Responses are built from named columns; not reviewed endpoint by endpoint |
| 15.3.2 | 2 | Backend calls do not follow redirects | Met | The scanner sets `follow_redirects=False` ([scanner](../../scanner/scanner/__main__.py)); httpx and Go clients are configured not to follow by default |
| 15.3.3 | 2 | Mass assignment prevented | Met | Request models refuse unknown fields (`extra="forbid"`, [models.py](../../control-plane/app/models.py)) |
| 15.3.4 | 2 | Original client IP from trusted fields only | Met | Envoy's own view of the peer; client-supplied forwarding headers are not trusted ([envoy.yaml](../../gateway/envoy/envoy.yaml)) |
| 15.3.5 | 2 | Strict types and comparisons | Met | Go's static types; Pydantic models; TypeScript in the console |
| 15.3.6 | 2 | No prototype pollution | Partial | No merging of untrusted objects in the console's code; not reviewed with a tool |
| 15.3.7 | 2 | HTTP parameter pollution | Partial | The gateway validates parameters against the API's document; repeated parameters are not specifically tested |

## V16 Security Logging and Error Handling

| ID | L | Topic | Status | Evidence or gap |
|---|---|---|---|---|
| 16.1.1 | 2 | Inventory of logging | Partial | Security events have a schema ([security-event.v1.json](../../schemas/security-event.v1.json)) and a path ([ADR 0009](../adr/0009-event-pipeline.md)); container logs are not inventoried |
| 16.2.1 | 2 | When, where, who, what in each entry | Met | [security-event.v1.json](../../schemas/security-event.v1.json) |
| 16.2.2 | 2 | Synchronized clocks; UTC timestamps | Met | UTC everywhere; clock drift alerts at 2 s ([operations](../operations.md)) |
| 16.2.3 | 2 | Logs only where documented | Partial | Events to Kafka, Postgres and search as documented; container logs go wherever the runtime sends them |
| 16.2.4 | 2 | Common, correlatable format | Met | JSON events with a request ID from request to alert |
| 16.2.5 | 2 | Sensitive data logged per its protection level | Met | No tokens, keys or passwords in events; user agents hashed ([events.go](../../gateway/internal/events/events.go)) |
| 16.3.1 | 2 | All authentication attempts logged | Met | Keycloak records logins and failures (events on, [realm](../../identity/keycloak/aegis-realm.json)); the gateway records refused tokens as events |
| 16.3.2 | 2 | Failed authorization logged | Met | Every refusal is an event ([events_test.go](../../gateway/internal/events/events_test.go)); search records refused access in its audit log ([opensearch.yml](../../search/opensearch.yml)) |
| 16.3.3 | 2 | Security events and bypass attempts logged | Met | Firewall, validation, rate limit and flow refusals are events ([firewall_test.go](../../gateway/internal/firewall/firewall_test.go)) |
| 16.3.4 | 2 | Unexpected errors and control failures logged | Partial | Gateway and pipeline failures are counted and alerted ([runbooks](../runbooks.md)); TLS failures to backends are not specifically recorded |
| 16.4.1 | 2 | Log injection prevented | Met | Structured JSON logging only |
| 16.4.2 | 2 | Logs protected from change | Met | Audit entries and incidents are hash-chained, checked after every restore ([restore.py](../../lab/attack_simulator/restore.py)) |
| 16.4.3 | 2 | Logs sent to a separate system | Partial | Encrypted database backups, including events, go to the off-site store ([backup and recovery](../backup-recovery.md)); live analysis runs on the same machine |
| 16.5.1 | 2 | Generic error messages | Met | Backend failures are replaced, never passed on ([extproc.go](../../gateway/internal/proxy/extproc.go)); the control plane answers dependency failures with 503 ([main.py](../../control-plane/app/main.py)) |
| 16.5.2 | 2 | Secure operation when dependencies fail | Met | Redis, Kafka, the detector, the control plane, a backend and the gateway stopped in every `e2e` ([testing](../testing.md)) |
| 16.5.3 | 2 | Fail securely, never open | Met | No answer from the gateway means a refusal ([ADR 0001](../adr/0001-envoy-ext-proc.md)) |

## V17 WebRTC

| ID | L | Topic | Status | Evidence or gap |
|---|---|---|---|---|
| 17.1.1 | 2 | TURN relays only to public addresses | N/A | No WebRTC |
| 17.2.1 | 2 | DTLS key managed per policy | N/A | No WebRTC |
| 17.2.2 | 2 | Approved DTLS cipher suites | N/A | No WebRTC |
| 17.2.3 | 2 | SRTP authentication checked | N/A | No WebRTC |
| 17.2.4 | 2 | Malformed SRTP packets survived | N/A | No WebRTC |
| 17.3.1 | 2 | Signaling survives floods | N/A | No WebRTC |
| 17.3.2 | 2 | Signaling survives malformed messages | N/A | No WebRTC |
