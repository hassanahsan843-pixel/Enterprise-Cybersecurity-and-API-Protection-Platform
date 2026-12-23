# Threat model

Scope: the platform itself. First version, G0. Reviewed at every generation gate.

Status: **Proven** has a test. **Planned (Gn)** is designed but not built.

## Assets

Protected backend data, tenant policies, signing keys, API keys, audit history, event data, and the availability of customer APIs.

## Attackers

Anonymous internet client; authenticated customer; malicious or careless tenant administrator; compromised backend; compromised dependency or build step.

## Threats

| ID | Type | Threat | Control | Status |
|---|---|---|---|---|
| T01 | Elevation | Request reaches the backend before the verdict | Buffered mode | Proven |
| T02 | Elevation | Gateway outage opens access | Fail closed | Proven |
| T03 | Denial | Oversized body holds a connection open | Size check at headers, request timeout | Proven |
| T04 | Tampering | Parser mismatch or request smuggling | Envoy rejects ambiguous framing, encoded slashes and underscore headers | Proven for listed cases; our path and JSON parsers are fuzzed |
| T05 | Elevation | Backend contacted directly | Network isolation, mTLS, signed assertion | Isolation proven from the edge; signed assertion proven with the secured bank. No client certificate: the assertion names the caller, the request and the backend, which a certificate would not |
| T06 | Spoofing | Forged internal headers or client IP | Overwrite internal headers, take the address from the connection | Proven |
| T07 | Disclosure | Tenant context leaks through pooled connections | Transaction-local setting, forced RLS | Proven |
| T08 | Disclosure | RLS bypass through partitions or views | No partition grants, invoker views | Proven |
| T09 | Spoofing | Stolen or revoked token reused | Short lifetime, revocation list in the signed bundle | Proven |
| T10 | Elevation | BOLA across customers | Three object modes, plus backend checks | Proven: token claim, ownership lookup and reply check |
| T11 | Tampering | Forged or replayed old policy bundle | Signature, increasing number, signed freshness | Proven |
| T12 | Elevation | Administrator approves their own policy | Two-person rule in the database | Proven, including login with a second factor; that two accounts are two people is checked by the platform administrator |
| T13 | Repudiation | Audit history altered | Append-only, hash chain, external copy | Chain proven; every minute the database goes to an append-only store with its own login, and the restore drill verifies the chains from that copy alone |
| T14 | Disclosure | SSRF through upstreams, OpenAPI `$ref`, scanner, webhooks | Address checks after DNS, allowlists | Proven for upstreams, including DNS changes, and for `$ref`; request schemas refuse unlisted webhook targets; outbound connections refused unless listed; the scanner connects only to checked addresses |
| T15 | Tampering | Stored XSS or spreadsheet formulas in event data | Escaping, CSP, safe exports | Scripts proven harmless in a browser ([hostile.spec.ts](../../e2e/tests/hostile.spec.ts)); there is no spreadsheet export |
| T16 | Denial | Attacker locks out a victim using failures in their name | Risk attaches to source; step-up for accounts | Proven: failures count against their address, not the name they use (T31) |
| T17 | Tampering | Baseline poisoning | Slow updates, absolute limits, peers | Proven with simulated time |
| T18 | Denial | Regex or schema complexity attack | Linear-time regex, size, depth and value limits, no YAML aliases | In place; limits tested |
| T19 | Disclosure | Secrets in events or logs | Never record headers, bodies or query strings | In place; query removal tested |
| T20 | Disclosure | Secrets committed to a public repository | Pre-commit and CI scanning | Proven |
| T21 | Tampering | Compromised dependency, image or CI action | Pinning, scanning, minimal permissions | Partly in place; signing G7 |
| T22 | Elevation | Prompt injection into the Copilot | Read-only, tenant-scoped, no actions | Not applicable: the Copilot was not built |
| T23 | Elevation | Scanner aimed at third parties | Ownership proof, network allowlist | Proven: only registered backends, proof from the owner, checked addresses ([scan.py](../../lab/attack_simulator/scan.py), [ADR 0014](../adr/0014-scanner.md)) |
| T24 | Denial | One event that cannot be stored blocks all later events | Split the batch and move that event to a dead letter topic | Proven |
| T25 | Elevation | A broken policy freezes credential revocations | Identities update even when policies do not compile | Proven |
| T26 | Disclosure | A tenant registers another tenant's backend | Backends belong to one tenant, by foreign key | Proven |
| T27 | Disclosure | A reused address sends requests to the wrong backend | Addresses refreshed within seconds; assertion names the backend | Proven: Envoy and the scanner send nothing to a backend whose certificate is for another name ([routes_test.go](../../gateway/internal/routes/routes_test.go), and live in the attack suite) |
| T28 | Disclosure | Replies expose internal fields | Fields removed or masked; unreadable replies refused | Proven |
| T29 | Tampering | Someone on the internal network forges or reads events | Separate network, one password and minimal rights per client, SASL only inside TLS | Proven: rights per client, and plaintext, TLS 1.1 and other authorities refused ([labtls_test.go](../../gateway/internal/labtls/labtls_test.go)) |
| T30 | Repudiation | An attacker causes an outage to hide events | Events about blocked requests go to disk, with a size limit; losses are counted | Proven for Kafka and processor outages |
| T31 | Denial | An attacker gets a customer locked out by failing in their name | Failed credentials count against the address only | Proven |
| T32 | Denial | A botnet buries real alerts under thousands of others | Repeats joined; at most 200 new alerts per rule, tenant and hour | Proven |
| T33 | Repudiation | An administrator silences detection | Second login check, audit entry, suppressions end after 30 days at most | In place; one person can still switch a rule off |
| T34 | Denial | A crafted event stops detection for everyone | Unreadable events skipped | Proven |
| T35 | Spoofing | A stolen token is used after the attack was noticed | New, strong login required; older logins do not count | Proven; a thief with the second factor passes |
| T36 | Elevation | A low risk score or a new login opens something forbidden | Risk runs after authorization and can only refuse | Proven |
| T37 | Denial | Customers are refused because of others at their address | The address's risk is not used for callers who are logged in | Proven |
| T38 | Tampering | Valid requests are combined to empty an account | Totals, recipients and steps counted atomically across gateways | Proven; counters are lost when Redis restarts |
| T39 | Disclosure | A backend that was taken over sends data to an attacker | No route out except to listed names; alert after three attempts | Proven for other servers; not for misuse of a listed one |
| T40 | Elevation | A listed name is pointed at an internal address | Address checked after the lookup, then pinned | Proven |
| T41 | Tampering | The backend forges the proxy's decision | Decision travels as metadata, outside the request | Proven |
| T42 | Disclosure | Discovery opens forgotten endpoints to clients | Clients always get 404; only the scanner asks | Proven |
| T43 | Elevation | A backend takes over the scanner | No database, Redis, Kafka or gateway access; token for its own work only | Network proven; it can still report wrong results |
| T44 | Disclosure | The scanner is sent to an internal address | Address checked after the lookup, then pinned; our own hosts refused | Proven |
| T45 | Denial | Invented paths fill the inventory | At most 500 per API; identifiers merged; odd paths ignored | Proven |
| T46 | Elevation | The scanner is used to attack someone else's system | Registered by the platform, permitted by the tenant, token shown by the backend before every scan | Proven |
| T47 | Denial | A scan overloads or damages a backend | Budget, pace, emergency stop, no changes without permission, none in production, never `DELETE` | Proven; permitted changes such as payments are real |
| T48 | Disclosure | Test logins are stolen from the database | Encrypted, deleted when the scan ends | Proven |
| T49 | Tampering | A hostile backend puts text into reports | Only test names, status codes and field names in strict formats are accepted | Proven |
| T50 | Repudiation | An attacker hides by posing as the scanner | Scan traffic has no privileges and raises alerts like any other | By design |
| T51 | Elevation | ZAP sends attacks to systems or methods outside the scan | ZAP reaches only the scanner's forwarder, which applies proof, budget, methods and stop | Proven |
| T52 | Disclosure | ZAP keeps one tenant's replies or logins for another | It never sees logins; its session is replaced before and after each scan, in memory only | Proven by test; ZAP itself is trusted for this |
| T53 | Tampering | A backend puts text into reports through ZAP's alerts | Only plugin number, plain title, risk, CWE, method and path are taken; reports escape everything and run no scripts | Proven |
| T54 | Repudiation | A risk is accepted quietly, or for ever | Reason required, at most a year, audited, ends by itself, still counted in the score | Proven |
| T55 | Tampering | A client puts text into training data, or poisons it | Events carry counts, codes and a hash of the User-Agent, never its text; training data is generated, never taken from live traffic | Proven for G5a; live data is not used for training |
| T56 | Spoofing | Live features differ from those a model was trained on, so it fails silently | One Go package computes both | By design; live use follows in G5c |
| T57 | Tampering | A model file is swapped, or runs code when it is loaded | Models leave training only as ONNX, which is data, never as pickle; each is identified by its SHA-256 in the registry and checked against the model it came from | Proven for G5b; loading by hash follows in G5c |
| T58 | Elevation of privilege | A model's score lets a request through, or a model is used before anyone has checked it | Shadow first; activation by a second person, enforced by the API and the database; one active model; its signal adds at most 10 points and only to refuse; authorization never reads a score | Proven |
| T59 | Tampering | A model's bytes are swapped in the registry or stored under another file's hash | A database constraint compares the stored bytes with the hash; the worker checks again on every load and refuses a mismatch; a registered model cannot be edited | Proven |
| T60 | Denial of service | The scoring worker fails, is slow or is compromised | It reaches only Kafka and the database, on internal networks; enforcement runs the whole attack suite with it stopped | Proven |
| T61 | Tampering | Text an attacker controls (a path, a name, rule evidence) runs as script in an analyst's dashboard | React writes values as text; no raw HTML anywhere; a page policy that allows only the dashboard's own scripts; tests render hostile strings and check nothing runs | Proven (unit); browser test in G6d |
| T62 | Information disclosure | The dashboard shows a page or data a role may not have | The navigation hides pages, but every request is authorised by the control plane; the route matrix covers the new routes for every role | Proven |
| T63 | Denial of service | Many people watching live traffic load the database the pipeline writes to | One snapshot a second per tenant, shared by every viewer; three streams per session; streams end with the login | Proven |
| T64 | Information disclosure | A search returns another tenant's events, or a user's text widens the query | Only the control plane reaches OpenSearch; every query is built in one module with the caller's tenant as its first filter and refused otherwise; free text is matched as words | Proven |
| T65 | Information disclosure | Something other than the control plane reads OpenSearch, or a client does more than it should | Internal network with only the indexer and the control plane; security plugin on with TLS from the lab authority, no anonymous access, a least-privilege user per client, refused access audited (G7f) | Proven: anonymous, wrong password, untrusted certificate, plain HTTP and out-of-scope access are refused in tests ([search_test.go](../../gateway/internal/search/search_test.go)) |
| T66 | Repudiation | Evidence in an incident is edited or removed afterwards | Triggers chain every entry to the one before and refuse updates and deletes; no grant allows them; the chain can be checked at any time | Proven |
| T67 | Elevation of privilege | One person, or one stolen session, blocks customers or revokes access through a response | A second administrator with a recent login must approve; the database refuses a decision by the proposer; blocks are limited to a /24 and 7 days and can be ended early | Proven |
| T68 | Information disclosure | A platform administrator reads tenant traffic through the platform pages, or an analyst reaches administration through the dashboard | Each page is listed only for roles that may read its routes, and the server refuses the routes anyway; system health reports counts and bundle numbers, never tenant events; an API key's secret is shown once and only its hash is kept | Proven |
| T69 | Information disclosure, tampering | The attack graph joins another tenant's requests into an incident, grows until the page or database stalls, or renders attacker-controlled labels as markup | Built inside the caller's tenant transaction under row-level security; one time-bounded query, at most 300 groups and 60 nodes; labels are text nodes and SVG titles; tested with a same-named identity in another tenant and with hostile labels, in unit tests and in a real browser | Proven |
| T70 | Denial of service, repudiation | A flood of findings, or one slow backend, hides other attacks or stalls everyone: a rule's hourly alert budget is used up so later alerts of that rule are withheld; Envoy hands a slow backend ever more connections | Withheld alerts are counted in `aegis_alerts_withheld_total` and every event is still stored and searchable; at most 64 connections per backend with a bounded queue that fails fast; the load suite checks that no attack is allowed and no answer is wrong under eight kinds of traffic | Partial: a withheld alert is not raised later; `AegisAlertsWithheld` tells operators which rule hit its limit (G7e) |
| T71 | Denial of service, spoofing | A deploy, a drifting clock or a full disk quietly weakens enforcement: requests fail while a gateway is replaced, token lifetimes are judged on a wrong clock, events about refusals are lost | Envoy health checks and a drain before stopping, shown with no failed request under load; clock offsets of every gateway and the database on the health page with a 2 s warning (tokens have 30 s leeway); a bounded event directory for important events only, its fill level on the health page, losses counted by kind; decisions never wait for the disk | Partial: warnings appear on the page, and `AegisClockDrift`, `AegisSpoolFilling` and `AegisSpoolFull` alert (G7e); the lab's alert receivers reach no pager |
| T72 | Tampering, denial of service | A database disk is lost or altered, or a restore brings back changed records without anyone noticing | Continuous WAL archive and verified base backups; the restore drill compares evidence chain heads written before the loss and verifies every tenant's audit chain; data lost and recovery time measured in every `e2e` | Partial: an encrypted, append-only copy goes off the machine every minute and the drill restores from it alone (G7f); the off-site store stands on the same laptop for lack of a second machine; Keycloak's database is copied and restored the same way, with its own login and key |
| T73 | Tampering, elevation of privilege | A changed or unknown image is deployed (a tag moved, a registry poisoned, a mistake), or a compromised pod reaches services it has no business with | Images built once, scanned from their SBOM, signed with an attested SBOM and verified before every release; admission refuses any pod in the namespace whose images are not digests from the staging registry; restricted Pod Security; default-deny network policies generated from Compose's networks; a bad release never becomes ready and is rolled back by digest (`dev.py kube-rollback`) | Partial: signatures are checked by the deployment script, not by the cluster; the signing key is a file on the developer's machine ([deployment](../deployment.md)) |
| T74 | Repudiation, denial of service | An attack or outage goes unnoticed because nobody is told: metrics nobody reads, alerts that never fire, or alerting itself broken | Objectives with burn-rate alerts, zero-tolerance alerts for uninspected requests and lost important events, a runbook for every alert (lint-enforced), promtool tests, a watchdog alert, and a live alert drill in every `e2e`; Prometheus on networks that reach nothing but metrics endpoints | Partial: the lab's receivers deliver to no pager or mailbox; Envoy, the control plane and the databases have no metrics of their own ([operations](../operations.md#limits)) |
| T75 | Tampering, denial of service | Someone who takes over the platform destroys or alters its backups, or reads them where they are stored | Copies encrypted and authenticated before they leave (restic); an append-only store that refuses deletions; the copier on its own network with read-only access to the backups; the drill checks ciphertext only, a refused deletion and a refused wrong key before restoring from the copy alone | Partial: the store runs on the same machine in the lab; the encryption key is in `.env` and must also be kept elsewhere ([backup and recovery](../backup-recovery.md)) |
| T76 | Information disclosure, spoofing | Someone on a network the platform uses, or between a client and the edge, reads passwords, tokens or events, or stands in for a server | TLS on every connection, one lab authority, clients that trust only it, check names and never fall back to plaintext; servers without plaintext ports ([ADR 0023](../adr/0023-tls-everywhere.md)) | Proven for Postgres, Redis, Kafka and search ([labtls_test.go](../../gateway/internal/labtls/labtls_test.go), [search_test.go](../../gateway/internal/search/search_test.go)) and every published port (`dev.py attack`); partial: Envoy to the tenants' backends, Keycloak's management port and ZAP's API stay plaintext, and the edge's certificates are not publicly trusted |
| T77 | Spoofing | Someone between the gateway and a tenant's issuer answers with their own signing keys, and then signs any token | Key sets only over TLS from a trusted, matching certificate; `http://` refused when a tenant is registered | Proven ([keys_test.go](../../gateway/internal/auth/keys_test.go)); found after G7: the lab used plain HTTP here until then |
| T78 | Spoofing | An operator's password is one that was leaked elsewhere, or easy to guess here | Leaked, short and context-specific passwords refused; a second factor | Proven live in the attack suite |
| T79 | Spoofing | A forgotten or stolen console session goes on unnoticed | Sessions listed for their owner, five at most, ended by them or an administrator | Proven ([test_login.py](../../control-plane/tests/test_login.py)) |
| T80 | Disclosure | Someone reads the platform's secrets on the machine that deploys it, or uses that login to sign certificates | A vault: encrypted storage, short logins, a record of every read, the authority's key out of the deploying role's reach | Proven (`dev.py vault-check`). On one laptop the vault's key is on the same disk ([ADR 0025](../adr/0025-secrets-vault.md)) |

## Accepted limits

- Blocking a response does not undo a write.
- Encrypted outbound traffic can be controlled only by destination and volume.
- A database superuser can bypass RLS and alter audit rows. The external hash makes tampering detectable, not impossible.
