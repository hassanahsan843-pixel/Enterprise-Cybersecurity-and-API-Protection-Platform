# Testing and results

| Command | Covers |
|---|---|
| `dev.py unit` | Go tests with real Redis, Kafka and PostgreSQL; control plane tests against a real database |
| `dev.py attack` | Attacks through the running platform, then again with dependencies stopped |
| `dev.py load` | Latency under constant load, with one attack in five requests |
| `dev.py e2e` | A fresh platform, then `attack` and `load` |
| `dev.py check` | Everything CI runs |

Run commands with `uv run --no-project scripts/dev.py <name>`.

## What an attack test proves

A 403 alone proves little, so each scenario checks:

1. the attack **works** when sent straight to the vulnerable bank (where the bank has that weakness),
2. the gateway gives the expected status,
3. the backend's own counter shows it received **nothing** (or exactly one request, where the reply decides),
4. the security event has the right reason code.

Scenarios are in [scenarios.yaml](../lab/attack_simulator/scenarios.yaml). Further checks, such as revocation and approval, are in [the simulator](../lab/attack_simulator/__main__.py). Together they cover all G1 scenarios in the specification, from reading another customer's account to server-side request forgery.

## Other checks worth knowing

- Every control plane route is tested with every role, and without a login. A new route without an expected result fails.
- The database test finds every table with a `tenant_id` and fails if one lacks row-level security.
- Path and JSON parsing have fuzz tests.

- A gateway refuses bundles that are altered, older, signed with another key or replayed.
- Policy approval is tested against the database directly, without the application.
- Audit entries are altered and deleted with the database owner's account, and verification finds it.

- The route server never gives Envoy a loopback, metadata or platform address, even if its own list would allow it. In the running platform, a backend that points at the control plane is never connected.

## Login

The simulator logs in through the real Keycloak pages. These attempts are refused: a wrong code, no second factor, a code used twice or in another browser, an account without an invitation, a changed redirect address, a login without PKCE, and a password sent directly to the token endpoint.

A logout at Keycloak ended our session within 0.6 seconds. Session expiry, CSRF and a Keycloak outage are tested with a stand-in for Keycloak.

## Revocation

Both gateways refused a revoked token, then all tokens of a user, within 1.8 seconds. The limit in the test is 6 seconds.

## Events

With the processor, the detector or Kafka stopped, 60 blocked requests were sent each time. Decisions were as quick as usual, and after the restart all 60 events arrived exactly once. With Kafka down, the gateways were also restarted in between, so their events had to survive on disk.

Tests with a real Kafka also cover duplicates, junk, data the database refuses, replay, and the rights of each user.

## Detection

| Test on the running platform | Result |
|---|---|
| 12 attackers: object enumeration, functions of other roles, rate limit abuse, invalid requests | One alert each, also when the attack goes on. Slowest 0.3 s after the attack; the target is 2 s |
| Forged tokens in a customer's name, and an endpoint scan | Reported against the address. The customer has no alert and no risk, and can still work |
| 50 ordinary customers with typical mistakes | No alert |
| An attack while the processor, detector or Kafka is stopped | One alert with all 60 events afterwards |
| Another tenant looks for the alert | Not visible |

The 50 customers show that the rules tolerate these mistakes. They are scripted, so this is **not a false alarm rate**; G5 measures that with labelled data.

Tests with time under control also cover a detector restarted in the middle of an attack, events that arrive twice or out of order, decay of risk, learning of normal traffic, weekly patterns and baseline poisoning. Finding unusual traffic is shown only there, because it needs an hour of history.

## Risk and business flows

| Test on the running platform | Result |
|---|---|
| A customer who tries foreign accounts is blocked on another endpoint | After 1.9 s; others at the same address are not affected |
| A challenged customer logs in again | Only a login that is both new and strong works, and it opens no foreign account |
| An analyst lifts a wrong block | After 2.2 s |
| Ten payments of 10,000 at once through both gateways, with 50,000 allowed | Exactly 5 reach the bank |
| A sixth new recipient within ten minutes | Refused; known recipients still work |
| A report before its first step, or after a refused one | Refused |

Tests with time under control cover expiry of the limits and scores that Redis lost. A missing score after a Redis restart is simulated there, not on the running platform.

## Outbound connections and firewall

| Test on the running platform | Result |
|---|---|
| A backend under the attacker's control calls an unlisted server, its address, another port, our database, and listed names that lead to cloud metadata or inside | All refused; the attacker's server received nothing |
| It forges the header that names the target | Ignored |
| It calls its partner, with a tunnel and without | Works, and the partner sees no internal headers |
| The vulnerable bank is made to call an attacker by request forgery | Refused on the way out |
| A client tries to use the proxy | Not reachable |
| The route server is stopped | Nothing gets out |
| Database commands in an allowed request | Recorded with rule numbers, without the content |

Apart from that request, the firewall matched nothing in the lab's traffic. The lab sends few kinds of requests, so this is **not a false alarm rate**.

## Inventory

| Test on the running platform | Result |
|---|---|
| A client asks the vulnerable bank for an endpoint that no specification mentions | 404 for the client; reported with its method, and an alert |
| Paths that do not exist, and scanner noise | Not reported |
| The other bank looks for the alert | Sees nothing |
| The scanner tries PostgreSQL, Redis, Kafka, the gateways, Keycloak and the internet | No connection |
| Security score of the vulnerable bank | 50 of 100, with the hidden endpoint among the causes |

The lab has one hidden endpoint, and its backend answers `OPTIONS` in the usual way. This shows that the method works, **not how many it would find elsewhere**.

## Vulnerability scanner

The vulnerable bank has 15 planted weaknesses, listed in [`planted.yaml`](../lab/planted.yaml). The scanner does not see this list.

| Scan | Planted weaknesses found | Confirmed high or critical findings |
|---|---|---|
| Vulnerable bank, directly | 15 of 15 | Many |
| Vulnerable bank, through the gateway | 0 of 15 | None |
| Secured bank, directly | | None |
| Secured bank, through the gateway | | None |

**15 of 15 does not mean that it finds everything.** The same people planted the weaknesses and wrote the tests, so this only shows that each test works.

OWASP ZAP, run under the same limits, is the independent view:

| ZAP scan, directly | Result |
|---|---|
| Vulnerable bank, customer API, about 2,900 requests | 1 of 12 planted weaknesses (the stack trace in errors); also a missing `X-Content-Type-Options` header, which we do not test |
| Secured bank, customer API, about 2,900 requests | Nothing; it refuses direct requests |

ZAP cannot compare identities, so it misses the authorization flaws that make up most of the list. Its results are printed by `simulator scan`; a miss by ZAP does not fail the check.

| Test | Result |
|---|---|
| ZAP sends `POST`, `PUT`, `DELETE`, `TRACE` and unknown methods without permission | Refused by the forwarder; nothing reaches the bank |
| ZAP sets its own login, cookie or host | Replaced |
| Unusual paths such as `/a//../%2e%2e/b` | Arrive unchanged |
| A ZAP scan exceeds its budget | Stopped, and marked incomplete |
| Text from the backend in ZAP's alerts | Not taken over |
| The three reports | List the same issues; HTML has no script, link or image; SARIF matches the official schema |
| A finding judged again by a later scan | Fixed only if that scan could test that place |

Through the gateway some findings remain, in both banks: the lab has no rate limit for profile updates, for freezing accounts and for most reads. They are true, and left in as an example. The secured bank refuses direct requests altogether, so few tests can judge there. Through the gateway, the tests of object access, roles, logins and forged tokens all had a working control.

| Test on the running platform | Result |
|---|---|
| A scan without permission | Refused |
| A scan with permission, but the backend does not show the token | Failed, and no test was sent |
| The emergency stop during a scan | The scan ends, and new ones are refused |

Unit tests run the scanner against a small sound bank, where it must find nothing, and a backend that says yes to everything, where it must confirm nothing.

## Data for machine learning

| Test | Result |
|---|---|
| The same seed twice | Identical events, labels and dataset, down to the byte |
| Events against the published schema, and through the gateway's parser | All accepted; labels are never inside an event |
| Refused logins | Name nobody, as at the gateway |
| A client or attack run placed in two splits, test earlier than training, an extra input, a missing withheld family | The build fails |
| Feature windows | Counted per client and minute; repeats of a request, backends and events without a tenant left out; late events dropped, never counted twice; input order does not matter |

The dataset of seed 7 has 62,000 normal rows and 1,500 attack rows in training, validation and test, and 1,055 rows of the withheld family. Its report warns that one feature alone separates each attack class with AUC above 0.99. **The generated attacks are easier than real ones**, and G5b must show what models add to the rules on these terms.

## Models

`dev.py train` on the dataset of seed 7, in about two minutes. Two runs give byte-identical models, metrics and registry. Full results: [docs/ml/evaluation-seed7.md](ml/evaluation-seed7.md).

| Test | Result |
|---|---|
| Backpropagation against finite differences | Within 1e-6 on test data, 2.6e-5 on real rows, where a step can cross a ReLU's kink; a gradient wrong by 10% is caught |
| The NumPy network against PyTorch with the same weights | Probabilities, loss and gradients agree to 1e-15; after training from the same start, to 5e-15 |
| Softmax with extreme inputs, cross-entropy and Adam's first step | Worked out by hand |
| Every ONNX file against the model it came from | Largest difference 1.2e-6 |
| Intervals | Resample whole clients and runs, so two clients give a wide interval, not a narrow one |
| Our rules, run offline by the gateway binary | The same findings as live, whatever the order of events |

What the seed-7 results say, on 14,372 test rows (4 days):

| | Rules | Best model |
|---|---|---|
| Attack recall | 88.7% | 98.0% (random forest) |
| False-positive rate | 0.0% | 0.3% (about 9 false alerts a day) |
| Macro F1 over six classes | 0.939 | 0.959 (0.908–0.975) |
| Recall in minutes with 1–5 requests | 78.1% | 94.8% |

- **Model 1.** Isolation Forest catches 61% of attack rows against 35% for z-scores. It flags 30% of batch jobs' minutes, so it is no use alone.
- **Model 3.** Behavioural risk catches 99.3% with 85.9% precision, against 61% and 57% for Model 1 alone.
- **The network.** The hand-written network reaches macro F1 0.938, below the tree models, so the random forest is the candidate.
- **The withheld family.** Every classifier flags all of it, and the rules none. Those classifiers also flag 35–53% of honest users' minutes that look the same: an anonymous address with refused logins. They learnt "a refused login", not the attack.
- **Hard cases.** The best model flags 13% of the minutes of people who mistype their key, and 5% of phones changing address. The rules flag neither.

**These numbers describe our generator.** One feature alone separates each attack class, so they are an upper bound, not a measure of real detection.

## Scoring

| Test | Result |
|---|---|
| The whole attack suite with the featurizer and the scoring worker stopped | Passes: enforcement does not need machine learning |
| From inside the scoring worker | Reaches Kafka and the database; not the gateway, Redis, Envoy, the control plane, Keycloak or the internet |
| A model in shadow, with lab traffic | Minutes scored and stored, counted in no risk score; enforcement unchanged; bank B sees none of bank A's predictions |
| A model file changed by one bit, not a model, or with the wrong number of inputs | Refused by the worker |
| Stored bytes that do not match their hash | Refused by the database |
| Activation without shadow, by the person who registered it, or with another model active | Refused by the API and again by the database |
| Changing a registered model's file or threshold | Refused by the database |
| A flagged minute of the active model | 0.9 adds 9 points to the risk score; alone it can never exceed 10; predictions made in shadow, and those from before a person's reset, add nothing |
| Malformed feature rows | Each costs one row, not the worker |
| Drift | Near zero for the same traffic, above 0.25 for a shifted input; computed only from 200 rows |

## Dashboard

The dashboard's type check and tests run inside the control-plane image build, so a failure stops the build.

| Test | Result |
|---|---|
| Hostile strings in the event explorer and in record details (`<img onerror>`, `<script>`, `<svg onload>`, `javascript:`, `<iframe srcdoc>`) | Shown as text; no element created; no script ran |
| The page, and links into it | Sent with a policy that allows only the dashboard's own scripts and styles, without `unsafe-inline`; the page has no inline script |
| Missing API, internal and asset paths | A JSON 404, never the page |
| Navigation | Shows only pages the role's permissions allow; a platform administrator sees no tenant pages |
| Every route, for every role, and anonymously | The two new traffic routes are in the route matrix |
| Traffic per minute | Counts only the caller's tenant |
| Live traffic | Exact counts per decision from the database; up to ten sampled events; one snapshot a second shared by a tenant's viewers; text in events cannot start a stream message of its own |
| A stream whose login is deleted | Ends with an `end` message within its recheck interval |
| A fourth stream in one session | Refused with 429 |

## Search and incidents

| Test | Result |
|---|---|
| Indexing with a real OpenSearch | The template takes every event field and refuses unknown ones; an event indexed twice is there once; setup can repeat; the retention policy attaches to new indices |
| TLS on every connection (ADR 0023) | Postgres, Redis and Kafka refuse plaintext, TLS 1.1 and a client trusting another authority, and accept the lab's own settings ([labtls_test.go](../gateway/internal/labtls/labtls_test.go)); every published port serves TLS 1.2 or later with the lab's certificate and refuses plain HTTP and TLS 1.1 (`dev.py attack`); browsers are told HTTPS only |
| TLS to backends and issuers (ADR 0023) | A backend that works under its own name gets nothing under a name its certificate lacks (`dev.py attack`); every connection of the scanner demands the backend's name ([test_scans.py](../scanner/tests/test_scans.py)); signing keys only from a trusted server ([keys_test.go](../gateway/internal/auth/keys_test.go)) |
| Operators' passwords and sessions (ADR 0024) | Short, leaked, product and tenant names refused by Keycloak itself, long phrases accepted (`dev.py attack`); sessions listed, limited and ended, never someone else's, and only with a recent login ([test_login.py](../control-plane/tests/test_login.py)); two real browsers ([roles.spec.ts](../e2e/tests/roles.spec.ts)) |
| Secrets vault (ADR 0025) | On the running vault, in `dev.py unit`: no reading without a login, a wrong credential or an ended token; the deploying role cannot read the authority's key or write; TLS 1.3 with its own certificate only; no secret in the audit log or the storage in the clear; it opens itself after a restart ([vault.py](../scripts/vault.py)). Tried by hand: moving from `.env`, a disagreement, a lost volume, a lost `.vault`, a crash during setup |
| OpenSearch's security plugin (G7f) | Refused: no login (401), a wrong password (401), a server certificate from anyone but the lab authority, plain HTTP, the test user reading or deleting events, reading the security index, or changing users (403) |
| A refused event, an overloaded cluster | The refused event is skipped and counted; overload makes the batch come again |
| Search by two tenants | Each sees only its own events, in its counts as well |
| `*`, `tenant_id:<other>`, `* OR 1=1`, JSON | Matched as words: nothing found, nothing from another tenant |
| A query without the caller's tenant first, with another top-level clause or a global aggregation | Never sent |
| OpenSearch missing or unreachable | 503; nothing else is affected |
| Evidence | Chained from the first entry; updates and deletes refused by the database; a changed entry no longer matches its hash |
| A response approved by its proposer, by an analyst, by another tenant, or without a recent login | Refused |
| An approved block | In the next bundle as a deny policy for that tenant only; ended early, it is gone from the next one |
| Blocks wider than /24, longer than 7 days, of `0.0.0.0/0` | Refused |
| Every new route, for every role, and anonymously | In the route matrix |
| End to end in the lab | A refused request is searchable after about a second, by its bank only; an analyst's proposal changes nothing; an administrator's approval blocks the address at bank A within about a second while bank B still serves it; ended early, requests pass again; the record stays intact and private |

## Dashboard pages

| Test | Result |
|---|---|
| Navigation by role | A platform administrator sees only Tenants, System health and the Model registry, and starts on Tenants; an analyst sees no audit log or tenant pages |
| Audit entries and policies whose every field is hostile markup | Shown as text; no element, attribute or script is created |
| System health | Counts, bundle numbers and gateway names only; in the route matrix for every role |
| Every page against the lab | Inventory, posture and drift; policy versions with approval by a second person; scans, issues and reports; people, keys and revocations; audit chain verified; rules and suppressions; ML comparison with alerts; tenants, health and model drift as the platform administrator |

## Attack graph and browser tests

| Test | Result |
|---|---|
| Graph around an incident | Its alert, the identity, its address and what it called, with request and refusal counts; a neighbour on the same address is shown; requests outside the window and another tenant's same-named identity are not |
| A busy shared address | Stops at 60 nodes and says so; the incident's own identity is kept |
| Another tenant asks for the graph | 404 |
| The specification's workflow in Chromium | Passes: real Keycloak login, API registered, OpenAPI imported, policy proposed, approved by a second administrator, activated; customer traffic reaches the bank; the wrong role is refused six times; the refusal is found in search; the alert appears; an incident is opened from it; the graph shows the attacker and the endpoint; the record stays chained |
| Hostile markup in paths, titles, summaries and notes | Shown as text on every page; no dialog, page error, CSP violation or injected element |
| An analyst calls twelve administrator and platform routes with its own session | All refused; a change without the CSRF token is refused too |
| axe-core, WCAG 2.2 A and AA | No violations on 14 tenant pages in both themes and on 3 platform pages; a record opens and closes by keyboard and focus returns to its row |
| Live view while 1,000 req/s are offered (60 s) | Stayed live in two runs; the shown rate was 650 to 1,280 a second; at most 200 rows; longest main-thread task 56 ms; heap grew by 1 MB |
| What the gateways completed at that offer, on the development laptop | 770 to 820 req/s in two runs, p95 about 0.8 s; the backend alone does 1,000 req/s at p95 66 ms. Gateway throughput stays open for G7 |

## Load

The table was measured for G1. Single later runs at 200 requests per second, p50 / p95 through the gateway:

| After | Result |
|---|---|
| G2a, signed assertion | 2.7 / 4.4 ms |
| G2b, login | 3.0 / 5.0 ms |
| G2c, policy engine and reply inspection | 3.8 / 6.4 ms |
| G3a, events through Kafka | 3.8 / 6.7 ms |
| G3b, detection running beside it | 4.9 / 8.8 ms |
| G3c, risk looked up for each caller | 4.4 / 7.4 ms |
| G3d, firewall running beside it | 4.4 / 7.9 ms |

One laptop runs the clients, gateway, database and backend together, so these numbers show overhead, **not capacity**. Each rate ran for 30 seconds, once.

| Requests/s | Bank alone, p50 / p95 | Through the gateway, p50 / p95 | Refused, p95 | Attacks allowed |
|---|---|---|---|---|
| 200 | 1.0 / 1.9 ms | 2.9 / 4.9 ms | 1.7 ms | 0 |
| 500 | 0.8 / 1.6 ms | 2.4 / 4.6 ms | 1.5 ms | 0 |
| 1,000 | 1.1 / 18.7 ms | 3.1 / 86.6 ms | 1.8 ms | 0 |

Up to 500 requests per second the gateway adds about 2 ms at the median and 3 ms at p95, against a target of 5 and 15. **The target of 1,000 requests per second is not shown.** At that rate the single-process Python bank is saturated even without the gateway, while refusals, which never reach it, stay under 2 ms. G7 repeats the test with a faster backend.

## Load suite

`dev.py capacity` runs the eight kinds of traffic the specification names, together: normal reads, sudden bursts, many users logging in at once, high-volume reads and writes, failed authentication, bodies over the size limit, and many different endpoints. `SCALE=1`, the default, offers about 1,000 requests per second with 1,000 new logins; `SCALE=0.5` halves both.

Every request has a known right answer, as in the attack suite. The run fails on one allowed attack, one wrong answer, or more than 0.1 % failed requests (5xx or no answer). It prints the machine, how busy other containers were, the time spent in gateway logic and the detection delay, taken from the gateways' and detector's own metrics. The table in the [plan](IMPLEMENTATION_PLAN.md#g7-production-engineering) has the results.

The suite is not part of `check`: its numbers depend on the machine. Running it uses up the hour's alert budget of the rules it trips, so run the attack suite before it, as `e2e` does.

## Outage drills added in G7a

| Stopped | Must hold |
|---|---|
| Identity provider | A signed-in operator keeps working; a new login gets 503, not an error page; customers and authorization unaffected |
| Database alone | Requests decided from the gateway's copy, critical routes included; the console answers 503 with `Retry-After`; `/readyz` reports not ready |
| Search | Decisions and alerts go on; search answers 503; once search is back, every event of the outage is found, exactly once |

## Outage drills added in G7b

| Drill | Must hold |
|---|---|
| Rolling gateway restart | Each gateway restarted in turn while 300 requests a second arrive: not one wrong or failed answer. A stopping gateway reports "not serving" to Envoy's health check, keeps answering for 3 s, then finishes what is in flight |
| Backend down | Generic `problem+json` with the request ID, nothing about Envoy or connections; after five failures the backend is taken out for 10 s and answers come in milliseconds |
| Event directory full | Kafka stopped and the directory limited to 256 KiB: requests decided as usual, the health page warns once it is 80 % full. Only events are lost, never a decision, and they are counted by kind |
| Clock drift | Each gateway sends its clock with every policy request; the health page shows the offset and warns beyond 2 s. Containers share the host clock, so the live check confirms agreement and a unit test the warning |

## Restore drill

`dev.py restore-drill` writes an incident with an evidence chain, takes a base backup, waits until the backup is copied off the machine, and writes a second incident. It checks the off-site store: no backup file there is readable, a deletion is refused, and a wrong key opens nothing. Then it keeps 50 requests a second and a heartbeat row every half second going, kills Postgres with SIGKILL, deletes its volume **and the local backups**, brings the encrypted copy back (every pack read and checked, every file verified), checks the base backup against its manifest, and restores from it and the WAL archive. It passes when:

- the off-site checks pass;
- both incidents are back with exactly the chain heads they had when written;
- both tenants' audit chains verify;
- the platform recovers;
- the newest heartbeat restored is within 15 minutes of the crash, and service is back within an hour.

The [backup and recovery](backup-recovery.md) page has the last result and the manual steps.

## Alerts

- `dev.py lint` runs promtool's tests (`observability/prometheus/tests`): each alert
  fires when it should and stays quiet when it should not, with its exact labels and
  text. It also requires a runbook section for every alert and parses every
  dashboard query.
- `dev.py alert-drill`, in every `e2e`: the watchdog alert arrives; one gateway is
  stopped and `AegisGatewayDown` must reach Alertmanager within 5 minutes, then
  clear within 5 minutes of the gateway's return. Last run: 150 s and 30 s.

## Kubernetes staging

On a kind cluster ([deployment](deployment.md)), not part of `check` or `e2e`: it needs
the Compose stack stopped and takes about 15 minutes from an empty machine.

- `dev.py kube-deploy` passes when every image has an SBOM, has no critical
  vulnerability with a fix (our images; third-party findings are printed), and its
  signature and signed SBOM verify against the staging key, and then every workload
  becomes ready and both jobs finish.
- `dev.py kube-smoke` (`helm test`) runs the attack simulator inside the cluster: it
  registers both banks through the console API with real sign-ins, then runs the
  attack suite. It passes with no failed check. The two cases that need the lab's
  "internet" (partner and attacker hosts) print `SKIP`; they run with Compose.
- `dev.py kube-rollback` releases a gateway pointed at the wrong image. It passes when
  that release fails, the old gateways keep deciding every request while it does,
  the rollback brings back the last good digest, and no request goes undecided.

`dev.py lint` checks that the chart's generated values match `compose.yaml` and that
the chart lints.

## Faults these tests found

| Found by | Fault | Fix |
|---|---|---|
| Load test | 1 in 16,000 requests got a 503 when the bank closed an idle connection as Envoy reused it | Envoy drops idle connections first |
| Outage test | With Redis down, a decision took 0.9 s, close to Envoy's 1 s limit | 75 ms budget and a short pause after repeated failures |
| Event data | Requests refused by Envoy could leave an event with no reason | Only the access log records them, and the database requires a reason |
| Attack test | Masked replies became a 500, because `content-length` still described the original | The gateway sends the new length |
| Attack test | After an upgrade, Envoy used old addresses that now belonged to another bank | Envoy reconnects to the route server within about a second; the rest is a [known limit](architecture.md#known-limits) |
| Attack test | A reply too large to inspect was refused but recorded as allowed | Recorded as `RESPONSE_TOO_LARGE` or `RESPONSE_INCOMPLETE` |
| Attack test | The processor rejected events about broken HTTP framing, whose fields are empty | Fixed, and the event recovered from the dead letter topic |
| Attack test | The processor refused events about backends, a kind it did not know | Fixed, and all 18 events recovered from the dead letter topic |
| Attack test | The scan page failed for ZAP findings, which have no CVSS score | Sorted by severity first |
| Review | Withdrawing the permission to scan deleted all findings, the evidence for issues | Running scans stop; results stay |
| Unit test | Testing a permitted update replaced a customer's email address with a dummy value | Values that are there already are written back |
| Review | The secured bank passed partly because the scanner had no second customer to try | Both exist now, and a core test that cannot judge fails the check |
| Attack test | An endpoint documented by a second API on the same backend was reported as undocumented | Every specification for that backend counts |
| Review | A caller who kept retrying after a challenge could have raised the score that caused it | Refusals because of risk are never counted |
| Attack test | Events that two gateways delivered out of order could hide the last step of an attack | Every time window the late event belongs to is checked |
| Review | An abandoned upload was recorded as allowed | Recorded as `BODY_INCOMPLETE` |
| Load suite | At 1,000 requests per second Envoy opened a connection per waiting request; the slower the bank, the more connections it got | At most 64 connections per backend, then a bounded queue |
| Load suite | The lab bank, one plain Python process, was what the gateway test measured | uvloop and httptools: bank alone p95 5 ms at 1,000 requests per second |
| Outage drill | With the database stopped, console requests failed with 500 | 503 with `Retry-After` |
| Outage drill | Alerts from a drill were withheld after a load run used up the rule's hourly budget | Expected; recorded as an accepted limit in the threat model |
| Rolling restart | Replacing a gateway failed 179 of 18,000 requests: Envoy kept sending new requests to it while it stopped | gRPC health checks in Envoy, and a 3 s drain before stopping |
| Unit test | A batch of events too large for the space left on disk was lost entirely | Written in parts of ten; only what does not fit is lost |
| Unit test | Clock drift was measured after building the bundle, so a slow build looked like drift | Measured when the request arrives |
| Outage drill | After gateways were replaced, the health page stayed red for an hour because of their old names | Silent for 5 minutes means gone: listed, not counted |
| Restore drill | The first version stopped Postgres cleanly, which archives the last WAL, and showed 0.1 s of loss | Killed with SIGKILL, as a crash: 23 s |
| Restore drill | Measured with events, data loss came out negative: Kafka kept the outage's events and they were stored after the restore | A heartbeat table measures it |
| OpenSearch security plugin | With the plugin on, the retention policy never attached to new indices: the index's creator also needs `indices:admin/opensearch/ism/managedindex`, and nothing says so but a log line | Permission granted to the indexer; the integration test checks that retention attaches |
| OpenSearch security plugin | A wildcard search over indices the user may not read answers 200 with nothing, not 403 | The refusal tests name a concrete index |
| G7 gate, cluster from empty | The tools image had become non-root in G7d after the last run from empty: it could no longer overwrite SBOMs, or read the signing key, written by its earlier root self | SBOMs written afresh; the encrypted key handed to cosign through the environment |
| TLS everywhere | A fresh Postgres volume would not start: the tight file mask used to write the key passed on to the image's own setup, which made a directory the database user cannot enter | The mask applies only while the key files are written |
| TLS everywhere | Two attack probes opened plain sockets to Envoy and eight used the system's authorities: they stopped working, as an attacker's would | Raw bytes sent inside TLS; every probe uses the lab authority |
| TLS everywhere, cluster | The deploy copied all of `.env` into the cluster, the authority's private key included: anyone who could read that Secret could have impersonated every service | The key stays on the issuing machine |
| TLS everywhere, cluster | The migration job could not write the authority for libpq: the cluster gives it a read-only file system, which Compose did not | Read-only with a memory-backed `/tmp` in both |
| TLS everywhere, browser tests | Node checks the gateway's certificate against the `Host` header (`bank-a.lab.test`), not the address it connects to | The edge's certificate also names `*.lab.test`, the names it answers for |
| Restore drill | It waited a fixed 75 s before losing the disk, but WAL is archived every 60 s and copied off the machine every minute: one run lost every heartbeat and could not measure the loss | It waits for a WAL segment written after the heartbeats began, then for an off-site copy started after that |
| Redis over TLS | A burst needed more connections than were open. Opening one takes a TLS handshake, which did not always fit into the 75 ms a decision waits: one of 60 payments was refused, and in CI a blocked attacker got through where a missing score is allowed | All 50 connections stay open: 0 of 1,000 lookups late in bursts of 50, against 140 with 10 open. A gateway also remembers the last scores it saw |
| Redis over TLS, after an outage | The first payment after Redis came back could be refused, and once was in CI: the client reopens connections only when a request asks for one, which then waits for the handshake | The gateway asks four times a second, so they are open again before a request needs them ([redis_test.go](../gateway/internal/labtls/redis_test.go), which fails without it) |
| TLS review | The gateway fetched the banks' token-signing keys over plain HTTP, and the documents listed what was left in plaintext without it | HTTPS only, in the API and the gateway; a test refuses keys from an untrusted server |
| CI on Linux | `promtool` runs as another user and could not read the dashboards' queries in a private temporary folder | A folder inside it is mounted instead |
| Secret scan | With several scans at once, Docker could not read some files; Gitleaks skipped them and still said "no leaks" | A file that cannot be read fails the scan |
| CI, load test | The 100 ms limit is for the reference laptop; shared runners missed it | `LOAD_P95_MS` is 500 in CI, to catch a collapse only. Nothing about allowed attacks or wrong answers is relaxed |
| Browser test of the policy workflow | It attacked as soon as one gateway had the new policy; the other still said `NO_POLICY` | It waits until 24 calls in a row meet the policy |
| Control plane tests | 165 s in one line | Four parts, each with its own database, beside the scanner's and the models': 45 s |
| Rolling restart | On a slow CI runner 73 of about 14,350 valid requests got 503. A new connection to a backend had 1 s, TLS handshake included; when one ran out, Envoy failed every request waiting for a connection. On three slow runners, 6 of 6 runs failed this way with 1 s and none with 5 s | 5 s. On the slowest runner 24 requests still got 504 in one run: a decision may take 1 s, and it did not come in time |
| CI, live view | It must show more than 500 requests a second, but one shared runner completed only 344 | `LIVE_RATE` is 200 in CI. Staying live, the row limit, long tasks and heap growth are judged the same everywhere |
| Kubernetes, bad release | One request in about 3,000 was lost in 6 of 24 repeats. A control showed where: from a pod under network policies, connections to the cluster's own DNS server failed just as often (4 of 140,820); from a pod without policies, none of 147,615 did. kind's network drops packets while it applies policies | The watcher gives up after 10 s instead of 2, so that TCP can send again, looks the name up once, and reports slow answers. Errors and refused connections still fail the check at once |
| Load suite | `capacity` read the gateways' metrics without TLS, which they no longer offer | HTTPS |
| Secrets vault | After a restart its key file could not be written: Docker mounts a memory folder with the owner of the folder below it the second time | Owner and mode given |
| Secrets vault | Right after a restart it was open but not serving yet, and refused a login | Wait for its health answer 200 |
| Secrets vault, cluster | `kube-gate` read the new vault before anything had been put in it | Reading secrets creates missing ones first |
| ASVS mapping | Four rows first cited tests that do not test what the row claimed | Each citation checked against the test; lint now checks that every cited file exists and that every Level 1 and 2 requirement appears once |
| First Prometheus run | Worker processes export the gateway's policy-contact metric as 0, so "no contact with the control plane" would have paged for every worker | Rules and the dashboard look at gateways only; a promtool test keeps it so |
| Alert drill design | Gateways found through DNS vanish when stopped, so "one gateway down" could never fire | Scraped by name, one target per replica |
| Kubernetes deploy | Kafka never became ready: its health check, copied from Compose, connected through its own Service, which only routes to pods that are already ready | Probes ask the pod itself |
| Kubernetes deploy | The database operator refused an image given only by digest: it reads the Postgres version from the tag | Tag and digest; the digest decides what runs |
| Kubernetes deploy | The scanner could not start: it binds its ZAP forwarder to an address of Compose's ZAP network | Loopback in the cluster, where there is no ZAP: unreachable from the lab, as intended |
| Kubernetes deploy | Keycloak could not start with a read-only root file system | Whether a root file system is read-only now comes from `compose.yaml` instead of a second list |
| Kubernetes deploy | Signature verification failed against the plain-HTTP staging registry, though signing worked | Verification also told the registry is insecure; it then checks the signed SBOM too |
