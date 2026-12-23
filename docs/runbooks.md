# Runbooks

One section per alert. Every alert's `runbook_url` points here, and `dev.py lint`
fails if a section is missing. Severities: **critical** pages someone now,
**warning** is for the next working hours, **info** is for whoever looks at the
dashboards. Commands are for the Compose lab, with `dev.py` for
`uv run --no-project scripts/dev.py`; in Kubernetes use
`kubectl -n aegis logs` and `kubectl -n aegis rollout restart` in the same places.

Before anything else, open **Platform → Health** in the console (platform
administrators): it shows every gateway's policy version, clock and event
directory, and the state of each dependency.

## Service objectives

The objectives, their budgets and why they were chosen are in
[operations](operations.md). Each has two alerts: *Fast* (critical) when the budget
would be gone in about two days, *Slow* (warning) when it would be gone in about
five.

<a id="slo-decided"></a>
### Requests answered with a gateway decision (99.9 %)

**Means:** Envoy refused requests because no gateway decision came back: a gateway
crashed, timed out or was unreachable. The platform failed closed, as designed, so
nothing unauthorized got through, but legitimate users were refused.

**Check:** `AegisGatewayDown` or `AegisGatewaysDown` firing? The *Gateway* dashboard
shows decision time and refusals per instance. `dev.py compose logs gateway --since 15m`.

**Fix:** a gateway that crashes in a loop usually cannot load a policy snapshot:
see [policies unconfirmed](#policies-unconfirmed). If decision time is high
everywhere, the machine is overloaded: see [decisions too slow](#slo-fast).

<a id="slo-fast"></a>
### Decisions made within 15 ms (99 %)

**Means:** gateway logic is slow. Users wait longer; at the extreme Envoy times out
and refuses (then `slo-decided` follows).

**Check:** *Gateway* dashboard, decision time by quantile, and CPU of the host.
`uv run --no-project scripts/dev.py capacity` prints where the time goes. Redis
slowness shows as slow decisions on rate-limited routes.

**Fix:** add gateway replicas (Kubernetes scales them on CPU); remove load that is
not ours from the machine; check Redis (`dev.py compose logs redis`). For a lasting
regression, compare with the last load result in [testing](testing.md#load-suite)
and profile with `AEGIS_PPROF=1`.

<a id="slo-detected"></a>
### Alerts saved within 2 s of their last event (99 %)

**Means:** detection is slow: the detector is behind, or the database is slow to
write alerts. Enforcement is unaffected; analysts learn of attacks later.

**Check:** `AegisConsumerLag`, the *Event pipeline* dashboard (lag and storage time),
`dev.py compose logs detector --since 15m`.

**Fix:** see [consumer lag](#consumer-lag). If the database is slow, check its health
on the Health page and `dev.py compose logs postgres`.

<a id="slo-stored"></a>
### Events stored within 5 s of their decision (99 %)

**Means:** the processor writes events to the database late. Dashboards and
searches lag behind traffic. Enforcement is unaffected.

**Check and fix:** as for [consumer lag](#consumer-lag); also whether Kafka was
unavailable (events then wait in the gateways' directory and arrive late, which is
expected after an outage).

## Coverage and availability

<a id="uninspected-requests"></a>
### AegisUninspectedRequests (critical)

**Means:** Envoy answered requests that the gateway never saw and that Envoy did not
refuse itself. This is the "100 % decision coverage" guarantee failing. It is a
security incident until proven otherwise.

**Check:** the gateway counts these from Envoy's access log; the events have reason
`UNINSPECTED`. Search them in the console (**Events**, reason `UNINSPECTED`) for the
path, route and response code. Compare `gateway/envoy/envoy.yaml` with the last
reviewed version (`git log -p gateway/envoy/envoy.yaml`).

**Fix:** if a route skips the processor filter, revert the change to Envoy's
configuration and restart Envoy (`dev.py compose restart envoy`). Treat any
answered request as a possible authorization bypass: open an incident and review
the backend's logs for those request IDs.

<a id="gateways-down"></a>
### AegisGatewaysDown (critical)

**Means:** no gateway is scraped. Envoy refuses every request (fail closed).

**Check:** `dev.py compose ps gateway` and `dev.py compose logs gateway --since 10m`.
A gateway exits at start when its keys are wrong or it cannot load a policy and has
no saved bundle.

**Fix:** `dev.py compose up -d gateway`. If it exits because of policies, see
[policies unconfirmed](#policies-unconfirmed); because of keys, compare the
public keys in the vault with the control plane's signing key.

<a id="gateway-down"></a>
### AegisGatewayDown (warning)

**Means:** one gateway is gone; the others carry its traffic, and Envoy's health
checks keep requests away from it.

**Fix:** as for [all gateways down](#gateways-down), without the hurry. A gateway
replaced by a deploy shows here for a minute and clears itself.

<a id="worker-down"></a>
### AegisWorkerDown (warning)

**Means:** the processor, detector, featurizer, indexer or scoring worker does not
answer. Enforcement is unaffected. Its consumer group's lag grows, and it catches up
when it comes back.

**Fix:** `dev.py compose logs <worker> --since 10m`, then `dev.py compose up -d <worker>`.

## Events

<a id="events-lost"></a>
### AegisImportantEventsLost (critical), AegisEventsLost (warning)

**Means:** events that will never arrive. The `cause` label says why: the memory
queue was full while Kafka was away (ordinary events go first, by design), the
event directory was full, or a saved file was damaged. Decisions were still
enforced; the record of them is incomplete.

**Check:** was Kafka down? (`dev.py compose ps kafka`) Is the directory full?
(`AegisSpoolFilling`) The Health page shows each gateway's directory use.

**Fix:** restore Kafka; free space in the bundle volume. Record the gap in the
affected tenants' incident notes if it covers an investigation window: the audit
chain does not depend on these events, but analysts' searches do.

<a id="dead-letters"></a>
### AegisDeadLetters (warning)

**Means:** the processor could not store some messages (malformed, or rejected by
the database) and moved them to the dead letter topic.

**Check:** `uv run --no-project scripts/dev.py dlq` lists them with the reason.

**Fix:** fix the cause (often a schema change deployed to one side only), then
`uv run --no-project scripts/dev.py dlq-replay`. Replay is idempotent: events are
stored once.

<a id="consumer-lag"></a>
### AegisConsumerLag (warning)

**Means:** more than 5,000 events wait in Kafka. The processor or detector is slow
or stopped.

**Check:** *Event pipeline* dashboard; `AegisWorkerDown`; database health.

**Fix:** restart a stuck worker; if the database is slow, fix that first. Lag after
an outage drains by itself; watch that it falls.

<a id="spool-filling"></a>
### AegisSpoolFilling (warning), AegisSpoolFull (critical)

**Means:** Kafka is unreachable and the gateways keep important events on disk. At
full, new events are lost (counted in `AegisEventsLost`). Enforcement is unaffected.

**Fix:** bring Kafka back (`dev.py compose up -d kafka`); the gateways send the saved
events and the directory empties. If Kafka will be away for long, give the volume
more space or raise `AEGIS_SPOOL_LIMIT_BYTES`.

## Policies and identity

<a id="policies-unconfirmed"></a>
### AegisPoliciesUnconfirmed (warning), AegisPoliciesNearMaxAge (critical)

**Means:** a gateway has not reached the control plane for over 5 minutes. It keeps
enforcing its last signed bundle. When the bundle reaches its maximum age (1 hour
by default), critical routes deny and others continue with an alert; the critical
alert fires at 45 minutes.

**Check:** `dev.py compose ps control-plane`; `dev.py compose logs control-plane --since 15m`;
the Health page shows each gateway's last contact.

**Fix:** restore the control plane (and Postgres, which it needs to build bundles).
Do not raise `AEGIS_POLICY_MAX_AGE` to make the alert go away: past it, revoked keys
and policy changes may not be in force.

<a id="bundle-failures"></a>
### AegisBundleFailures (warning)

**Means:** a gateway fetched a bundle it could not use: bad signature, older version
than it has, or a tenant policy that does not compile. It keeps the previous one.

**Check:** `dev.py compose logs gateway --since 15m | grep -i bundle`.

**Fix:** a bad signature means mismatched keys or tampering: compare
`AEGIS_BUNDLE_PUBLIC_KEY` with the control plane's key and treat an unexplained
mismatch as an incident. A compile failure names the tenant and policy: correct the
policy in the console.

<a id="clock-drift"></a>
### AegisClockDrift (warning)

**Means:** a gateway's or worker's clock differs from Prometheus's by more than 2 s.
Token expiry and replay windows depend on clocks.

**Check:** the Health page compares gateway and database clocks with the control
plane's. On a laptop, drift after sleep is common.

**Fix:** synchronise the host's clock (Windows: `w32tm /resync`; Docker Desktop
follows the host after a restart). In Kubernetes, check the nodes' time service.

## Detection and search

<a id="alerts-withheld"></a>
### AegisAlertsWithheld (warning)

**Means:** a detection rule reached its limit of new alerts per tenant per hour, so
further matches are counted but not raised. This protects analysts from floods,
and it can also hide an attack behind a decoy.

**Check:** which rule (`rule` label) and which tenant (**Threats** in the console).

**Fix:** investigate the alerts already raised; if the flood is real, open one
incident for it. Raise the rule's limit only if the alerts are useful.

<a id="search-refused"></a>
### AegisSearchRefused (warning)

**Means:** OpenSearch refused events (mapping conflict, index limits, or it was
full). They are stored in Postgres; only search misses them.

**Fix:** `dev.py compose logs indexer --since 15m` names the reason. Fix the index,
then let the indexer catch up; events in Postgres are not lost.

<a id="scoring-not-ready"></a>
### AegisScoringNotReady (info)

**Means:** the scoring worker is not running. The platform works without machine
learning by design: rules and statistics continue, model signals expire.

**Fix:** `dev.py compose logs ml-worker`; it refuses to start models whose hash
does not match the registry, which is correct.

<a id="model-drift"></a>
### AegisModelDrift (info)

**Means:** live inputs to a model differ from its training data (population
stability index above 0.25). Its scores are less trustworthy.

**Fix:** review on the **ML analytics** page; retrain on recent data
(`dev.py dataset`, `dev.py train`) and register the new model in shadow first.

<a id="watchdog"></a>
### AegisWatchdog

**Means:** nothing is wrong. It always fires, to prove that Prometheus evaluates
rules and Alertmanager delivers alerts. If it ever stops arriving, alerting is broken.
