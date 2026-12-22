# Operations: objectives, alerts and dashboards

Prometheus scrapes the gateways and workers, evaluates the rules, and sends alerts
to Alertmanager; Grafana shows the dashboards. All three start with the platform
(`dev.py up`). Design: [ADR 0022](adr/0022-monitoring.md). What to do when an alert
fires: [runbooks](runbooks.md).

| Address | Service |
|---|---|
| `https://127.0.0.1:18300` | Grafana: user `admin`, password from `dev.py secret GRAFANA_ADMIN_PASSWORD`. Opens on the objectives dashboard |
| `https://127.0.0.1:18090` | Prometheus: targets, rules, alerts |
| `https://127.0.0.1:18093` | Alertmanager: what is firing, grouped and inhibited |

## Service objectives

Each objective is a share of good events, so it can be measured from counters and
histograms the services already export, and each has an error budget: what may go
wrong before users notice too much. Prometheus records the share of bad events over
5 minutes, 30 minutes, 1 hour and 6 hours.

| Objective | Good event | Target | Why this target |
|---|---|---|---|
| Decided | Envoy got a gateway decision for the request (it did not have to refuse it because no gateway answered) | 99.9 % | Every refusal without a decision is a legitimate user turned away. The platform fails closed, so this objective is about availability, never about letting requests through |
| Fast | A decision took at most 15 ms in gateway logic | 99 % | Section 11.1's p95 overhead target of 15 ms, made stricter: 99 % instead of 95 % |
| Detected | An alert was saved at most 2 s after the last event of its finding | 99 % | Section 11.1's detection target, p95 under 2 s, made stricter |
| Stored | An event was stored at most 5 s after its decision | 99 % | Dashboards and searches are useful only if they are close to live |

Security properties are not objectives with budgets: they have no acceptable error
rate. A request Envoy answered without any decision (`AegisUninspectedRequests`) or
a lost important event pages at the first occurrence.

### Burn-rate alerts

For each objective, as recommended in Google's *Site Reliability Workbook*:

| Alert | Fires when the share of bad events is above | Over both | Budget gone in |
|---|---|---|---|
| `…BurnFast` (critical) | 14.4 × the budget | the last hour and the last 5 minutes | about 2 days |
| `…BurnSlow` (warning) | 6 × the budget | the last 6 hours and the last 30 minutes | about 5 days |

The long window says the problem is big enough to matter; the short one that it is
still happening, so the alert clears soon after the fix. The budget period is 30
days, but the lab keeps 7 days of data, so it reports burn rates and recent shares,
not remaining budget.

## Alerts

`observability/rules.py` writes all rules. Every alert has a severity (critical: page
now; warning: next working hours; info: dashboards) and a `runbook_url`. `dev.py lint`
fails if a runbook section is missing, if the written rules are out of date, or if
any of the promtool tests fail. The tests show each alert firing when it should and
staying quiet when it should not: one gateway down is a warning but all gateways
down is a page; a trickle of failures pages nobody; workers' copies of the gateway's
policy metric never alert.

Alertmanager groups alerts, sends critical ones to `page` and warnings to `ticket`,
and lets the louder of a pair hide the quieter (all gateways down hides one gateway
down). `AegisWatchdog` always fires; if it stops arriving, alerting itself is broken.
The lab has no pager or mail server, so the receivers have no integration: a
deployment adds its own.

`dev.py alert-drill`, part of every `e2e`, stops one gateway, waits for
`AegisGatewayDown` to reach Alertmanager, starts it again and waits for the alert to
clear.

## Dashboards

`observability/dashboards.py` writes them; `dev.py lint` checks that every query
parses.

- **Service objectives:** each objective's share over the last hour, burn rates,
  firing alerts, targets.
- **Gateway:** requests by who handled them (coverage), decisions and denials by
  reason, time in gateway logic, policy contact, clock offset, event directory, the
  firewall.
- **Event pipeline:** events sent, saved to disk and lost; Kafka lag; storage and
  detection delay; dead letters; alerts withheld; search; scoring and drift.

Labels never include tenants' users or raw paths (section 11.3).

## Limits

- No tracing: events carry a request ID from request to alert, but there is no
  trace collector (OpenTelemetry and Tempo in the plan's stack table were not built).
- No metrics yet from Envoy itself, the control plane, the route server, Postgres,
  Redis, Kafka or OpenSearch; their failures show through the gateways' and
  workers' metrics and the console's Health page. Clock drift of the database is on
  the Health page only.
- The monitoring stack runs with Compose. On Kubernetes, the same rules and
  dashboards would be loaded into a Prometheus operator (kube-prometheus-stack); the
  chart does not include one yet.
- Seven days of data, on the same machine as everything else.
