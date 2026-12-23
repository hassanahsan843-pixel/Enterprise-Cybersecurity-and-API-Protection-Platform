# 0022: Monitoring with Prometheus, Alertmanager and Grafana

**Status:** accepted (G7e)

## Context

The gateways and workers already export Prometheus metrics: decisions, coverage,
event loss, lag, spool use, policy contact, detection delay, scoring. Nothing
collected them, nothing turned them into objectives or alerts, and an operator had
only the console's Health page.

## Decision

- **Prometheus, Alertmanager and Grafana** in Compose, pinned by digest, read-only,
  without capabilities. Grafana has no anonymous access, no sign-up, no update checks
  and no plugin downloads; its password is generated into the vault.
- **Networks.** Prometheus joins `metrics` (with the Go services, which already share
  `events`) and `metrics-ml` (with the scoring worker only). A single shared network
  would have let the scoring worker reach the gateways, which ADR 0018 forbids.
  Prometheus reaches no database, Redis or broker.
- **Gateways scraped by name**, one target per replica, so a stopped replica reads
  `up == 0` instead of disappearing from DNS discovery unnoticed.
- **Rules and dashboards written by code** (`observability/rules.py`,
  `observability/dashboards.py`) and checked by lint: burn-rate arithmetic lives in
  one place, every alert must have a runbook section, every dashboard query must
  parse, and promtool tests prove each alert's behaviour.
- **Clock drift** is measured by each process exporting its own clock
  (`aegis_clock_seconds`), compared with Prometheus's at scrape time.
- **Objectives with burn-rate alerts** (multi-window, multi-burn-rate) for
  availability and delays; **zero-tolerance alerts** for security properties
  (uninspected requests, lost important events).

## Consequences

- Alerting is tested twice: by promtool on every lint, and by a live drill in every
  `e2e`.
- Several components have no metrics of their own yet (Envoy, control plane,
  databases); see [operations](../operations.md#limits).
- No tracing collector: the request ID ties requests, events and alerts together,
  but there are no spans.
