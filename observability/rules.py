"""Write Prometheus's rules: service objectives with burn-rate alerts, and the other alerts.

Run by `dev.py rules`; `dev.py lint` fails when the committed files differ.
Every alert names a runbook section in docs/runbooks.md; lint checks they exist.
"""

import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "observability" / "prometheus" / "rules"
RUNBOOK = "https://github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/blob/main/docs/runbooks.md#"
WINDOWS = ["5m", "30m", "1h", "6h"]
# name: (objective, bad, total, what)
SLOS = {
    "decided": (
        0.999,
        'sum(rate(aegis_envoy_requests_total{handled_by=~"processor_failed|uninspected"}[W]))',
        "sum(rate(aegis_envoy_requests_total[W]))",
        "requests answered with a gateway decision",
    ),
    "fast": (
        0.99,
        'sum(rate(aegis_decision_seconds_count[W])) - sum(rate(aegis_decision_seconds_bucket{le="0.015"}[W]))',
        "sum(rate(aegis_decision_seconds_count[W]))",
        "decisions made within 15 ms",
    ),
    "detected": (
        0.99,
        'sum(rate(aegis_detection_seconds_count[W])) - sum(rate(aegis_detection_seconds_bucket{le="2"}[W]))',
        "sum(rate(aegis_detection_seconds_count[W]))",
        "alerts saved within 2 s of their last event",
    ),
    "stored": (
        0.99,
        'sum(rate(aegis_events_age_seconds_count[W])) - sum(rate(aegis_events_age_seconds_bucket{le="5"}[W]))',
        "sum(rate(aegis_events_age_seconds_count[W]))",
        "events stored within 5 s of their decision",
    ),
}


class D(yaml.SafeDumper):
    pass


def literal(d, s):
    return d.represent_scalar("tag:yaml.org,2002:str", s, style=">" if len(s) > 90 else None)


D.add_representer(str, literal)

rec, burn = [], []
for name, (objective, bad, total, what) in SLOS.items():
    for w in WINDOWS:
        rec.append(
            {
                "record": f"slo:{name}:error_ratio_{w}",
                "expr": f"({bad.replace('W', w)}) / ({total.replace('W', w)})",
            }
        )
    budget = round(1 - objective, 6)
    for sev, factor, long, short, wait in (
        ("critical", 14.4, "1h", "5m", "2m"),
        ("warning", 6, "6h", "30m", "15m"),
    ):
        limit = round(factor * budget, 6)
        burn.append(
            {
                "alert": f"AegisSLO{name.capitalize()}Burn" + ("Fast" if sev == "critical" else "Slow"),
                "expr": f"slo:{name}:error_ratio_{long} > {limit} and slo:{name}:error_ratio_{short} > {limit}",
                "for": wait,
                "labels": {"severity": sev, "slo": name},
                "annotations": {
                    "summary": f"Objective '{what}' ({objective:.1%}) is using its error budget {factor}x too fast",
                    "description": (
                        f"{{{{ $value | humanizePercentage }}}} failed it over the last {long}, "
                        f"and over the last {short} too; the budget is {budget:.1%}."
                    ),
                    "runbook_url": RUNBOOK + "slo-" + name,
                },
            }
        )


def alert(name, expr, sev, summary, anchor, wait="0m", description=None):
    out = {"alert": name, "expr": expr}
    if wait != "0m":
        out["for"] = wait
    out["labels"] = {"severity": sev}
    out["annotations"] = {"summary": summary, "runbook_url": RUNBOOK + anchor}
    if description:
        out["annotations"]["description"] = description
    return out


alerts = [
    alert(
        "AegisUninspectedRequests",
        'increase(aegis_envoy_requests_total{handled_by="uninspected"}[5m]) > 0',
        "critical",
        "Envoy answered requests that no gateway decided",
        "uninspected-requests",
        description="{{ $value }} in 5 minutes on {{ $labels.instance }}. Decision coverage is no longer 100 %.",
    ),
    alert(
        "AegisGatewaysDown",
        'sum(up{job="gateway"}) == 0 or absent(up{job="gateway"})',
        "critical",
        "No gateway answers: every request is refused",
        "gateways-down",
        "1m",
    ),
    alert(
        "AegisGatewayDown",
        'up{job="gateway"} == 0',
        "warning",
        "Gateway {{ $labels.instance }} does not answer; the others carry its traffic",
        "gateway-down",
        "2m",
    ),
    alert(
        "AegisWorkerDown",
        'up{job=~"pipeline|ml"} == 0',
        "warning",
        "{{ $labels.worker }}{{ $labels.job }} does not answer",
        "worker-down",
        "2m",
    ),
    alert(
        "AegisImportantEventsLost",
        'sum by (cause) (increase(aegis_events_lost_total{kind="important"}[10m])) > 0',
        "critical",
        "Important security events were lost ({{ $labels.cause }})",
        "events-lost",
    ),
    alert(
        "AegisEventsLost",
        'sum by (cause) (increase(aegis_events_lost_total{kind="ordinary"}[10m])) > 0',
        "warning",
        "Ordinary events were dropped ({{ $labels.cause }})",
        "events-lost",
    ),
    alert(
        "AegisDeadLetters",
        "increase(aegis_events_dead_total[15m]) > 0",
        "warning",
        "Events went to the dead letter topic",
        "dead-letters",
    ),
    alert(
        "AegisConsumerLag",
        "max(aegis_events_lag) > 5000",
        "warning",
        "{{ $value }} events wait to be processed",
        "consumer-lag",
        "5m",
    ),
    alert(
        "AegisSpoolFilling",
        "max(aegis_events_spool_ratio) > 0.8",
        "warning",
        "The gateways' event directory is {{ $value | humanizePercentage }} full",
        "spool-filling",
        "1m",
    ),
    alert(
        "AegisSpoolFull",
        "max(aegis_events_spool_ratio) > 0.95",
        "critical",
        "The gateways' event directory is nearly full: events will be lost",
        "spool-filling",
        "1m",
    ),
    alert(
        "AegisPoliciesUnconfirmed",
        'time() - aegis_bundle_last_check_timestamp_seconds{job="gateway"} > 300',
        "warning",
        "Gateway {{ $labels.instance }} has not reached the control plane for {{ $value | humanizeDuration }}",
        "policies-unconfirmed",
        "1m",
    ),
    alert(
        "AegisPoliciesNearMaxAge",
        'time() - aegis_bundle_last_check_timestamp_seconds{job="gateway"} > 2700',
        "critical",
        "Gateway {{ $labels.instance }} is near its policy age limit: critical routes will deny",
        "policies-unconfirmed",
        "1m",
    ),
    alert(
        "AegisBundleFailures",
        'increase(aegis_bundle_failures_total{job="gateway"}[10m]) > 0',
        "warning",
        "Gateway {{ $labels.instance }} failed to fetch or compile policies",
        "bundle-failures",
        "10m",
    ),
    alert(
        "AegisClockDrift",
        "abs(aegis_clock_seconds - timestamp(aegis_clock_seconds)) > 2",
        "warning",
        "{{ $labels.instance }}'s clock is {{ $value | humanizeDuration }} away from Prometheus's",
        "clock-drift",
        "5m",
    ),
    alert(
        "AegisAlertsWithheld",
        "sum by (rule) (increase(aegis_alerts_withheld_total[1h])) > 0",
        "warning",
        "Rule {{ $labels.rule }} reached its hourly alert limit; further alerts are withheld",
        "alerts-withheld",
    ),
    alert(
        "AegisSearchRefused",
        "increase(aegis_search_refused_total[15m]) > 0",
        "warning",
        "Search refused events; they are in the database but not searchable",
        "search-refused",
    ),
    alert(
        "AegisScoringNotReady",
        "aegis_ml_ready == 0",
        "info",
        "The scoring worker is not running; rules continue without model signals",
        "scoring-not-ready",
        "15m",
    ),
    alert(
        "AegisModelDrift",
        "max by (model, feature) (aegis_ml_drift_psi) > 0.25",
        "info",
        "Input {{ $labels.feature }} of model {{ $labels.model }} drifted from training (PSI {{ $value }})",
        "model-drift",
        "30m",
    ),
    alert(
        "AegisWatchdog",
        "vector(1)",
        "none",
        "Always firing: proves that rules are evaluated and alerts delivered",
        "watchdog",
    ),
]


def main() -> None:
    head = "# Written by observability/rules.py. Edit that, not this.\n"
    files = {
        RULES / "slo.yml": {
            "groups": [{"name": "slo-recordings", "rules": rec}, {"name": "slo-burn", "rules": burn}]
        },
        RULES / "alerts.yml": {"groups": [{"name": "aegis", "rules": alerts}]},
    }
    text = {p: head + yaml.dump(g, Dumper=D, sort_keys=False, width=120) for p, g in files.items()}
    runbooks = (ROOT / "docs" / "runbooks.md").read_text(encoding="utf-8")
    anchors = {r["annotations"]["runbook_url"].rsplit("#", 1)[1] for r in burn + alerts}
    missing = sorted(a for a in anchors if f'<a id="{a}"></a>' not in runbooks)
    if missing:
        sys.exit(f"docs/runbooks.md has no section for: {', '.join(missing)}")
    stale = [p for p, t in text.items() if not p.exists() or p.read_text(encoding="utf-8") != t]
    if sys.argv[1:] == ["--check"]:
        if stale:
            sys.exit("out of date, run `dev.py rules`: " + ", ".join(p.name for p in stale))
        return
    for p in stale:
        p.write_text(text[p], encoding="utf-8", newline="\n")
        print(f"wrote {p.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
