"""Write the Grafana dashboards from short panel lists.

Run by `dev.py rules`; `dev.py lint` fails when the committed files differ, and
checks every query with promtool. Labels are tenant- and route-free on purpose
(plan section 11.3): user IDs and raw paths would overwhelm Prometheus.
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "observability" / "grafana" / "dashboards"
SOURCE = {"type": "prometheus", "uid": "prometheus"}


def q(expr: str, legend: str = "") -> dict:
    return {"expr": expr, "legendFormat": legend}


def quantiles(metric: str, by: str = "") -> list[dict]:
    group = f"le{', ' + by if by else ''}"
    tag = f" {{{{{by}}}}}" if by else ""
    return [
        q(f"histogram_quantile({p}, sum by ({group}) (rate({metric}_bucket[5m])))", f"p{int(p * 100)}{tag}")
        for p in (0.5, 0.95, 0.99)
    ]


def panel(title: str, targets: list[dict], kind: str = "timeseries", unit: str = "short", width: int = 12,
          description: str = "", thresholds: list | None = None) -> dict:  # fmt: skip
    out = {
        "type": kind, "title": title, "description": description, "datasource": SOURCE,
        "gridPos": {"w": width, "h": 8 if kind != "stat" else 5},
        "targets": [{**t, "refId": chr(65 + i), "datasource": SOURCE} for i, t in enumerate(targets)],
        "fieldConfig": {"defaults": {"unit": unit}, "overrides": []},
        "options": {},
    }  # fmt: skip
    if thresholds:
        out["fieldConfig"]["defaults"]["thresholds"] = {
            "mode": "absolute", "steps": [{"color": c, "value": v} for v, c in thresholds]}  # fmt: skip
        out["fieldConfig"]["defaults"]["color"] = {"mode": "thresholds"}
    if kind == "stat":
        out["options"] = {
            "reduceOptions": {"calcs": ["lastNotNull"]},
            "colorMode": "background",
            "graphMode": "none",
        }
    if kind == "table":
        out["targets"][0]["format"] = "table"
        out["targets"][0]["instant"] = True
    return out


def row(title: str) -> dict:
    return {"type": "row", "title": title, "collapsed": False, "gridPos": {"w": 24, "h": 1}, "panels": []}


SLOS = {
    "decided": ("Answered with a decision", 0.999),
    "fast": ("Decided within 15 ms", 0.99),
    "detected": ("Alert within 2 s", 0.99),
    "stored": ("Event stored within 5 s", 0.99),
}

DASHBOARDS = {
    "overview": ("Aegis: service objectives", [
        row("Objectives, last hour: share of events that met the objective"),
        *[panel(f"{label} (objective {goal:.1%})", [q(f"1 - slo:{name}:error_ratio_1h")], "stat", "percentunit", 6,
                thresholds=[(None, "red"), (goal, "green")]) for name, (label, goal) in SLOS.items()],
        row("Error budget burn: 1 means exactly on budget; the fast alert fires above 14.4"),
        *[panel(label, [q(f"slo:{name}:error_ratio_5m / {round(1 - goal, 6)}", "5 min"),
                        q(f"slo:{name}:error_ratio_1h / {round(1 - goal, 6)}", "1 hour"),
                        q(f"slo:{name}:error_ratio_6h / {round(1 - goal, 6)}", "6 hours")], width=6)
          for name, (label, goal) in SLOS.items()],
        row("Now"),
        panel("Firing alerts", [q('ALERTS{alertstate="firing", alertname!="AegisWatchdog"}')], "table", width=16),
        panel("Targets up", [q("up", "{{job}} {{instance}}")], "stat", width=8, thresholds=[(None, "red"), (1, "green")]),
    ]),
    "gateway": ("Aegis: gateway", [
        row("Coverage: every request Envoy handled, by who handled it. 'uninspected' must stay at 0"),
        panel("Requests by handler", [q("sum by (handled_by) (rate(aegis_envoy_requests_total[1m]))", "{{handled_by}}")], unit="reqps"),
        panel("Decisions by outcome", [q("sum by (action) (rate(aegis_decisions_total[1m]))", "{{action}}")], unit="reqps"),
        panel("Denials by reason", [q('topk(10, sum by (reason) (rate(aegis_decisions_total{action!="ALLOWED"}[5m])))', "{{reason}}")], unit="reqps"),
        panel("Time in gateway logic", quantiles("aegis_decision_seconds"), unit="s",
              description="Overhead targets: p50 5 ms, p95 15 ms, p99 30 ms."),
        row("Policies, clocks and the event directory"),
        panel("Since last contact with the control plane", [q("time() - aegis_bundle_last_check_timestamp_seconds{job=\"gateway\"}", "{{instance}}")], unit="s", width=8,
              thresholds=[(None, "green"), (300, "orange"), (2700, "red")]),
        panel("Clock offset from Prometheus", [q("aegis_clock_seconds - timestamp(aegis_clock_seconds)", "{{instance}}")], unit="s", width=8),
        panel("Event directory used", [q("max(aegis_events_spool_ratio)", "used")], unit="percentunit", width=8,
              thresholds=[(None, "green"), (0.8, "orange"), (0.95, "red")]),
        row("Inspection"),
        panel("Firewall (monitor mode)", [q("sum by (result) (rate(aegis_firewall_requests_total[5m]))", "{{result}}")], unit="reqps"),
        panel("Bundle failures", [q("increase(aegis_bundle_failures_total{job=\"gateway\"}[10m])", "{{instance}}")]),
    ]),
    "pipeline": ("Aegis: event pipeline", [
        row("From the gateways"),
        panel("Events", [q("sum(rate(aegis_events_sent_total[1m]))", "sent"),
                         q("sum(rate(aegis_events_spooled_total[1m]))", "saved to disk"),
                         q("sum by (kind, cause) (rate(aegis_events_lost_total[5m]))", "lost {{kind}} {{cause}}")], unit="ops"),
        panel("Waiting in Kafka", [q("max(aegis_events_lag)", "lag")]),
        row("Storage and detection"),
        panel("Decision to storage", quantiles("aegis_events_age_seconds"), unit="s", width=8),
        panel("Last event to alert", quantiles("aegis_detection_seconds"), unit="s", width=8, description="Objective: 99 % within 2 s."),
        panel("Dead letters and retries", [q("increase(aegis_events_dead_total[15m])", "dead letters"),
                                           q("sum(rate(aegis_events_retries_total[5m]))", "retries")], width=8),
        panel("Alerts withheld by the hourly limit", [q("sum by (rule) (increase(aegis_alerts_withheld_total[1h]))", "{{rule}}")]),
        panel("Search", [q("sum(rate(aegis_search_indexed_total[1m]))", "indexed"),
                         q("sum(rate(aegis_search_refused_total[5m]))", "refused")], unit="ops"),
        row("Scoring (optional: the platform works without it)"),
        panel("Scoring worker", [q("aegis_ml_ready", "ready"), q("aegis_ml_models_loaded", "models loaded")], width=8),
        panel("Rows scored", [q("rate(aegis_ml_rows_scored_total[5m])", "scored")], unit="ops", width=8),
        panel("Input drift (PSI)", [q("max by (model, feature) (aegis_ml_drift_psi)", "{{model}} {{feature}}")], width=8,
              thresholds=[(None, "green"), (0.25, "orange")]),
    ]),
}  # fmt: skip


def layout(panels: list[dict]) -> list[dict]:
    """Place panels left to right, wrapping at Grafana's 24 columns."""
    x = y = tallest = 0
    for i, p in enumerate(panels):
        p["id"] = i + 1
        w, h = p["gridPos"]["w"], p["gridPos"]["h"]
        if x + w > 24 or p["type"] == "row":
            x, y, tallest = 0, y + tallest, 0
        p["gridPos"].update({"x": x, "y": y})
        x, tallest = x + w, max(tallest, h)
        if p["type"] == "row":
            x, y, tallest = 0, y + h, 0
    return panels


def build() -> dict[Path, str]:
    files = {}
    for uid, (title, panels) in DASHBOARDS.items():
        board = {
            "uid": f"aegis-{uid}", "title": title, "tags": ["aegis"], "editable": False,
            "schemaVersion": 41, "time": {"from": "now-1h", "to": "now"}, "refresh": "30s",
            "panels": layout(json.loads(json.dumps(panels))),
        }  # fmt: skip
        files[OUT / f"{uid}.json"] = json.dumps(board, indent=1) + "\n"
    return files


def queries() -> list[str]:
    return [t["expr"] for _, panels in DASHBOARDS.values() for p in panels for t in p.get("targets", [])]


def main() -> None:
    files = build()
    if sys.argv[1:] == ["--queries"]:
        # A rules file promtool can parse: one recording rule per query.
        rules = [{"record": f"dashboard:query_{i}", "expr": e} for i, e in enumerate(queries())]
        print(json.dumps({"groups": [{"name": "dashboard-queries", "rules": rules}]}))
        return
    stale = [p for p, t in files.items() if not p.exists() or p.read_text(encoding="utf-8") != t]
    if sys.argv[1:] == ["--check"]:
        if stale:
            sys.exit("out of date, run `dev.py rules`: " + ", ".join(p.name for p in stale))
        return
    for p in stale:
        p.write_text(files[p], encoding="utf-8", newline="\n")
        print(f"wrote {p.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
