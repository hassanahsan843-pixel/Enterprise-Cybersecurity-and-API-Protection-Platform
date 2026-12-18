import { get } from "../api";
import { Bars, type Point } from "../components/Chart";
import { Badge, Status, Tile, useLoad } from "../components/ui";
import { action, count, short, time } from "../format";
import { useLiveTraffic } from "../live";
import { can } from "../nav";
import { useMe } from "../session";
import type { Alert, Minute, Risk } from "../types";

export const SERIES = [
  { key: "ALLOWED", label: "Allowed", fill: "fill-ok" },
  { key: "BLOCKED", label: "Blocked", fill: "fill-bad" },
  { key: "MONITORED", label: "Would block", fill: "fill-warn" },
  { key: "CHALLENGED", label: "Challenged", fill: "fill-info" },
];

export function perMinute(rows: Minute[], since: string, minutes: number): Point[] {
  const start = new Date(since).getTime();
  const points: Point[] = Array.from({ length: minutes }, (_, i) => ({
    label: time(new Date(start + i * 60_000).toISOString()).slice(0, 5),
    values: {},
  }));
  for (const r of rows) {
    const i = Math.round((new Date(r.minute).getTime() - start) / 60_000);
    const point = points[i];
    if (point) point.values[r.action] = (point.values[r.action] ?? 0) + r.count;
  }
  return points;
}

export function Overview() {
  const me = useMe();
  const { latest, state } = useLiveTraffic();
  const traffic = useLoad(() => get<{ since: string; minutes: number; rows: Minute[] }>("/traffic", { minutes: 60 }), []);
  const seesAlerts = can(me.permissions, "alerts:read");
  const alerts = useLoad(() => (seesAlerts ? get<Alert[]>("/alerts", { status: "open", limit: 8 }) : Promise.resolve([])), [seesAlerts]);
  const risk = useLoad(() => (seesAlerts ? get<Risk[]>("/risk", { limit: 8 }) : Promise.resolve([])), [seesAlerts]);

  const rate = latest ? Object.values(latest.per_second).reduce((a, b) => a + b, 0) : null;
  const blocked = latest ? (latest.per_second.BLOCKED ?? 0) : null;
  const totals = (traffic.data?.rows ?? []).reduce<Record<string, number>>((t, r) => ({ ...t, [r.action]: (t[r.action] ?? 0) + r.count }), {});
  const hour = Object.values(totals).reduce((a, b) => a + b, 0);

  return (
    <>
      <h1>Overview</h1>
      <section className="grid" aria-label="Now">
        <Tile label={`Requests per second · ${state === "live" ? "live" : state}`} value={count(rate)} />
        <Tile label="Blocked per second" value={count(blocked)} tone={blocked ? "bad" : undefined} />
        <Tile label="95th percentile gateway time (ms)" value={count(latest?.p95_latency_ms)} />
        <Tile label="Requests in the last hour" value={count(hour)} />
        <Tile label="Blocked in the last hour" value={count(totals.BLOCKED ?? 0)} tone={totals.BLOCKED ? "bad" : undefined} />
        {seesAlerts && <Tile label="Open alerts (latest)" value={count(alerts.data?.length)} tone={alerts.data?.length ? "warn" : undefined} />}
      </section>
      <section className="panel" aria-labelledby="per-minute">
        <h2 id="per-minute">Requests per minute, last hour</h2>
        <Status loading={traffic.loading} error={traffic.error} />
        {traffic.data && <Bars title="Requests per minute" series={SERIES} points={perMinute(traffic.data.rows, traffic.data.since, traffic.data.minutes)} />}
      </section>
      {seesAlerts && (
        <div className="two">
          <section className="panel" aria-labelledby="open-alerts">
            <h2 id="open-alerts">Open alerts</h2>
            <Status loading={alerts.loading} error={alerts.error} empty={alerts.data?.length === 0} />
            {!!alerts.data?.length && (
              <table>
                <thead>
                  <tr><th>Severity</th><th>Alert</th><th>Who</th><th>Last seen</th></tr>
                </thead>
                <tbody>
                  {alerts.data.map((a) => (
                    <tr key={a.id}>
                      <td><Badge value={a.severity} /></td>
                      <td>{short(a.title, 48)}</td>
                      <td className="mono">{short(a.entity_id, 24)}</td>
                      <td>{time(a.last_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
          <section className="panel" aria-labelledby="riskiest">
            <h2 id="riskiest">Highest risk now</h2>
            <Status loading={risk.loading} error={risk.error} empty={risk.data?.length === 0} />
            {!!risk.data?.length && (
              <table>
                <thead>
                  <tr><th>Who</th><th>Score</th></tr>
                </thead>
                <tbody>
                  {risk.data.map((r) => (
                    <tr key={`${r.entity_kind}:${r.entity_id}`}>
                      <td className="mono">{r.entity_kind}: {short(r.entity_id, 28)}</td>
                      <td><span className={r.score >= 70 ? "bad" : r.score >= 40 ? "warn" : ""}>{r.score}</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
        </div>
      )}
      <p className="muted">Decisions are counted from stored security events: {Object.keys(totals).map((k) => `${action(k)} ${count(totals[k])}`).join(" · ") || "none yet"}.</p>
    </>
  );
}
