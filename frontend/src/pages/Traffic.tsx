import { useState } from "react";
import { Badge, Drawer, Fields } from "../components/ui";
import { action, count, short, time } from "../format";
import { useLiveTraffic } from "../live";
import type { SecurityEvent } from "../types";

export function Traffic() {
  const { latest, rows, state, setPaused } = useLiveTraffic();
  const [paused, pause] = useState(false);
  const [open, setOpen] = useState<SecurityEvent | null>(null);
  const label = { connecting: "Connecting…", live: "Live", offline: "Reconnecting…", ended: "Ended: reload the page to continue" }[state];

  return (
    <>
      <h1>Traffic monitor</h1>
      <div className="toolbar">
        <span role="status">
          <span className={`live-dot ${state === "live" && !paused ? "on" : ""}`} aria-hidden="true" />
          {paused ? "Paused" : label}
        </span>
        <button
          onClick={() => {
            setPaused(!paused);
            pause(!paused);
          }}
          aria-pressed={paused}
        >
          {paused ? "Resume" : "Pause"}
        </button>
      </div>
      <section className="grid" aria-label="Rates over the last ten seconds">
        {["ALLOWED", "BLOCKED", "MONITORED", "CHALLENGED"].map((k) => (
          <div className="panel tile" key={k}>
            <div className="value">{count(latest?.per_second[k] ?? 0)}</div>
            <div className="label">{action(k)} per second</div>
          </div>
        ))}
        <div className="panel tile">
          <div className="value">{count(latest?.p95_latency_ms)}</div>
          <div className="label">95th percentile gateway time (ms)</div>
        </div>
      </section>
      <p className="muted">
        Rates are counted from every stored event. The table shows a sample of up to ten events a second, newest first.
      </p>
      <div className="table-wrap">
        <table aria-label="Sampled live events">
          <thead>
            <tr>
              <th>Time</th><th>Decision</th><th>Reason</th><th>Method</th><th>Route</th><th>Status</th><th>Who</th><th>Source</th><th>ms</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((e) => (
              <tr key={e.event_id} className="clickable" tabIndex={0} onClick={() => setOpen(e)} onKeyDown={(k) => { if (k.key === "Enter") { k.preventDefault(); setOpen(e); } }}>
                <td>{time(e.occurred_at)}</td>
                <td><Badge value={e.action} label={action(e.action)} /></td>
                <td>{short(e.reason_code, 28)}</td>
                <td>{e.http_method ?? "–"}</td>
                <td className="mono">{short(e.route, 40)}</td>
                <td>{e.status_code ?? "–"}</td>
                <td className="mono">{short(e.principal_id, 24)}</td>
                <td className="mono">{e.source_ip ?? "–"}</td>
                <td>{e.latency_us === null ? "–" : count(e.latency_us / 1000)}</td>
              </tr>
            ))}
            {rows.length === 0 && (
              <tr><td colSpan={9} className="muted">No events yet.</td></tr>
            )}
          </tbody>
        </table>
      </div>
      {open && (
        <Drawer title="Event" onClose={() => setOpen(null)}>
          <Fields record={open} />
        </Drawer>
      )}
    </>
  );
}
