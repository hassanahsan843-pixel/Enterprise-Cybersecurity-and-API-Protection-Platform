import { useState } from "react";
import { ApiError, get, send } from "../api";
import { Badge, Drawer, Fields, Status, useLoad } from "../components/ui";
import { count, short, when } from "../format";
import { can } from "../nav";
import { useMe } from "../session";
import type { Alert, Risk } from "../types";
import { NewIncident } from "./Incidents";

type StatusFilter = "" | "open" | "acknowledged" | "closed";

function Handle({ alert, done }: { alert: Alert; done: () => void }) {
  const [status, setStatus] = useState<Alert["status"]>(alert.status === "open" ? "acknowledged" : "closed");
  const [resolution, setResolution] = useState("true_positive");
  const [comment, setComment] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function save() {
    setBusy(true);
    setError(null);
    try {
      await send("PUT", `/alerts/${encodeURIComponent(alert.id)}/status`, {
        status,
        resolution: status === "closed" ? resolution : null,
        comment: comment || null,
      });
      done();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Could not save");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="panel" onSubmit={(e) => { e.preventDefault(); void save(); }} aria-label="Handle this alert">
      <h2>Handle</h2>
      <div className="toolbar">
        <label>
          Status
          <select value={status} onChange={(e) => setStatus(e.target.value as Alert["status"])}>
            <option value="open">Open</option>
            <option value="acknowledged">Acknowledged</option>
            <option value="closed">Closed</option>
          </select>
        </label>
        {status === "closed" && (
          <label>
            Result
            <select value={resolution} onChange={(e) => setResolution(e.target.value)}>
              <option value="true_positive">A real attack</option>
              <option value="false_positive">A false alarm</option>
              <option value="harmless">Real, but harmless</option>
            </select>
          </label>
        )}
        <label style={{ flex: 1 }}>
          Comment
          <input value={comment} maxLength={2000} onChange={(e) => setComment(e.target.value)} />
        </label>
        <button className="primary" type="submit" disabled={busy}>Save</button>
      </div>
      {error && <p className="error" role="alert">{error}</p>}
    </form>
  );
}

export function Threats() {
  const me = useMe();
  const [status, setStatus] = useState<StatusFilter>("open");
  const [severity, setSeverity] = useState("");
  const alerts = useLoad(() => get<Alert[]>("/alerts", { status, severity, limit: 100 }), [status, severity]);
  const risk = useLoad(() => get<Risk[]>("/risk", { limit: 20 }), []);
  const [open, setOpen] = useState<Alert | null>(null);
  const writes = can(me.permissions, "alerts:write");

  return (
    <>
      <h1>Threat detection</h1>
      <div className="toolbar">
        <label>
          Status
          <select value={status} onChange={(e) => setStatus(e.target.value as StatusFilter)}>
            <option value="">Any</option>
            <option value="open">Open</option>
            <option value="acknowledged">Acknowledged</option>
            <option value="closed">Closed</option>
          </select>
        </label>
        <label>
          Severity
          <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">Any</option>
            {["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((s) => <option key={s}>{s}</option>)}
          </select>
        </label>
        <button onClick={() => { alerts.reload(); risk.reload(); }}>Refresh</button>
      </div>
      <div className="two">
        <section aria-labelledby="alert-list">
          <h2 id="alert-list">Alerts, most recently active first</h2>
          <Status loading={alerts.loading} error={alerts.error} empty={alerts.data?.length === 0} />
          {!!alerts.data?.length && (
            <div className="table-wrap">
              <table aria-label="Alerts">
                <thead>
                  <tr><th>Severity</th><th>Alert</th><th>Who</th><th>Events</th><th>Confidence</th><th>Status</th><th>Last seen</th></tr>
                </thead>
                <tbody>
                  {alerts.data.map((a) => (
                    <tr key={a.id} className="clickable" tabIndex={0} onClick={() => setOpen(a)} onKeyDown={(k) => { if (k.key === "Enter") { k.preventDefault(); setOpen(a); } }}>
                      <td><Badge value={a.severity} /></td>
                      <td>{short(a.title, 52)}</td>
                      <td className="mono">{a.entity_kind}: {short(a.entity_id, 24)}</td>
                      <td>{count(a.event_count)}</td>
                      <td>{a.confidence}%</td>
                      <td><Badge value={a.status} /></td>
                      <td>{when(a.last_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
        <section aria-labelledby="risk-list">
          <h2 id="risk-list">Risk now (fades by half every 15 minutes)</h2>
          <Status loading={risk.loading} error={risk.error} empty={risk.data?.length === 0} />
          {!!risk.data?.length && (
            <table aria-label="Risk scores">
              <thead><tr><th>Who</th><th>Score</th></tr></thead>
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
          <p className="muted">A risk score can only add refusals. It never allows a request that policy refuses.</p>
        </section>
      </div>
      {open && (
        <Drawer title={short(open.title, 60)} onClose={() => setOpen(null)}>
          {writes && <Handle alert={open} done={() => { setOpen(null); alerts.reload(); }} />}
          {can(me.permissions, "incidents:write") && <NewIncident alertIds={[open.id]} />}
          <Fields record={open} />
        </Drawer>
      )}
    </>
  );
}
