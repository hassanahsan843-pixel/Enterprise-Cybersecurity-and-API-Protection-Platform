import { useState, type FormEvent } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { ApiError, get, send } from "../api";
import { IncidentGraph } from "../components/Graph";
import { Badge, Status, useLoad } from "../components/ui";
import { short, when } from "../format";
import { can } from "../nav";
import { useMe } from "../session";
import type { Incident, IncidentDetail, ResponseAction } from "../types";

const STATUSES = ["open", "investigating", "contained", "resolved", "closed"] as const;
const SEVERITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
const RESPONSE_KINDS: Record<string, string> = {
  block_ip: "Block an address for a time",
  revoke_subject: "Refuse every token a user holds now",
  revoke_session: "Refuse a session's tokens",
  revoke_token: "Refuse one token (its ID)",
  revoke_credential: "Revoke an API key (its ID)",
};
const STATUS_TONE: Record<string, string> = {
  open: "open", investigating: "acknowledged", contained: "acknowledged", resolved: "closed", closed: "closed",
};

function message(e: unknown): string {
  return e instanceof ApiError ? e.message : "Something went wrong";
}

export function NewIncident({ alertIds = [], onDone }: { alertIds?: string[]; onDone?: (id: string) => void }) {
  const navigate = useNavigate();
  const [title, setTitle] = useState("");
  const [severity, setSeverity] = useState("HIGH");
  const [summary, setSummary] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    try {
      const made = await send<Incident>("POST", "/incidents", { title, severity, summary, alert_ids: alertIds });
      if (made) (onDone ?? ((id: string) => navigate(`/incidents/${id}`)))(made.id);
    } catch (err) {
      setError(message(err));
    }
  }

  return (
    <form className="panel" onSubmit={submit} aria-label="Open an incident">
      <h2>Open an incident{alertIds.length ? ` from ${alertIds.length} alert${alertIds.length > 1 ? "s" : ""}` : ""}</h2>
      <div className="toolbar">
        <label style={{ flex: 1 }}>
          Title
          <input required minLength={3} maxLength={200} value={title} onChange={(e) => setTitle(e.target.value)} />
        </label>
        <label>
          Severity
          <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
            {SEVERITIES.map((s) => <option key={s}>{s}</option>)}
          </select>
        </label>
      </div>
      <div className="toolbar">
        <label style={{ flex: 1 }}>
          Summary
          <textarea rows={3} maxLength={5000} value={summary} onChange={(e) => setSummary(e.target.value)} />
        </label>
      </div>
      <button className="primary" type="submit">Open</button>
      {error && <p className="error" role="alert">{error}</p>}
    </form>
  );
}

export function Incidents() {
  const me = useMe();
  const [status, setStatus] = useState("");
  const [creating, setCreating] = useState(false);
  const list = useLoad(() => get<Incident[]>("/incidents", { status, limit: 100 }), [status]);
  const navigate = useNavigate();

  return (
    <>
      <h1>Incidents</h1>
      <div className="toolbar">
        <label>
          Status
          <select value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">Any</option>
            {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </label>
        {can(me.permissions, "incidents:write") && (
          <button onClick={() => setCreating(!creating)} aria-expanded={creating}>New incident</button>
        )}
      </div>
      {creating && <NewIncident />}
      <Status loading={list.loading} error={list.error} empty={list.data?.length === 0} />
      {!!list.data?.length && (
        <div className="table-wrap">
          <table aria-label="Incidents">
            <thead>
              <tr><th>Severity</th><th>Title</th><th>Status</th><th>Alerts</th><th>Assignee</th><th>Opened</th><th>Changed</th></tr>
            </thead>
            <tbody>
              {list.data.map((i) => (
                <tr key={i.id} className="clickable" tabIndex={0} onClick={() => navigate(`/incidents/${i.id}`)} onKeyDown={(k) => { if (k.key === "Enter") { k.preventDefault(); navigate(`/incidents/${i.id}`); } }}>
                  <td><Badge value={i.severity} /></td>
                  <td>{short(i.title, 60)}</td>
                  <td><Badge value={STATUS_TONE[i.status] ?? "info"} label={i.status} /></td>
                  <td>{i.alert_count ?? 0}</td>
                  <td>{short(i.assignee, 30)}</td>
                  <td>{when(i.created_at)}</td>
                  <td>{when(i.updated_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

function Evidence({ incident }: { incident: IncidentDetail }) {
  const verify = useLoad(() => get<{ intact: boolean; entries: number }>(`/incidents/${incident.id}/evidence/verify`), [incident.evidence.length]);
  return (
    <section className="panel" aria-labelledby="evidence">
      <h2 id="evidence">Evidence and history</h2>
      <p className={verify.data?.intact === false ? "error" : "muted"} role="status">
        {verify.data
          ? verify.data.intact
            ? `Chain intact: ${verify.data.entries} entries, each sealed with the hash of the one before.`
            : "The chain is broken: an entry was changed or removed."
          : "Checking the chain…"}
      </p>
      <ol className="timeline">
        {incident.evidence.map((e) => (
          <li key={e.id}>
            <div className="muted">
              {when(e.added_at)} · {e.kind} · {e.added_by} · <span className="mono" title={e.hash}>{e.hash.slice(0, 12)}</span>
            </div>
            <pre className="evidence">{typeof e.body.note === "string" ? e.body.note : JSON.stringify(e.body, null, 2)}</pre>
          </li>
        ))}
      </ol>
    </section>
  );
}

function Responses({ incident, reload }: { incident: IncidentDetail; reload: () => void }) {
  const me = useMe();
  const [kind, setKind] = useState("block_ip");
  const [target, setTarget] = useState("");
  const [minutes, setMinutes] = useState(60);
  const [reason, setReason] = useState("");
  const [error, setError] = useState<string | null>(null);
  const writes = can(me.permissions, "incidents:write") && incident.status !== "closed";
  const approves = can(me.permissions, "responses:approve");

  async function act(fn: () => Promise<unknown>) {
    setError(null);
    try {
      await fn();
      reload();
    } catch (e) {
      setError(message(e));
    }
  }
  const path = (r: ResponseAction, verb: string) => `/incidents/${incident.id}/responses/${r.id}/${verb}`;

  return (
    <section className="panel" aria-labelledby="responses">
      <h2 id="responses">Response</h2>
      <p className="muted">One person proposes, another approves. An approved response takes effect at the gateways within seconds.</p>
      {incident.responses.length > 0 && (
        <div className="table-wrap">
        <table aria-label="Response actions">
          <thead>
            <tr><th>Action</th><th>Target</th><th>State</th><th>Proposed by</th><th>Decided by</th><th></th></tr>
          </thead>
          <tbody>
            {incident.responses.map((r) => (
              <tr key={r.id}>
                <td>{RESPONSE_KINDS[r.kind] ?? r.kind}{r.minutes ? ` (${r.minutes} min)` : ""}</td>
                <td className="mono">{short(r.target, 40)}</td>
                <td><Badge value={r.state === "executed" ? "closed" : r.state === "proposed" ? "acknowledged" : "info"} label={r.state} /></td>
                <td>{r.proposed_by}</td>
                <td>{r.decided_by ?? "–"}</td>
                <td>
                  {r.state === "proposed" && approves && r.proposed_by !== me.subject && (
                    <>
                      <button className="primary" onClick={() => act(() => send("POST", path(r, "approve"), {}))}>Approve</button>{" "}
                      <button onClick={() => act(() => send("POST", path(r, "reject"), {}))}>Reject</button>
                    </>
                  )}
                  {r.state === "proposed" && r.proposed_by === me.subject && (
                    <button onClick={() => act(() => send("POST", path(r, "cancel")))}>Withdraw</button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        </div>
      )}
      {writes && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void act(async () => {
              await send("POST", `/incidents/${incident.id}/responses`, {
                kind, target, reason, minutes: kind === "block_ip" ? minutes : null,
              });
              setTarget("");
              setReason("");
            });
          }}
          aria-label="Propose a response"
        >
          <div className="toolbar" style={{ marginTop: 12 }}>
            <label>
              Action
              <select value={kind} onChange={(e) => setKind(e.target.value)}>
                {Object.entries(RESPONSE_KINDS).map(([k, label]) => <option key={k} value={k}>{label}</option>)}
              </select>
            </label>
            <label>
              Target
              <input required maxLength={256} value={target} onChange={(e) => setTarget(e.target.value)} placeholder={kind === "block_ip" ? "198.51.100.7 or /24" : ""} />
            </label>
            {kind === "block_ip" && (
              <label>
                Minutes
                <input type="number" min={5} max={10080} value={minutes} onChange={(e) => setMinutes(Number(e.target.value))} style={{ width: 90 }} />
              </label>
            )}
            <label style={{ flex: 1 }}>
              Reason
              <input required minLength={10} maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} />
            </label>
            <button type="submit">Propose</button>
          </div>
        </form>
      )}
      {error && <p className="error" role="alert">{error}</p>}
    </section>
  );
}

function Manage({ incident, reload }: { incident: IncidentDetail; reload: () => void }) {
  const [status, setStatus] = useState<string>(incident.status);
  const [resolution, setResolution] = useState("true_positive");
  const [assignee, setAssignee] = useState(incident.assignee ?? "");
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function save(body: Record<string, unknown>) {
    setError(null);
    try {
      await send("PUT", `/incidents/${incident.id}`, body);
      reload();
    } catch (e) {
      setError(message(e));
    }
  }
  async function addNote() {
    setError(null);
    try {
      await send("POST", `/incidents/${incident.id}/evidence`, { kind: "note", note });
      setNote("");
      reload();
    } catch (e) {
      setError(message(e));
    }
  }

  return (
    <section className="panel" aria-labelledby="manage">
      <h2 id="manage">Handle</h2>
      <div className="toolbar">
        <label>
          Status
          <select value={status} onChange={(e) => setStatus(e.target.value)}>
            {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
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
        <label>
          Assignee
          <input maxLength={200} value={assignee} onChange={(e) => setAssignee(e.target.value)} />
        </label>
        <button
          className="primary"
          onClick={() => save({ status, assignee: assignee || null, ...(status === "closed" ? { resolution } : {}) })}
        >
          Save
        </button>
      </div>
      {incident.status !== "closed" && (
        <div className="toolbar">
          <label style={{ flex: 1 }}>
            Note for the record
            <input maxLength={10000} value={note} onChange={(e) => setNote(e.target.value)} />
          </label>
          <button disabled={!note.trim()} onClick={addNote}>Add note</button>
        </div>
      )}
      {error && <p className="error" role="alert">{error}</p>}
    </section>
  );
}

export function IncidentView() {
  const { id = "" } = useParams();
  const me = useMe();
  const detail = useLoad(() => get<IncidentDetail>(`/incidents/${encodeURIComponent(id)}`), [id]);
  const incident = detail.data;

  return (
    <>
      <p><Link to="/incidents">← Incidents</Link></p>
      <Status loading={detail.loading && !incident} error={detail.error} />
      {incident && (
        <>
          <h1>{incident.title}</h1>
          <div className="toolbar">
            <Badge value={incident.severity} />
            <Badge value={STATUS_TONE[incident.status] ?? "info"} label={incident.status} />
            <span className="muted">Opened {when(incident.created_at)} by {incident.created_by}</span>
          </div>
          {incident.summary && <p className="wrap-text">{incident.summary}</p>}
          {can(me.permissions, "incidents:write") && <Manage incident={incident} reload={detail.reload} />}
          <section className="panel" aria-labelledby="linked">
            <h2 id="linked">Alerts</h2>
            {incident.alerts.length === 0 ? (
              <p className="muted">No alerts linked.</p>
            ) : (
              <table aria-label="Linked alerts">
                <thead><tr><th>Severity</th><th>Alert</th><th>Who</th><th>Events</th><th>Last seen</th></tr></thead>
                <tbody>
                  {incident.alerts.map((a) => (
                    <tr key={a.id}>
                      <td><Badge value={a.severity} /></td>
                      <td>{short(a.title, 60)}</td>
                      <td className="mono">{a.entity_kind}: {short(a.entity_id, 28)}</td>
                      <td>{a.event_count}</td>
                      <td>{when(a.last_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
          <IncidentGraph incident={incident.id} />
          <Responses incident={incident} reload={detail.reload} />
          <Evidence incident={incident} />
        </>
      )}
    </>
  );
}
