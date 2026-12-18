import { useState } from "react";
import { get, send } from "../api";
import { Badge, Drawer, Status, useLoad } from "../components/ui";
import { Json, Table, useAction } from "../components/Table";
import { count, short, when } from "../format";
import { can } from "../nav";
import { useMe } from "../session";

type Prediction = { model: string; model_version: number; entity_kind: string; entity_id: string; window_start: string; score: number; label: string; flagged: boolean; active: boolean };
type Shadow = { name: string; version: number; state: string; windows: number; flagged: number; flagged_with_alert: number; alert_not_flagged: number };
type Model = { id: string; name: string; version: number; sha256: string; output: string; inputs: string[]; classes: string[] | null; threshold: number; dataset: string; code_commit: string; metrics: Record<string, unknown>; state: string; uploaded_by: string; approved_by: string | null; approved_at: string | null; reason: string | null; created_at: string };
type Drift = { computed_at: string; rows: number; psi: Record<string, number>; flagged_share: number };

// For a tenant: what models said about its traffic, and how that compares with its alerts.
export function Analytics() {
  const shadow = useLoad(() => get<Shadow[]>("/ml/shadow"), []);
  const [flaggedOnly, setFlaggedOnly] = useState(true);
  const predictions = useLoad(() => get<Prediction[]>("/ml/predictions", { flagged: flaggedOnly ? "true" : undefined, limit: 200 }), [flaggedOnly]);
  return (
    <>
      <h1>ML analytics</h1>
      <p className="muted">
        Models score each client minute. A model in shadow is only watched; an approved model can add at most 10 points to a risk score, which can only refuse.
        Models were trained on synthetic data: their output here is shown for review, not as measured detection performance.
      </p>
      <section className="panel" aria-labelledby="shadow">
        <h2 id="shadow">Models compared with alerts, last day</h2>
        <Status loading={shadow.loading} error={shadow.error} />
        {shadow.data && (
          <Table label="Models compared with alerts" rowKey={(s) => `${s.name}:${s.version}`} rows={shadow.data} empty="No model has scored this organisation's traffic yet."
            columns={[
              { label: "Model", value: (s) => `${s.name} v${s.version}` },
              { label: "State", value: (s) => <Badge value={s.state === "active" ? "closed" : "acknowledged"} label={s.state} /> },
              { label: "Minutes scored", value: (s) => count(s.windows) },
              { label: "Flagged", value: (s) => count(s.flagged) },
              { label: "Flagged, with an alert", value: (s) => count(s.flagged_with_alert) },
              { label: "Alert, not flagged", value: (s) => count(s.alert_not_flagged) },
            ]} />
        )}
      </section>
      <div className="toolbar">
        <label><input type="checkbox" checked={flaggedOnly} onChange={(e) => setFlaggedOnly(e.target.checked)} /> Flagged minutes only</label>
      </div>
      <Status loading={predictions.loading} error={predictions.error} />
      {predictions.data && (
        <Table label="Predictions" rowKey={(p) => `${p.model}:${p.entity_kind}:${p.entity_id}:${p.window_start}`} rows={predictions.data}
          columns={[
            { label: "Minute", value: (p) => when(p.window_start) },
            { label: "Who", value: (p) => `${p.entity_kind}: ${short(p.entity_id, 30)}`, mono: true },
            { label: "Model", value: (p) => `${p.model} v${p.model_version}` },
            { label: "Score", value: (p) => p.score.toFixed(2) },
            { label: "Label", value: (p) => p.label },
            { label: "Counted", value: (p) => (p.active ? "in risk" : "shadow") },
          ]} />
      )}
    </>
  );
}

function ModelView({ model, done }: { model: Model; done: () => void }) {
  const me = useMe();
  const drift = useLoad(() => get<Drift[]>(`/ml/models/${model.id}/drift`), [model.id]);
  const [reason, setReason] = useState("");
  const act = useAction(done);
  const next: Record<string, string[]> = { candidate: ["shadow", "retired"], shadow: ["active", "retired"], active: ["shadow", "retired"] };
  const latest = drift.data?.[0];
  return (
    <>
      <p className="muted">Registered by {model.uploaded_by} on {when(model.created_at)} from dataset {model.dataset}, code {model.code_commit}. SHA-256 <span className="mono">{model.sha256.slice(0, 16)}</span>.</p>
      {model.approved_by && <p className="muted">Approved by {model.approved_by} on {when(model.approved_at)}.</p>}
      <h2>Drift from training</h2>
      {latest ? (
        <Table label="Drift by input" rowKey={([k]) => k} rows={Object.entries(latest.psi).sort((a, b) => b[1] - a[1])}
          columns={[
            { label: "Input", value: ([k]) => k, mono: true },
            { label: "Population stability", value: ([, v]) => <span className={v > 0.25 ? "bad" : v > 0.1 ? "warn" : ""}>{v.toFixed(3)}</span> },
          ]} />
      ) : <p className="muted">Not measured yet: drift needs 200 scored minutes.</p>}
      <h2>Metrics on the test set</h2>
      <Json value={model.metrics} />
      {can(me.permissions, "models:write") && next[model.state] && (
        <div className="toolbar">
          <label style={{ flex: 1 }}>Reason<input minLength={10} maxLength={1000} value={reason} onChange={(e) => setReason(e.target.value)} /></label>
          {next[model.state]!.map((state) => (
            <button key={state} className={state === "active" ? "primary" : undefined} disabled={act.busy || reason.length < 10 || (state === "active" && model.uploaded_by === me.subject)}
              onClick={() => act.run(() => send("PUT", `/ml/models/${model.id}/state`, { state, reason }))}>
              {state === "active" ? "Approve and activate" : `Move to ${state}`}
            </button>
          ))}
        </div>
      )}
      {model.state === "shadow" && model.uploaded_by === me.subject && <p className="muted">Another platform administrator must activate a model you registered.</p>}
      {act.error}
    </>
  );
}

// For the platform: the registry.
export function Models() {
  const models = useLoad(() => get<Model[]>("/ml/models"), []);
  const [open, setOpen] = useState<Model | null>(null);
  return (
    <>
      <h1>Model registry</h1>
      <p className="muted">Models enter as candidates, are watched in shadow, and are activated by a second person. One model at a time can be active.</p>
      <Status loading={models.loading} error={models.error} />
      {models.data && (
        <Table label="Models" rowKey={(m) => m.id} rows={models.data} onOpen={setOpen}
          columns={[
            { label: "Model", value: (m) => `${m.name} v${m.version}` },
            { label: "State", value: (m) => <Badge value={m.state === "active" ? "closed" : m.state === "retired" ? "info" : "acknowledged"} label={m.state} /> },
            { label: "Output", value: (m) => m.output },
            { label: "Inputs", value: (m) => m.inputs.length },
            { label: "Threshold", value: (m) => m.threshold },
            { label: "Registered", value: (m) => when(m.created_at) },
          ]} />
      )}
      {open && (
        <Drawer title={`${open.name} v${open.version}`} onClose={() => setOpen(null)}>
          <ModelView model={open} done={() => { setOpen(null); models.reload(); }} />
        </Drawer>
      )}
    </>
  );
}
