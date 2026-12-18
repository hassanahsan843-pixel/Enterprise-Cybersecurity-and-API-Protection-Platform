import { useState } from "react";
import { get, send, sendText } from "../api";
import { Status, Tile, useLoad } from "../components/ui";
import { Json, Table, Tabs, useAction } from "../components/Table";
import { count, short, when } from "../format";
import { can } from "../nav";
import { useMe } from "../session";

type Api = { id: string; name: string; upstream: string; owner_team: string | null; environment: string; classification: string; updated_at: string; discovery_until: string | null };
type Drift = { documented: Route[]; undocumented: Route[] };
type Route = { method: string; path: string; route_class?: string; deprecated?: boolean; state?: string; requests?: number; last_used?: string | null };
type Posture = { score: number; deductions: { reason: string; points: number; where: string[]; count: number; remedy: string }[]; history: { day: string; score: number }[] };
type Spec = { version: number; sha256: string; created_by: string; created_at: string };
type Sensitive = Record<string, unknown>;

function NewApi({ done }: { done: (api: Api) => void }) {
  const upstreams = useLoad(() => get<{ name: string; host: string; port: number }[]>("/upstreams"), []);
  const [name, setName] = useState("");
  const [upstream, setUpstream] = useState("");
  const [owner, setOwner] = useState("");
  const [environment, setEnvironment] = useState("development");
  const [classification, setClassification] = useState("internal");
  const act = useAction();
  const chosen = upstream || upstreams.data?.[0]?.name || "";
  return (
    <form className="panel" aria-label="Register an API" onSubmit={(e) => {
      e.preventDefault();
      void act.run(async () => {
        const made = await send<Api>("POST", "/apis", { name, upstream: chosen, owner_team: owner || null, environment, classification });
        if (made) done(made);
      });
    }}>
      <h2>Register an API</h2>
      <div className="toolbar">
        <label>Name<input required maxLength={120} value={name} onChange={(e) => setName(e.target.value)} /></label>
        <label>Backend
          <select value={chosen} onChange={(e) => setUpstream(e.target.value)}>
            {(upstreams.data ?? []).map((u) => <option key={u.name} value={u.name}>{u.name}</option>)}
          </select>
        </label>
        <label>Owner team<input maxLength={120} value={owner} onChange={(e) => setOwner(e.target.value)} /></label>
        <label>Environment
          <select value={environment} onChange={(e) => setEnvironment(e.target.value)}>
            {["development", "staging", "production"].map((v) => <option key={v}>{v}</option>)}
          </select>
        </label>
        <label>Classification
          <select value={classification} onChange={(e) => setClassification(e.target.value)}>
            {["public", "internal", "confidential"].map((v) => <option key={v}>{v}</option>)}
          </select>
        </label>
      </div>
      <p className="muted">Backends are added by the platform's administrators. Gateways route to an API once it has a specification.</p>
      <button className="primary" type="submit" disabled={act.busy || !chosen}>Register</button>
      {act.error}
    </form>
  );
}

function ImportSpec({ api, done }: { api: Api; done: () => void }) {
  const [text, setText] = useState("");
  const [result, setResult] = useState<string | null>(null);
  const act = useAction(done);
  return (
    <form aria-label="Import an OpenAPI specification" onSubmit={(e) => {
      e.preventDefault();
      void act.run(async () => {
        const made = await sendText<{ version: number; endpoints: number }>(`/apis/${api.id}/import-openapi`, text);
        setResult(`Imported as version ${made.version}, with ${made.endpoints} endpoints.`);
        setText("");
      });
    }}>
      <label className="muted">OpenAPI 3 document, JSON or YAML, at most 2 MB
        <textarea rows={8} className="mono" spellCheck={false} required value={text} onChange={(e) => setText(e.target.value)} />
      </label>
      <div className="toolbar">
        <label className="muted">or a file <input type="file" accept=".json,.yaml,.yml" onChange={async (e) => setText(await e.target.files?.[0]?.text() ?? "")} /></label>
        <button className="primary" type="submit" disabled={act.busy || !text}>Import</button>
      </div>
      {result && <p className="ok" role="status">{result}</p>}
      {act.error}
    </form>
  );
}

function ApiDetail({ api }: { api: Api }) {
  const me = useMe();
  const [tab, setTab] = useState("posture");
  const posture = useLoad(() => get<Posture>(`/apis/${api.id}/posture`), [api.id]);
  const drift = useLoad(() => get<Drift>(`/apis/${api.id}/drift`), [api.id]);
  const specs = useLoad(() => get<Spec[]>(`/apis/${api.id}/specifications`), [api.id]);
  const sensitive = useLoad(() => get<Sensitive[]>(`/apis/${api.id}/sensitive-data`), [api.id]);
  const score = posture.data?.score;

  return (
    <section className="panel" aria-labelledby="api-detail">
      <h2 id="api-detail">{api.name}</h2>
      <div className="grid">
        <Tile label="Posture score" value={count(score)} tone={score === undefined ? undefined : score >= 80 ? "ok" : score >= 50 ? "warn" : "bad"} />
        <Tile label="Documented endpoints" value={count(drift.data?.documented.length)} />
        <Tile label="Seen but undocumented" value={count(drift.data?.undocumented.length)} tone={drift.data?.undocumented.length ? "bad" : undefined} />
        <Tile label="Specification versions" value={count(specs.data?.length)} />
      </div>
      <Tabs tabs={[["posture", "Posture"], ["endpoints", "Endpoints"], ["sensitive", "Sensitive data"], ["specs", "Specifications"]]} current={tab} onChange={setTab} />
      {tab === "posture" && (
        <>
          <Status loading={posture.loading} error={posture.error} />
          {posture.data && (
            <Table label="What lowers the score" rowKey={(d) => d.reason} rows={posture.data.deductions} empty="Nothing lowers the score."
              columns={[
                { label: "Reason", value: (d) => d.reason },
                { label: "Points", value: (d) => `−${d.points}` },
                { label: "Where", value: (d) => short(d.where.join(", "), 60), mono: true },
                { label: "What to do", value: (d) => d.remedy },
              ]} />
          )}
        </>
      )}
      {tab === "endpoints" && drift.data && (
        <Table label="Endpoints" rowKey={(r) => `${r.method} ${r.path}`} rows={[...drift.data.undocumented.map((r) => ({ ...r, state: "undocumented" })), ...drift.data.documented]}
          columns={[
            { label: "Method", value: (r) => r.method },
            { label: "Path", value: (r) => r.path, mono: true },
            { label: "Class", value: (r) => r.route_class ?? "–" },
            { label: "State", value: (r) => <span className={r.state === "undocumented" || r.state === "deprecated_in_use" ? "bad" : r.state === "unused" ? "warn" : ""}>{r.state ?? "–"}</span> },
            { label: "Requests", value: (r) => count(r.requests ?? 0) },
            { label: "Last used", value: (r) => when(r.last_used) },
          ]} />
      )}
      {tab === "sensitive" && (sensitive.data?.length ? <Json value={sensitive.data} /> : <p className="muted">No sensitive data seen in replies.</p>)}
      {tab === "specs" && specs.data && (
        <Table label="Specifications" rowKey={(s) => String(s.version)} rows={specs.data}
          columns={[
            { label: "Version", value: (s) => s.version },
            { label: "SHA-256", value: (s) => s.sha256.slice(0, 16), mono: true },
            { label: "By", value: (s) => s.created_by },
            { label: "At", value: (s) => when(s.created_at) },
          ]} />
      )}
      {tab === "specs" && can(me.permissions, "apis:write") && (
        <ImportSpec api={api} done={() => { specs.reload(); drift.reload(); posture.reload(); }} />
      )}
    </section>
  );
}

export function Inventory() {
  const me = useMe();
  const apis = useLoad(() => get<Api[]>("/apis"), []);
  const [open, setOpen] = useState<Api | null>(null);
  const [adding, setAdding] = useState(false);
  return (
    <>
      <h1>API inventory</h1>
      <p className="muted">Every API this organisation registered, what its specification says, and what traffic shows.</p>
      {can(me.permissions, "apis:write") && (
        <div className="toolbar"><button aria-expanded={adding} onClick={() => setAdding(!adding)}>Register an API</button></div>
      )}
      {adding && <NewApi done={(made) => { setAdding(false); apis.reload(); setOpen(made); }} />}
      <Status loading={apis.loading} error={apis.error} />
      {apis.data && (
        <Table label="APIs" rowKey={(a) => a.id} rows={apis.data} onOpen={setOpen}
          columns={[
            { label: "Name", value: (a) => a.name },
            { label: "Backend", value: (a) => a.upstream, mono: true },
            { label: "Owner", value: (a) => a.owner_team ?? "–" },
            { label: "Environment", value: (a) => a.environment },
            { label: "Classification", value: (a) => a.classification },
            { label: "Learning", value: (a) => (a.discovery_until && new Date(a.discovery_until) > new Date() ? `until ${when(a.discovery_until)}` : "off") },
            { label: "Changed", value: (a) => when(a.updated_at) },
          ]} />
      )}
      {open && <ApiDetail key={open.id} api={open} />}
    </>
  );
}
