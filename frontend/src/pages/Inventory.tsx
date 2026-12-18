import { useState } from "react";
import { get } from "../api";
import { Status, Tile, useLoad } from "../components/ui";
import { Json, Table, Tabs } from "../components/Table";
import { count, short, when } from "../format";

type Api = { id: string; name: string; upstream: string; owner_team: string | null; environment: string; classification: string; updated_at: string; discovery_until: string | null };
type Drift = { documented: Route[]; undocumented: Route[] };
type Route = { method: string; path: string; route_class?: string; deprecated?: boolean; state?: string; requests?: number; last_used?: string | null };
type Posture = { score: number; deductions: { reason: string; points: number; where: string[]; count: number; remedy: string }[]; history: { day: string; score: number }[] };
type Spec = { version: number; sha256: string; created_by: string; created_at: string };
type Sensitive = Record<string, unknown>;

function ApiDetail({ api }: { api: Api }) {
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
    </section>
  );
}

export function Inventory() {
  const apis = useLoad(() => get<Api[]>("/apis"), []);
  const [open, setOpen] = useState<Api | null>(null);
  return (
    <>
      <h1>API inventory</h1>
      <p className="muted">Every API this organisation registered, what its specification says, and what traffic shows.</p>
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
