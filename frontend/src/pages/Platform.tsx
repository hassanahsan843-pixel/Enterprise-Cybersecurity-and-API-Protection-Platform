import { useState } from "react";
import { get, send } from "../api";
import { Badge, Drawer, Fields, Status, Tile, useLoad } from "../components/ui";
import { Table, Tabs, useAction } from "../components/Table";
import { action, count, short, when } from "../format";

type Tenant = { id: string; slug: string; name: string; status: string; created_at: string };
type Member = { id: string; tenant_id: string | null; email: string; role: string; subject: string | null; created_at: string };
type Upstream = { name: string; tenant_id: string; host: string; port: number; created_by: string };
type Health = {
  bundle_seq: number | null;
  gateways: { node_id: string; bundle_seq: number; last_seen: string; current: boolean; silent_s: number; clock_offset_ms: number | null; spool_pct: number | null; gone: boolean }[];
  gateways_ok: boolean;
  search: { status: string; documents?: number };
  database: string;
  database_clock_offset_ms: number;
  clock_ok: boolean;
  clock_limit_ms: number;
  disk_ok: boolean;
  spool_warn_pct: number;
};

const drift = (ms: number | null, limit: number) =>
  ms === null ? "–" : <span className={Math.abs(ms) > limit ? "bad" : ""}>{ms > 0 ? `${ms} ms behind` : ms < 0 ? `${-ms} ms ahead` : "0 ms"}</span>;
type PlatformEvent = { event_id: string; occurred_at: string; event_type: string; action: string; reason_code: string; source_ip: string | null; http_method: string; path: string; status_code: number; [k: string]: unknown };

function NewTenant({ done }: { done: () => void }) {
  const [slug, setSlug] = useState("");
  const [name, setName] = useState("");
  const [host, setHost] = useState("");
  const [issuer, setIssuer] = useState("");
  const [audience, setAudience] = useState("");
  const [jwks, setJwks] = useState("");
  const act = useAction(done);
  return (
    <form className="panel" aria-label="Add a tenant" onSubmit={(e) => {
      e.preventDefault();
      void act.run(() => send("POST", "/tenants", { slug, name, hosts: [host], issuers: [{ issuer, audience, jwks_url: jwks }] }));
    }}>
      <h2>Add a tenant</h2>
      <div className="toolbar">
        <label>Short name<input required pattern="[a-z0-9][a-z0-9-]{1,62}" value={slug} onChange={(e) => setSlug(e.target.value)} /></label>
        <label>Name<input required maxLength={120} value={name} onChange={(e) => setName(e.target.value)} /></label>
        <label>API host<input required value={host} placeholder="api.bank.example" onChange={(e) => setHost(e.target.value)} /></label>
      </div>
      <div className="toolbar">
        <label>Token issuer<input required type="url" value={issuer} onChange={(e) => setIssuer(e.target.value)} style={{ width: 260 }} /></label>
        <label>Audience<input required value={audience} onChange={(e) => setAudience(e.target.value)} /></label>
        <label>Signing keys (JWKS) address<input required type="url" value={jwks} onChange={(e) => setJwks(e.target.value)} style={{ width: 260 }} /></label>
      </div>
      <button className="primary" type="submit" disabled={act.busy}>Add</button>
      {act.error}
    </form>
  );
}

export function Tenants() {
  const [tab, setTab] = useState("tenants");
  const tenants = useLoad(() => get<Tenant[]>("/tenants"), []);
  const members = useLoad(() => get<Member[]>("/platform/members"), []);
  const upstreams = useLoad(() => get<Upstream[]>("/platform/upstreams"), []);
  const [adding, setAdding] = useState(false);
  const act = useAction(tenants.reload);
  const slugs = Object.fromEntries((tenants.data ?? []).map((t) => [t.id, t.slug]));
  return (
    <>
      <h1>Tenants</h1>
      <p className="muted">The platform's administrators manage tenants and their backends. They cannot see any tenant's traffic, alerts or incidents.</p>
      <Tabs tabs={[["tenants", "Tenants"], ["members", "Administrators"], ["upstreams", "Backends"]]} current={tab} onChange={setTab} />
      {tab === "tenants" && (
        <>
          <div className="toolbar"><button aria-expanded={adding} onClick={() => setAdding(!adding)}>Add a tenant</button></div>
          {adding && <NewTenant done={() => { setAdding(false); tenants.reload(); }} />}
          <Status loading={tenants.loading} error={tenants.error} />
          {tenants.data && (
            <Table label="Tenants" rowKey={(t) => t.id} rows={tenants.data}
              columns={[
                { label: "Short name", value: (t) => t.slug, mono: true },
                { label: "Name", value: (t) => t.name },
                { label: "Status", value: (t) => <Badge value={t.status === "active" ? "closed" : "open"} label={t.status} /> },
                { label: "Added", value: (t) => when(t.created_at) },
                { label: "", value: (t) => (
                  <button onClick={() => act.run(() => send("POST", `/tenants/${t.id}/${t.status === "active" ? "suspend" : "resume"}`))}>
                    {t.status === "active" ? "Suspend" : "Resume"}
                  </button>
                ) },
              ]} />
          )}
          {act.error}
        </>
      )}
      {tab === "members" && members.data && (
        <Table label="Administrators" rowKey={(m) => m.id} rows={members.data}
          columns={[
            { label: "Email", value: (m) => m.email },
            { label: "Role", value: (m) => m.role.replace("_", " ") },
            { label: "Tenant", value: (m) => (m.tenant_id ? slugs[m.tenant_id] ?? short(m.tenant_id, 12) : "platform") },
            { label: "Logged in", value: (m) => (m.subject ? "yes" : "invited") },
            { label: "Added", value: (m) => when(m.created_at) },
          ]} />
      )}
      {tab === "upstreams" && upstreams.data && (
        <Table label="Backends" rowKey={(u) => `${u.tenant_id}:${u.name}`} rows={upstreams.data}
          columns={[
            { label: "Tenant", value: (u) => slugs[u.tenant_id] ?? short(u.tenant_id, 12) },
            { label: "Name", value: (u) => u.name, mono: true },
            { label: "Address", value: (u) => `${u.host}:${u.port}`, mono: true },
            { label: "Added by", value: (u) => u.created_by },
          ]} />
      )}
    </>
  );
}

export function Health() {
  const health = useLoad(() => get<Health>("/platform/health"), []);
  const events = useLoad(() => get<PlatformEvent[]>("/platform/events", { limit: 50 }), []);
  const switchState = useLoad(() => get<{ enabled: boolean; changed_by: string | null; changed_at: string | null }>("/platform/scanning"), []);
  const act = useAction(switchState.reload);
  const [open, setOpen] = useState<PlatformEvent | null>(null);
  const h = health.data;
  return (
    <>
      <h1>System health</h1>
      <div className="toolbar"><button onClick={() => { health.reload(); events.reload(); }}>Refresh</button></div>
      <Status loading={health.loading} error={health.error} />
      {h && (
        <>
          <section className="grid" aria-label="Summary">
            <Tile label="Gateways enforcing the newest bundle" value={`${h.gateways.filter((g) => !g.gone && g.current).length} of ${h.gateways.filter((g) => !g.gone).length}`} tone={h.gateways_ok ? "ok" : "bad"} />
            <Tile label="Newest bundle" value={String(h.bundle_seq ?? "–")} />
            <Tile label={`Search: ${h.search.status}`} value={count(h.search.documents)} tone={h.search.status === "green" || h.search.status === "yellow" ? "ok" : "bad"} />
            <Tile label="Database" value={h.database} tone="ok" />
            <Tile label="Event directories below the warning level" value={h.disk_ok ? "yes" : "no"} tone={h.disk_ok ? "ok" : "bad"} />
            <Tile label={`Clocks agree within ${h.clock_limit_ms / 1000} s`} value={h.clock_ok ? "yes" : "no"} tone={h.clock_ok ? "ok" : "bad"} />
          </section>
          <Table label="Gateways" rowKey={(g) => g.node_id} rows={h.gateways} empty="No gateway has asked for a bundle in the last hour."
            columns={[
              { label: "Gateway", value: (g) => g.node_id, mono: true },
              { label: "Bundle", value: (g) => <span className={g.current ? "ok" : "bad"}>{g.bundle_seq}{g.current ? " (newest)" : " (behind)"}</span> },
              { label: "Last asked", value: (g) => g.gone ? <span className="muted">{g.silent_s}s ago (gone)</span> : <span className={g.silent_s > 30 ? "bad" : ""}>{g.silent_s}s ago</span> },
              { label: "Clock", value: (g) => drift(g.clock_offset_ms, h.clock_limit_ms) },
              { label: "Event directory", value: (g) => g.spool_pct === null ? "–" : <span className={g.spool_pct >= h.spool_warn_pct ? "bad" : ""}>{g.spool_pct}% full</span> },
            ]} />
          <p className="muted">Database clock: {drift(h.database_clock_offset_ms, h.clock_limit_ms)} compared with the control plane.</p>
          <p className="muted">Search holds events for 30 days; a single node shows "yellow" because it has no replicas.</p>
        </>
      )}
      <section className="panel" aria-labelledby="scanning">
        <h2 id="scanning">Vulnerability scanning, for every tenant</h2>
        {switchState.data && (
          <div className="toolbar">
            <span className={switchState.data.enabled ? "ok" : "warn"}>{switchState.data.enabled ? "On" : "Off"}</span>
            <span className="muted">{switchState.data.changed_by && `Changed by ${switchState.data.changed_by} on ${when(switchState.data.changed_at)}`}</span>
            <button onClick={() => act.run(() => send("PUT", "/platform/scanning", { enabled: !switchState.data!.enabled }))}>
              {switchState.data.enabled ? "Stop all scanning" : "Allow scanning"}
            </button>
          </div>
        )}
        {act.error}
      </section>
      <section aria-labelledby="platform-events">
        <h2 id="platform-events">Requests no tenant could be found for</h2>
        <Status loading={events.loading} error={events.error} />
        {events.data && (
          <Table label="Platform events" rowKey={(e) => e.event_id} rows={events.data} onOpen={setOpen}
            columns={[
              { label: "Time", value: (e) => when(e.occurred_at) },
              { label: "Decision", value: (e) => <Badge value={e.action} label={action(e.action)} /> },
              { label: "Reason", value: (e) => e.reason_code },
              { label: "Request", value: (e) => short(`${e.http_method} ${e.path}`, 50), mono: true },
              { label: "Address", value: (e) => e.source_ip ?? "–", mono: true },
            ]} />
        )}
      </section>
      {open && <Drawer title="Event" onClose={() => setOpen(null)}><Fields record={open} /></Drawer>}
    </>
  );
}
