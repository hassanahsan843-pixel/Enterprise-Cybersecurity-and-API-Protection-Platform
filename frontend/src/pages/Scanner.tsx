import { useState } from "react";
import { get, send } from "../api";
import { Badge, Drawer, Status, useLoad } from "../components/ui";
import { Table, Tabs, useAction } from "../components/Table";
import { count, short, when } from "../format";
import { can } from "../nav";
import { useMe } from "../session";

type Api = { id: string; name: string; upstream: string };
type Scan = { id: string; api_id: string; upstream: string; tool: string; route: string; allow_writes: boolean; max_requests: number; state: string; reason: string | null; requests: number; created_by: string; created_at: string; finished_at: string | null };
type Finding = { id: string; test: string; method: string; path: string; confirmed: boolean; owasp: string; title: string; severity: string; cwe: number | null; remedy: string; evidence: unknown };
type Issue = { key: string; method: string; path: string; status: string; confirmed: boolean; owasp: string; title: string; severity: string; score: number | null; remedy: string; tools: string[]; last_seen: string; decision: unknown };
type Target = { upstream: string; token: string; proof_path: string; proven_at: string | null; requested_by: string; created_at: string };

const SCAN_TONE: Record<string, string> = { done: "closed", running: "acknowledged", queued: "acknowledged", failed: "open", cancelled: "info" };

function ScanView({ id, close }: { id: string; close: () => void }) {
  const scan = useLoad(() => get<Scan & { findings: Finding[] }>(`/scans/${id}`), [id]);
  return (
    <Drawer title="Scan" onClose={close}>
      <Status loading={scan.loading} error={scan.error} />
      {scan.data && (
        <>
          <p className="muted">
            {scan.data.tool} on {scan.data.upstream}, {scan.data.route}, {scan.data.allow_writes ? "writes allowed" : "reads only"}: {count(scan.data.requests)} of at most {count(scan.data.max_requests)} requests.
            {scan.data.reason && ` ${scan.data.reason}`}
          </p>
          <Table label="Findings" rowKey={(f) => f.id} rows={scan.data.findings} empty="No findings."
            columns={[
              { label: "Severity", value: (f) => <Badge value={f.severity} /> },
              { label: "Finding", value: (f) => f.title },
              { label: "OWASP", value: (f) => f.owasp },
              { label: "Where", value: (f) => `${f.method} ${f.path}`, mono: true },
              { label: "Proof", value: (f) => (f.confirmed ? "confirmed" : "suspected") },
            ]} />
        </>
      )}
    </Drawer>
  );
}

export function Scanner() {
  const me = useMe();
  const [tab, setTab] = useState("issues");
  const apis = useLoad(() => get<Api[]>("/apis"), []);
  const [apiId, setApiId] = useState("");
  const chosen = apiId || apis.data?.[0]?.id || "";
  const issues = useLoad(() => (chosen ? get<Issue[]>(`/apis/${chosen}/issues`) : Promise.resolve([])), [chosen]);
  const scans = useLoad(() => get<Scan[]>("/scans"), []);
  const targets = useLoad(() => get<Target[]>("/scan-targets"), []);
  const [open, setOpen] = useState<string | null>(null);
  const act = useAction(scans.reload);
  const writes = can(me.permissions, "scans:write");
  const names = Object.fromEntries((apis.data ?? []).map((a) => [a.id, a.name]));

  return (
    <>
      <h1>Vulnerability scanner</h1>
      <p className="muted">Scans run only against backends this organisation has proven it owns, within a request budget. New scans are started with the identities they need, from the API or the command line.</p>
      <Tabs tabs={[["issues", "Issues"], ["scans", "Scans"], ["targets", "Proven backends"]]} current={tab} onChange={setTab} />
      {tab === "issues" && (
        <>
          <div className="toolbar">
            <label>API
              <select value={chosen} onChange={(e) => setApiId(e.target.value)}>
                {(apis.data ?? []).map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
              </select>
            </label>
            {chosen && <a href={`/api/v1/apis/${encodeURIComponent(chosen)}/report`} target="_blank" rel="noopener noreferrer">Open the report</a>}
          </div>
          <Status loading={issues.loading} error={issues.error} />
          {issues.data && (
            <Table label="Issues" rowKey={(i) => i.key} rows={issues.data} empty="No issues for this API."
              columns={[
                { label: "Severity", value: (i) => <Badge value={i.severity} /> },
                { label: "Issue", value: (i) => i.title },
                { label: "OWASP", value: (i) => i.owasp },
                { label: "Where", value: (i) => short(`${i.method} ${i.path}`, 50), mono: true },
                { label: "State", value: (i) => i.status },
                { label: "Proof", value: (i) => (i.confirmed ? "confirmed" : "suspected") },
                { label: "Found by", value: (i) => i.tools.join(", ") },
                { label: "Last seen", value: (i) => when(i.last_seen) },
              ]} />
          )}
        </>
      )}
      {tab === "scans" && (
        <>
          <Status loading={scans.loading} error={scans.error} />
          {scans.data && (
            <Table label="Scans" rowKey={(s) => s.id} rows={scans.data} onOpen={(s) => setOpen(s.id)}
              columns={[
                { label: "API", value: (s) => names[s.api_id] ?? s.upstream },
                { label: "Tool", value: (s) => s.tool },
                { label: "State", value: (s) => <Badge value={SCAN_TONE[s.state] ?? "info"} label={s.state} /> },
                { label: "Requests", value: (s) => `${count(s.requests)} / ${count(s.max_requests)}` },
                { label: "By", value: (s) => s.created_by },
                { label: "Started", value: (s) => when(s.created_at) },
                { label: "Finished", value: (s) => when(s.finished_at) },
                { label: "", value: (s) => (writes && ["queued", "running"].includes(s.state) ? (
                  <button onClick={(e) => { e.stopPropagation(); void act.run(() => send("POST", `/scans/${s.id}/cancel`)); }}>Cancel</button>
                ) : null) },
              ]} />
          )}
          {act.error}
        </>
      )}
      {tab === "targets" && targets.data && (
        <Table label="Proven backends" rowKey={(t) => t.upstream} rows={targets.data}
          columns={[
            { label: "Backend", value: (t) => t.upstream, mono: true },
            { label: "Proof", value: (t) => (t.proven_at ? `proven ${when(t.proven_at)}` : <span className="warn">waiting for proof at {t.proof_path}</span>) },
            { label: "Requested by", value: (t) => t.requested_by },
          ]} />
      )}
      {open && <ScanView id={open} close={() => setOpen(null)} />}
    </>
  );
}

export function Reports() {
  const apis = useLoad(() => get<Api[]>("/apis"), []);
  return (
    <>
      <h1>Reports</h1>
      <p className="muted">One report per API: posture, issues from every scanner, what was tested and what was not. Each opens on its own page, without scripts, ready to print or save as PDF.</p>
      <Status loading={apis.loading} error={apis.error} />
      {apis.data && (
        <Table label="Reports" rowKey={(a) => a.id} rows={apis.data}
          columns={[
            { label: "API", value: (a) => a.name },
            { label: "Backend", value: (a) => a.upstream, mono: true },
            { label: "Report", value: (a) => (
              <>
                <a href={`/api/v1/apis/${encodeURIComponent(a.id)}/report`} target="_blank" rel="noopener noreferrer">HTML</a>{" · "}
                <a href={`/api/v1/apis/${encodeURIComponent(a.id)}/report?format=json`} target="_blank" rel="noopener noreferrer">JSON</a>{" · "}
                <a href={`/api/v1/apis/${encodeURIComponent(a.id)}/report?format=sarif`} target="_blank" rel="noopener noreferrer">SARIF</a>
              </>
            ) },
          ]} />
      )}
    </>
  );
}

