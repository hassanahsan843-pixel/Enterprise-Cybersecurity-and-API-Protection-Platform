import { useState } from "react";
import { get, send } from "../api";
import { Badge, Drawer, Status, useLoad } from "../components/ui";
import { Json, Table, useAction } from "../components/Table";
import { short, when } from "../format";
import { can } from "../nav";
import { useMe } from "../session";

type Policy = { id: string; name: string; version: number | null; enabled: boolean | null; definition: Record<string, unknown> | null; content_hash: string | null; updated_at: string; created_by: string };
type Version = { id: string; version: number; definition: Record<string, unknown>; enabled: boolean; content_hash: string; reason: string; created_by: string; created_at: string; decision: string | null; approver: string | null; comment: string | null; decided_at: string | null };

function Versions({ policy, done }: { policy: Policy; done: () => void }) {
  const me = useMe();
  const versions = useLoad(() => get<Version[]>(`/policies/${policy.id}/versions`), [policy.id]);
  const act = useAction(() => { versions.reload(); done(); });
  const approves = can(me.permissions, "policies:approve");
  const writes = can(me.permissions, "policies:write");
  const base = `/policies/${policy.id}/versions`;

  return (
    <>
      <p className="muted">A version is enforced only after another administrator approves the exact content shown, and someone activates it.</p>
      <Status loading={versions.loading} error={versions.error} />
      {versions.data?.slice().reverse().map((v) => (
        <section className="panel" key={v.version} aria-label={`Version ${v.version}`}>
          <div className="toolbar" style={{ justifyContent: "space-between" }}>
            <strong>Version {v.version}{policy.version === v.version ? " · in force" : ""}</strong>
            <span>
              <Badge value={v.decision === "approved" ? "closed" : v.decision === "rejected" ? "open" : "acknowledged"} label={v.decision ?? "waiting for approval"} />
            </span>
          </div>
          <p className="muted">
            By {v.created_by} on {when(v.created_at)}: {v.reason}
            {v.approver && ` · ${v.decision} by ${v.approver}${v.comment ? `: ${v.comment}` : ""}`}
          </p>
          <Json value={{ enabled: v.enabled, ...v.definition }} />
          <p className="muted mono">content {v.content_hash.slice(0, 16)}</p>
          <div className="toolbar">
            {approves && !v.decision && v.created_by !== me.subject && (
              <>
                <button className="primary" disabled={act.busy} onClick={() => act.run(() => send("POST", `${base}/${v.version}/approve`, { content_hash: v.content_hash }))}>Approve this content</button>
                <button disabled={act.busy} onClick={() => act.run(() => send("POST", `${base}/${v.version}/reject`, { content_hash: v.content_hash }))}>Reject</button>
              </>
            )}
            {writes && v.decision === "approved" && policy.version !== v.version && (
              <button disabled={act.busy} onClick={() => act.run(() => send("POST", `${base}/${v.version}/activate`))}>Activate</button>
            )}
          </div>
        </section>
      ))}
      {act.error}
    </>
  );
}

function NewPolicy({ done }: { done: () => void }) {
  const [name, setName] = useState("");
  const [reason, setReason] = useState("");
  const [text, setText] = useState('{\n  "type": "rate_limit",\n  "match": { "path": "/api/v1/*" },\n  "requests": 100,\n  "window_seconds": 60\n}');
  const act = useAction(done);
  function submit() {
    let definition: unknown;
    try {
      definition = JSON.parse(text);
    } catch {
      void act.run(() => Promise.reject(new Error("The definition is not valid JSON")));
      return;
    }
    void act.run(() => send("POST", "/policies", { name, reason, definition }));
  }
  return (
    <form className="panel" aria-label="Propose a policy" onSubmit={(e) => { e.preventDefault(); submit(); }}>
      <h2>Propose a policy</h2>
      <div className="toolbar">
        <label>Name<input required maxLength={120} value={name} onChange={(e) => setName(e.target.value)} /></label>
        <label style={{ flex: 1 }}>Reason<input required minLength={3} maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} /></label>
      </div>
      <label className="muted">Definition (checked by the control plane; see the policy reference)
        <textarea rows={8} className="mono" spellCheck={false} value={text} onChange={(e) => setText(e.target.value)} />
      </label>
      <button className="primary" type="submit" disabled={act.busy}>Propose</button>
      {act.error}
    </form>
  );
}

export function Policies() {
  const me = useMe();
  const list = useLoad(() => get<Policy[]>("/policies"), []);
  const [open, setOpen] = useState<Policy | null>(null);
  const [creating, setCreating] = useState(false);
  return (
    <>
      <h1>Security policies</h1>
      {can(me.permissions, "policies:write") && (
        <div className="toolbar"><button aria-expanded={creating} onClick={() => setCreating(!creating)}>New policy</button></div>
      )}
      {creating && <NewPolicy done={() => { setCreating(false); list.reload(); }} />}
      <Status loading={list.loading} error={list.error} />
      {list.data && (
        <Table label="Policies" rowKey={(p) => p.id} rows={list.data} onOpen={setOpen}
          columns={[
            { label: "Name", value: (p) => p.name },
            { label: "Type", value: (p) => String(p.definition?.type ?? "–") },
            { label: "Mode", value: (p) => String(p.definition?.mode ?? "enforce") },
            { label: "In force", value: (p) => (p.version ? `version ${p.version}${p.enabled ? "" : " (off)"}` : <span className="warn">none yet</span>) },
            { label: "Matches", value: (p) => short(JSON.stringify((p.definition as { match?: unknown } | null)?.match ?? ""), 50), mono: true },
            { label: "Changed", value: (p) => when(p.updated_at) },
          ]} />
      )}
      {open && (
        <Drawer title={open.name} onClose={() => setOpen(null)}>
          {/* The list's copy, so an activation shows at once. */}
          <Versions policy={list.data?.find((p) => p.id === open.id) ?? open} done={list.reload} />
        </Drawer>
      )}
    </>
  );
}
