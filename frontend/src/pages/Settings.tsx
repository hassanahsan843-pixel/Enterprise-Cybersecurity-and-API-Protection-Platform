import { useState } from "react";
import { get, send } from "../api";
import { Status, useLoad } from "../components/ui";
import { Json, Table, Tabs, useAction } from "../components/Table";
import { short, when } from "../format";
import { can } from "../nav";
import { useMe } from "../session";

type Rule = { id: string; version: number; definition: Record<string, unknown>; enabled: boolean; threshold: number | null; updated_by: string | null; updated_at: string };
type Suppression = { id: string; rule: string; entity_kind: string; entity_id: string; reason: string; created_by: string; created_at: string; expires_at: string };

function RuleRow({ rule, writes, done }: { rule: Rule; writes: boolean; done: () => void }) {
  const [threshold, setThreshold] = useState(rule.threshold === null ? "" : String(rule.threshold));
  const [reason, setReason] = useState("");
  const act = useAction(done);
  const save = (enabled: boolean) =>
    act.run(() => send("PUT", `/rules/${encodeURIComponent(rule.id)}`, { enabled, threshold: threshold ? Number(threshold) : null, reason }));
  return (
    <section className="panel" aria-label={rule.id}>
      <div className="toolbar" style={{ justifyContent: "space-between" }}>
        <strong className="mono">{rule.id}</strong>
        <span className={rule.enabled ? "ok" : "warn"}>{rule.enabled ? "on" : "off"}</span>
      </div>
      <p className="muted">{String(rule.definition.description ?? "")} {rule.updated_by && `Changed by ${rule.updated_by} on ${when(rule.updated_at)}.`}</p>
      <details><summary>Definition</summary><Json value={rule.definition} /></details>
      {writes && (
        <div className="toolbar">
          <label>Threshold<input type="number" min={1} max={100000} placeholder="rule's own" value={threshold} onChange={(e) => setThreshold(e.target.value)} style={{ width: 110 }} /></label>
          <label style={{ flex: 1 }}>Reason<input minLength={3} maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} /></label>
          <button disabled={reason.length < 3 || act.busy} onClick={() => save(rule.enabled)}>Save</button>
          <button disabled={reason.length < 3 || act.busy} onClick={() => save(!rule.enabled)}>{rule.enabled ? "Turn off" : "Turn on"}</button>
        </div>
      )}
      {act.error}
    </section>
  );
}

function Suppressions({ writes }: { writes: boolean }) {
  const list = useLoad(() => get<Suppression[]>("/suppressions"), []);
  const act = useAction(list.reload);
  return (
    <>
      <p className="muted">A suppression stops one rule from alerting about one client for a limited time. Enforcement is unchanged.</p>
      <Status loading={list.loading} error={list.error} />
      {list.data && (
        <Table label="Suppressions" rowKey={(s) => s.id} rows={list.data} empty="No suppressions in force."
          columns={[
            { label: "Rule", value: (s) => s.rule, mono: true },
            { label: "Who", value: (s) => `${s.entity_kind}: ${short(s.entity_id, 30)}`, mono: true },
            { label: "Reason", value: (s) => short(s.reason, 60) },
            { label: "By", value: (s) => s.created_by },
            { label: "Until", value: (s) => when(s.expires_at) },
            { label: "", value: (s) => (writes ? <button onClick={() => act.run(() => send("POST", `/suppressions/${s.id}/end`))}>End</button> : null) },
          ]} />
      )}
      {act.error}
    </>
  );
}

export function Settings() {
  const me = useMe();
  const [tab, setTab] = useState("rules");
  const rules = useLoad(() => get<Rule[]>("/rules"), []);
  const writes = can(me.permissions, "rules:write");
  return (
    <>
      <h1>Settings</h1>
      <Tabs tabs={[["rules", "Detection rules"], ["suppressions", "Suppressions"], ["you", "Your account"]]} current={tab} onChange={setTab} />
      {tab === "rules" && (
        <>
          <Status loading={rules.loading} error={rules.error} />
          {rules.data?.map((r) => <RuleRow key={r.id} rule={r} writes={writes} done={rules.reload} />)}
        </>
      )}
      {tab === "suppressions" && <Suppressions writes={writes} />}
      {tab === "you" && (
        <section className="panel">
          <dl className="fields">
            <dt>Email</dt><dd>{me.email}</dd>
            <dt>Role</dt><dd>{me.role}</dd>
            <dt>Logged in</dt><dd>{when(me.auth_time)}</dd>
            <dt>Permissions</dt><dd>{me.permissions.join(", ")}</dd>
          </dl>
          <p className="muted">Your password and one-time code are managed by the identity provider. The theme is chosen at the top of the page.</p>
        </section>
      )}
    </>
  );
}
