import { useState } from "react";
import { get, send } from "../api";
import { Status, useLoad } from "../components/ui";
import { Table, Tabs, useAction } from "../components/Table";
import { short, when } from "../format";
import { can } from "../nav";
import { useMe } from "../session";

type Member = { id: string; email: string; role: string; subject: string | null; created_by: string; created_at: string };
type Credential = { id: string; name: string; key_id: string; roles: string[]; expires_at: string | null; revoked_at: string | null; created_by: string; created_at: string };
type Revocation = { id: string; kind: string; value: string; reason: string; revoked_at: string; expires_at: string; created_by: string };

function Members() {
  const me = useMe();
  const list = useLoad(() => get<Member[]>("/members"), []);
  const [email, setEmail] = useState("");
  const act = useAction(list.reload);
  const writes = can(me.permissions, "members:write");
  return (
    <>
      {writes && (
        <form className="toolbar" aria-label="Invite an analyst" onSubmit={(e) => { e.preventDefault(); void act.run(async () => { await send("POST", "/members", { email }); setEmail(""); }); }}>
          <label>Invite an analyst by verified email<input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} style={{ width: 280 }} /></label>
          <button className="primary" type="submit">Invite</button>
        </form>
      )}
      {act.error}
      <Status loading={list.loading} error={list.error} />
      {list.data && (
        <Table label="Members" rowKey={(m) => m.id} rows={list.data}
          columns={[
            { label: "Email", value: (m) => m.email },
            { label: "Role", value: (m) => m.role.replace("_", " ") },
            { label: "Logged in", value: (m) => (m.subject ? "yes" : "invited") },
            { label: "Added by", value: (m) => m.created_by },
            { label: "Added", value: (m) => when(m.created_at) },
            { label: "Sessions", value: (m) => (writes && m.subject ? (
              <button onClick={() => act.run(() => send("POST", `/members/${m.id}/log-out`))}>Log out everywhere</button>
            ) : null) },
            { label: "", value: (m) => (writes && m.role === "security_analyst" ? (
              <button onClick={() => act.run(() => send("DELETE", `/members/${m.id}`))}>Remove</button>
            ) : null) },
          ]} />
      )}
    </>
  );
}

function Credentials() {
  const me = useMe();
  const list = useLoad(() => get<Credential[]>("/credentials"), []);
  const [name, setName] = useState("");
  const [roles, setRoles] = useState("");
  const [secret, setSecret] = useState<string | null>(null);
  const act = useAction(list.reload);
  const writes = can(me.permissions, "credentials:write");
  return (
    <>
      {writes && (
        <form className="toolbar" aria-label="Create an API key" onSubmit={(e) => {
          e.preventDefault();
          void act.run(async () => {
            const made = await send<{ key: string }>("POST", "/credentials", { name, roles: roles.split(/[\s,]+/).filter(Boolean) });
            setSecret(made?.key ?? null);
            setName("");
          });
        }}>
          <label>Name<input required maxLength={120} value={name} onChange={(e) => setName(e.target.value)} /></label>
          <label>Roles<input required value={roles} placeholder="reporting" onChange={(e) => setRoles(e.target.value)} /></label>
          <button className="primary" type="submit">Create key</button>
        </form>
      )}
      {secret && (
        <div className="panel" role="alert">
          <p>The key, shown once. Store it now: only its hash is kept.</p>
          <p className="secret">{secret}</p>
          <button onClick={() => setSecret(null)}>I have stored it</button>
        </div>
      )}
      {act.error}
      <Status loading={list.loading} error={list.error} />
      {list.data && (
        <Table label="API keys" rowKey={(k) => k.id} rows={list.data}
          columns={[
            { label: "Name", value: (k) => k.name },
            { label: "Key ID", value: (k) => k.key_id, mono: true },
            { label: "Roles", value: (k) => k.roles.join(", ") },
            { label: "State", value: (k) => (k.revoked_at ? <span className="bad">revoked {when(k.revoked_at)}</span> : k.expires_at ? `expires ${when(k.expires_at)}` : "active") },
            { label: "Created", value: (k) => `${when(k.created_at)} by ${k.created_by}` },
            { label: "", value: (k) => (writes && !k.revoked_at ? <button onClick={() => act.run(() => send("POST", `/credentials/${k.id}/revoke`))}>Revoke</button> : null) },
          ]} />
      )}
    </>
  );
}

function Revocations() {
  const list = useLoad(() => get<Revocation[]>("/revocations"), []);
  return (
    <>
      <p className="muted">Tokens, sessions and users refused before their tokens expire.</p>
      <Status loading={list.loading} error={list.error} />
      {list.data && (
        <Table label="Revocations" rowKey={(r) => r.id} rows={list.data} empty="No revocations in force."
          columns={[
            { label: "Kind", value: (r) => r.kind },
            { label: "Value", value: (r) => short(r.value, 40), mono: true },
            { label: "Reason", value: (r) => short(r.reason, 60) },
            { label: "By", value: (r) => r.created_by },
            { label: "At", value: (r) => when(r.revoked_at) },
            { label: "Until", value: (r) => when(r.expires_at) },
          ]} />
      )}
    </>
  );
}

export function Identity() {
  const me = useMe();
  const tabs: [string, string][] = [
    ...(can(me.permissions, "members:read") ? ([["members", "People"]] as [string, string][]) : []),
    ["keys", "API keys"],
    ["revocations", "Revocations"],
  ];
  const [tab, setTab] = useState(tabs[0]![0]);
  return (
    <>
      <h1>Identity</h1>
      <Tabs tabs={tabs} current={tab} onChange={setTab} />
      {tab === "members" && <Members />}
      {tab === "keys" && <Credentials />}
      {tab === "revocations" && <Revocations />}
    </>
  );
}
