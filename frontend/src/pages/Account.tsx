import { get, send } from "../api";
import { Table, useAction } from "../components/Table";
import { Status, useLoad } from "../components/ui";
import { short, when } from "../format";
import { useMe } from "../session";

type Session = { id: string; client: string; created_at: string; last_seen: string; current: boolean };

export function Account() {
  const me = useMe();
  const list = useLoad(() => get<Session[]>("/auth/sessions"), []);
  const act = useAction(list.reload);
  return (
    <>
      <h1>Your account</h1>
      <section className="panel">
        <dl className="fields">
          <dt>Email</dt><dd>{me.email}</dd>
          <dt>Role</dt><dd>{me.role}</dd>
          <dt>Logged in</dt><dd>{when(me.auth_time)}</dd>
          <dt>Permissions</dt><dd>{me.permissions.join(", ")}</dd>
        </dl>
        <p className="muted">Your password and one-time code are managed by the identity provider.</p>
      </section>
      <h2>Where you are logged in</h2>
      <p className="muted">
        At most five places at a time. After changing your password or code, or if you do not recognise a place, end the other sessions.
      </p>
      <Status loading={list.loading} error={list.error} />
      {list.data && (
        <>
          <Table label="Your sessions" rowKey={(s) => s.id} rows={list.data}
            columns={[
              { label: "Browser", value: (s) => short(s.client || "unknown", 80) },
              { label: "Since", value: (s) => when(s.created_at) },
              { label: "Last active", value: (s) => when(s.last_seen) },
              { label: "", value: (s) => (s.current ? "this one" : (
                <button disabled={act.busy} onClick={() => act.run(() => send("DELETE", `/auth/sessions/${s.id}`))}>End</button>
              )) },
            ]} />
          <button disabled={act.busy || list.data.length < 2} onClick={() => act.run(() => send("POST", "/auth/sessions/end-others"))}>
            End all other sessions
          </button>
        </>
      )}
      {act.error}
    </>
  );
}
