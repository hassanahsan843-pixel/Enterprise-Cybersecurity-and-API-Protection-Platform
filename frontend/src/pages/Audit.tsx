import { useState } from "react";
import { get } from "../api";
import { Drawer, Fields, Status, useLoad } from "../components/ui";
import { Table } from "../components/Table";
import { short, when } from "../format";

type Entry = { id: string; seq: number; occurred_at: string; actor: string; action: string; target_type: string; target_id: string; detail: Record<string, unknown> };

export function Audit() {
  const [limit, setLimit] = useState(100);
  const log = useLoad(() => get<Entry[]>("/audit-logs", { limit }), [limit]);
  const verify = useLoad(() => get<{ entries: number; first_broken: number | null }>("/audit-logs/verify"), []);
  const [open, setOpen] = useState<Entry | null>(null);
  return (
    <>
      <h1>Audit log</h1>
      <p className={verify.data?.first_broken ? "error" : "muted"} role="status">
        {verify.data
          ? verify.data.first_broken
            ? `The chain is broken at entry ${verify.data.first_broken}: the log was changed.`
            : `Chain intact: ${verify.data.entries} entries, each sealed with the one before. Entries cannot be changed or removed.`
          : "Checking the chain…"}
      </p>
      <Status loading={log.loading} error={log.error} />
      {log.data && (
        <Table label="Audit log" rowKey={(e) => e.id} rows={log.data} onOpen={setOpen}
          columns={[
            { label: "When", value: (e) => when(e.occurred_at) },
            { label: "Who", value: (e) => short(e.actor, 36) },
            { label: "Action", value: (e) => e.action, mono: true },
            { label: "Target", value: (e) => `${e.target_type}: ${short(e.target_id, 36)}`, mono: true },
          ]} />
      )}
      {log.data?.length === limit && limit < 200 && <button onClick={() => setLimit(200)}>Show more</button>}
      {open && <Drawer title={open.action} onClose={() => setOpen(null)}><Fields record={{ ...open, detail: open.detail }} /></Drawer>}
    </>
  );
}
