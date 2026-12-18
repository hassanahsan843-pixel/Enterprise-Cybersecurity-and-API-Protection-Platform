import { useState, type FormEvent } from "react";
import { get } from "../api";
import { Badge, Drawer, Fields, Status, useLoad } from "../components/ui";
import { action, short, when } from "../format";
import type { SecurityEvent } from "../types";

type Filters = { action: string; reason_code: string; principal_id: string; request_id: string; event_type: string };
const EMPTY: Filters = { action: "", reason_code: "", principal_id: "", request_id: "", event_type: "" };
const PAGE = 50;

export function Events() {
  const [draft, setDraft] = useState<Filters>(EMPTY);
  const [filters, setFilters] = useState<Filters>(EMPTY);
  const [pages, setPages] = useState<string[]>([]); // the `before` of each page after the first
  const before = pages[pages.length - 1];
  const list = useLoad(() => get<SecurityEvent[]>("/events", { ...filters, before, limit: PAGE }), [filters, before]);
  const [openId, setOpenId] = useState<string | null>(null);
  const detail = useLoad(() => (openId ? get<SecurityEvent>(`/events/${encodeURIComponent(openId)}`) : Promise.resolve(null)), [openId]);

  function search(e: FormEvent) {
    e.preventDefault();
    setPages([]);
    setFilters(draft);
  }
  const field = (name: keyof Filters, label: string, width = 160) => (
    <label>
      {label}
      <input value={draft[name]} maxLength={200} style={{ width }} onChange={(e) => setDraft({ ...draft, [name]: e.target.value })} />
    </label>
  );
  const rows = list.data ?? [];

  return (
    <>
      <h1>Event explorer</h1>
      <form className="toolbar" onSubmit={search} role="search" aria-label="Filter events">
        <label>
          Decision
          <select value={draft.action} onChange={(e) => setDraft({ ...draft, action: e.target.value })}>
            <option value="">Any</option>
            {["ALLOWED", "BLOCKED", "MONITORED", "CHALLENGED"].map((a) => (
              <option key={a} value={a}>{action(a)}</option>
            ))}
          </select>
        </label>
        {field("event_type", "Event type")}
        {field("reason_code", "Reason")}
        {field("principal_id", "Who", 200)}
        {field("request_id", "Request ID", 220)}
        <button className="primary" type="submit">Search</button>
        <button type="button" onClick={() => { setDraft(EMPTY); setFilters(EMPTY); setPages([]); }}>Clear</button>
      </form>
      <Status loading={list.loading} error={list.error} empty={!list.loading && rows.length === 0} />
      {rows.length > 0 && (
        <div className="table-wrap">
          <table aria-label="Security events">
            <thead>
              <tr><th>Time</th><th>Type</th><th>Decision</th><th>Reason</th><th>Method</th><th>Route</th><th>Status</th><th>Who</th><th>Source</th></tr>
            </thead>
            <tbody>
              {rows.map((e) => (
                <tr key={e.event_id} className="clickable" tabIndex={0} onClick={() => setOpenId(e.event_id)} onKeyDown={(k) => { if (k.key === "Enter") { k.preventDefault(); setOpenId(e.event_id); } }}>
                  <td>{when(e.occurred_at)}</td>
                  <td>{e.event_type}</td>
                  <td><Badge value={e.action} label={action(e.action)} /></td>
                  <td>{short(e.reason_code, 28)}</td>
                  <td>{e.http_method ?? "–"}</td>
                  <td className="mono">{short(e.route ?? e.path, 40)}</td>
                  <td>{e.status_code ?? "–"}</td>
                  <td className="mono">{short(e.principal_id, 24)}</td>
                  <td className="mono">{e.source_ip ?? "–"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="toolbar" style={{ marginTop: 8 }}>
        <button disabled={pages.length === 0} onClick={() => setPages(pages.slice(0, -1))}>Newer</button>
        <button disabled={rows.length < PAGE} onClick={() => setPages([...pages, rows[rows.length - 1]!.occurred_at])}>Older</button>
        <span className="muted">Page {pages.length + 1}</span>
      </div>
      {openId && (
        <Drawer title="Event" onClose={() => setOpenId(null)}>
          <Status loading={detail.loading} error={detail.error} />
          {detail.data && <Fields record={detail.data} />}
        </Drawer>
      )}
    </>
  );
}
