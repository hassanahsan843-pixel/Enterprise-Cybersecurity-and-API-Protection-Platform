import { useState, type FormEvent } from "react";
import { get } from "../api";
import { Bars, type Point } from "../components/Chart";
import { Badge, Drawer, Fields, Status, useLoad } from "../components/ui";
import { action, count, short, time, when } from "../format";
import type { SecurityEvent } from "../types";
import { SERIES } from "./Overview";

type Filters = { text: string; action: string; source_ip: string; principal_id: string; route: string; hours: string };
const EMPTY: Filters = { text: "", action: "", source_ip: "", principal_id: "", route: "", hours: "24" };
type Found = { total: number; events: SecurityEvent[]; next: string | null };
type Summary = {
  total: number;
  interval: "1h" | "1d";
  per_hour: { hour: string; counts: Record<string, number> }[];
  top: Record<string, { value: string; count: number }[]>;
};
const TOP_LABELS: Record<string, string> = {
  source_ip: "Addresses", principal_id: "Who", route: "Routes", reason_code: "Reasons",
};

function params(f: Filters) {
  const since = new Date(Date.now() - Number(f.hours) * 3600_000).toISOString();
  return { text: f.text, action: f.action, source_ip: f.source_ip, principal_id: f.principal_id, route: f.route, since };
}

export function Search() {
  const [draft, setDraft] = useState<Filters>(EMPTY);
  const [filters, setFilters] = useState<Filters>(EMPTY);
  const [pages, setPages] = useState<string[]>([]);
  const after = pages[pages.length - 1];
  const found = useLoad(() => get<Found>("/search/events", { ...params(filters), size: 50, after }), [filters, after]);
  const summary = useLoad(() => get<Summary>("/search/summary", params(filters)), [filters]);
  const [open, setOpen] = useState<SecurityEvent | null>(null);

  function submit(e: FormEvent) {
    e.preventDefault();
    setPages([]);
    setFilters({ ...draft }); // a new object, so searching again refreshes
  }
  const pick = (name: keyof Filters, value: string) => {
    const next = { ...filters, [name]: value };
    setDraft(next);
    setPages([]);
    setFilters(next);
  };
  const field = (name: keyof Filters, label: string, width = 160) => (
    <label>
      {label}
      <input value={draft[name]} maxLength={200} style={{ width }} onChange={(e) => setDraft({ ...draft, [name]: e.target.value })} />
    </label>
  );
  const daily = summary.data?.interval === "1d";
  const points: Point[] = (summary.data?.per_hour ?? []).map((h) => ({
    label: daily ? when(h.hour).slice(0, 6) : time(h.hour).slice(0, 5),
    values: h.counts,
  }));

  return (
    <>
      <h1>Search</h1>
      <form className="toolbar" onSubmit={submit} role="search" aria-label="Search events">
        <label>
          Words
          <input value={draft.text} maxLength={200} style={{ width: 240 }} placeholder="a path, a user, a request ID" onChange={(e) => setDraft({ ...draft, text: e.target.value })} />
        </label>
        <label>
          Decision
          <select value={draft.action} onChange={(e) => setDraft({ ...draft, action: e.target.value })}>
            <option value="">Any</option>
            {["ALLOWED", "BLOCKED", "MONITORED", "CHALLENGED"].map((a) => <option key={a} value={a}>{action(a)}</option>)}
          </select>
        </label>
        {field("source_ip", "Address or network")}
        {field("principal_id", "Who")}
        {field("route", "Route", 220)}
        <label>
          Period
          <select value={draft.hours} onChange={(e) => setDraft({ ...draft, hours: e.target.value })}>
            <option value="1">Last hour</option>
            <option value="24">Last day</option>
            <option value="168">Last week</option>
            <option value="720">Last 30 days</option>
          </select>
        </label>
        <button className="primary" type="submit">Search</button>
      </form>
      <p className="muted">Words are matched as words: there is no query language. Results come only from your organisation.</p>
      <Status loading={summary.loading} error={summary.error} />
      {summary.data && (
        <div className="two">
          <section className="panel" aria-labelledby="per-hour">
            <h2 id="per-hour">{count(summary.data.total)} events, per {daily ? "day" : "hour"}</h2>
            {points.length > 0 && <Bars title={daily ? "Events per day" : "Events per hour"} series={SERIES} points={points} />}
          </section>
          <section className="panel" aria-labelledby="top">
            <h2 id="top">Most frequent</h2>
            {Object.entries(summary.data.top).map(([name, values]) => (
              <div key={name}>
                <h2>{TOP_LABELS[name] ?? name}</h2>
                <ul className="top">
                  {values.slice(0, 5).map((v) => (
                    <li key={v.value}>
                      {name in EMPTY ? (
                        <button className="link" onClick={() => pick(name as keyof Filters, v.value)}>{short(v.value, 36)}</button>
                      ) : (
                        <span className="mono">{short(v.value, 36)}</span>
                      )}{" "}
                      <span className="muted">{count(v.count)}</span>
                    </li>
                  ))}
                  {values.length === 0 && <li className="muted">–</li>}
                </ul>
              </div>
            ))}
          </section>
        </div>
      )}
      <Status loading={found.loading} error={found.error} empty={!found.loading && found.data?.events.length === 0} />
      {!!found.data?.events.length && (
        <div className="table-wrap">
          <table aria-label="Matching events">
            <thead>
              <tr><th>Time</th><th>Decision</th><th>Reason</th><th>Method</th><th>Path</th><th>Status</th><th>Who</th><th>Address</th></tr>
            </thead>
            <tbody>
              {found.data.events.map((e) => (
                <tr key={e.event_id} className="clickable" tabIndex={0} onClick={() => setOpen(e)} onKeyDown={(k) => { if (k.key === "Enter") { k.preventDefault(); setOpen(e); } }}>
                  <td>{when(e.occurred_at)}</td>
                  <td><Badge value={e.action} label={action(e.action)} /></td>
                  <td>{short(e.reason_code, 28)}</td>
                  <td>{e.http_method}</td>
                  <td className="mono">{short(e.path, 48)}</td>
                  <td>{e.status_code}</td>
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
        <button disabled={!found.data?.next} onClick={() => found.data?.next && setPages([...pages, found.data.next])}>Older</button>
      </div>
      {open && (
        <Drawer title="Event" onClose={() => setOpen(null)}>
          <Fields record={open} />
        </Drawer>
      )}
    </>
  );
}
