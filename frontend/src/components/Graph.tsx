import { useMemo, useState } from "react";
import { get } from "../api";
import { count, short, when } from "../format";
import { Status, useLoad } from "./ui";

export type GraphNode = { id: string; kind: string; label: string; severity?: string; rule?: string; principal_kind?: string };
export type GraphEdge = { source: string; target: string; relation: string; requests?: number; refused?: number };
export type AttackGraph = { nodes: GraphNode[]; edges: GraphEdge[]; truncated: boolean; window: { from: string; to: string } | null };

// Fixed columns rather than a simulation: the same incident always looks the same,
// and the eye can follow the story from left to right.
export const COLUMNS = ["incident", "alert", "identity", "address", "endpoint", "api"] as const;
const TITLES: Record<string, string> = { incident: "Incident", alert: "Alerts", identity: "Who", address: "From", endpoint: "What they called", api: "API" };
const W = 168, H = 30, GAP_X = 52, GAP_Y = 12, TOP = 28;

export function layout(graph: AttackGraph) {
  const rows: Record<string, GraphNode[]> = {};
  for (const n of graph.nodes) (rows[n.kind] ??= []).push(n);
  const place: Record<string, { x: number; y: number }> = {};
  let tallest = 0;
  COLUMNS.forEach((kind, col) => {
    const list = rows[kind] ?? [];
    tallest = Math.max(tallest, list.length);
    list.forEach((n, row) => { place[n.id] = { x: col * (W + GAP_X), y: TOP + row * (H + GAP_Y) }; });
  });
  return { place, width: COLUMNS.length * (W + GAP_X) - GAP_X, height: TOP + Math.max(tallest, 1) * (H + GAP_Y) };
}

function GraphSvg({ graph, chosen, choose }: { graph: AttackGraph; chosen: string | null; choose: (id: string | null) => void }) {
  const { place, width, height } = useMemo(() => layout(graph), [graph]);
  const near = useMemo(() => {
    if (!chosen) return null;
    const ids = new Set([chosen]);
    for (const e of graph.edges) if (e.source === chosen || e.target === chosen) { ids.add(e.source); ids.add(e.target); }
    return ids;
  }, [graph, chosen]);
  const most = Math.max(1, ...graph.edges.map((e) => e.requests ?? 0));

  return (
    <svg className="graph" viewBox={`0 0 ${width} ${height}`} width={width} height={height}
      role="img" aria-label={`Attack graph: ${graph.nodes.length} items and ${graph.edges.length} links. The table below lists every link.`}>
      {COLUMNS.map((kind, col) => (
        <text key={kind} className="graph-col" x={col * (W + GAP_X)} y={14}>{TITLES[kind]}</text>
      ))}
      {graph.edges.map((e) => {
        const a = place[e.source], b = place[e.target];
        if (!a || !b) return null;
        const [from, to] = a.x <= b.x ? [a, b] : [b, a];
        const x1 = from.x + W, y1 = from.y + H / 2, x2 = to.x, y2 = to.y + H / 2;
        const bend = Math.max(30, (x2 - x1) / 2);
        const faded = near && !(near.has(e.source) && near.has(e.target));
        const width = e.requests ? 1 + 3 * Math.log10(1 + (9 * e.requests) / most) : 1;
        return (
          <path key={`${e.source}>${e.target}>${e.relation}`} d={`M${x1},${y1} C${x1 + bend},${y1} ${x2 - bend},${y2} ${x2},${y2}`}
            className={`graph-edge${e.refused ? " refused" : ""}${faded ? " faded" : ""}`} strokeWidth={width}>
            <title>{`${e.relation}${e.requests ? `: ${e.requests} requests, ${e.refused ?? 0} refused` : ""}`}</title>
          </path>
        );
      })}
      {graph.nodes.map((n) => {
        const p = place[n.id];
        if (!p) return null;
        const faded = near && !near.has(n.id);
        return (
          <g key={n.id} transform={`translate(${p.x},${p.y})`} className={`graph-node ${n.kind}${n.severity ? ` sev-${n.severity}` : ""}${faded ? " faded" : ""}${chosen === n.id ? " chosen" : ""}`}
            tabIndex={0} role="button" aria-pressed={chosen === n.id} aria-label={`${TITLES[n.kind]}: ${n.label}`}
            onClick={() => choose(chosen === n.id ? null : n.id)}
            onKeyDown={(k) => { if (k.key === "Enter" || k.key === " ") { k.preventDefault(); choose(chosen === n.id ? null : n.id); } }}>
            <rect width={W} height={H} rx={5} />
            <text x={8} y={H / 2 + 4}>{short(n.label, 24)}</text>
            <title>{n.label}</title>
          </g>
        );
      })}
    </svg>
  );
}

export function IncidentGraph({ incident }: { incident: string }) {
  const graph = useLoad(() => get<AttackGraph>(`/incidents/${encodeURIComponent(incident)}/graph`), [incident]);
  const [chosen, setChosen] = useState<string | null>(null);
  const g = graph.data;
  const label = (id: string) => g?.nodes.find((n) => n.id === id)?.label ?? id;
  const links = g ? (chosen ? g.edges.filter((e) => e.source === chosen || e.target === chosen) : g.edges) : [];

  return (
    <section className="panel" aria-labelledby="graph-title">
      <h2 id="graph-title">Attack graph</h2>
      <p className="muted">
        Built from this organisation's records: the incident's alerts and evidence, the requests of those involved
        {g?.window ? ` between ${when(g.window.from)} and ${when(g.window.to)}` : ""}, and anyone else using the same addresses. Red links include refused requests. Select an item to follow it.
      </p>
      <Status loading={graph.loading} error={graph.error} />
      {g && g.nodes.length <= 1 && <p className="muted">Nothing to connect yet: link an alert or add an event as evidence.</p>}
      {g && g.nodes.length > 1 && (
        <>
          {g.truncated && <p className="warn" role="status">Only the busiest {g.nodes.length} items are shown.</p>}
          <div className="graph-wrap"><GraphSvg graph={g} chosen={chosen} choose={setChosen} /></div>
          <details open={Boolean(chosen)}>
            <summary>{chosen ? `Links of ${short(label(chosen), 40)}` : `All ${g.edges.length} links`}</summary>
            <div className="table-wrap" tabIndex={0} role="region" aria-label="Attack graph links">
              <table aria-label="Attack graph links">
                <thead><tr><th>From</th><th>Link</th><th>To</th><th>Requests</th><th>Refused</th></tr></thead>
                <tbody>
                  {links.map((e) => (
                    <tr key={`${e.source}>${e.target}>${e.relation}`}>
                      <td className="mono">{short(label(e.source), 40)}</td>
                      <td>{e.relation}</td>
                      <td className="mono">{short(label(e.target), 40)}</td>
                      <td>{e.requests ? count(e.requests) : "–"}</td>
                      <td className={e.refused ? "bad" : undefined}>{e.requests ? count(e.refused ?? 0) : "–"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </details>
        </>
      )}
    </section>
  );
}
