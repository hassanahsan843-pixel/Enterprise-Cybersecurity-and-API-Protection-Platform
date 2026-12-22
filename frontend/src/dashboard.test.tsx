import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Me } from "./api";
import { Fields } from "./components/ui";
import { allowed } from "./nav";
import { Account } from "./pages/Account";
import { Events } from "./pages/Events";
import { perMinute } from "./pages/Overview";
import { Session } from "./session";

const HOSTILE = [
  '<img src=x onerror="window.__owned=1">',
  "<script>window.__owned=1</script>",
  '"><svg onload="window.__owned=1">',
  "javascript:window.__owned=1",
  "\u202e\u0000<iframe srcdoc='<script>parent.__owned=1</script>'>",
];

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function noMarkup(container: HTMLElement) {
  expect(container.querySelector("img, script, svg, iframe, a[href^='javascript']")).toBeNull();
  expect((window as unknown as { __owned?: number }).__owned).toBeUndefined();
}

describe("event text is shown as text", () => {
  it("in record details", () => {
    const record = Object.fromEntries(HOSTILE.map((h, i) => [`field${i}`, h]));
    const { container } = render(<Fields record={{ ...record, nested: { path: HOSTILE[0] } }} />);
    noMarkup(container);
    expect(container.textContent).toContain(HOSTILE[0]);
  });

  it("in the event explorer", async () => {
    const events = HOSTILE.map((h, i) => ({
      event_id: `e${i}`, occurred_at: "2026-12-18T10:00:00Z", event_type: h, severity: "HIGH", action: h,
      reason_code: h, source_ip: h, principal_kind: "user", principal_id: h, route: h, http_method: h, path: h,
      status_code: 403, request_id: h, gateway_id: "gw", latency_us: 1000, rules: [h],
    }));
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(events), { status: 200 })));
    const { container } = render(<MemoryRouter><Events /></MemoryRouter>);
    await waitFor(() => expect(screen.getByRole("table")).toBeTruthy());
    noMarkup(container);
    expect(container.textContent).toContain("<script>");
  });
});

describe("your account", () => {
  it("lists sessions, shows hostile browser names as text, and ends only the others", async () => {
    const session = (id: string, client: string, current: boolean) => ({
      id, client, current, created_at: "2026-12-18T10:00:00Z", last_seen: "2026-12-18T10:05:00Z",
    });
    let sessions = [session("mine", "Firefox", true), session("theirs", HOSTILE[0]!, false)];
    const asked: string[] = [];
    vi.stubGlobal("fetch", vi.fn(async (url: string, options?: RequestInit) => {
      if (options?.method && options.method !== "GET") {
        asked.push(`${options.method} ${url.replace(/^.*\/auth/, "")}`);
        sessions = sessions.filter((s) => s.current);
        return new Response(null, { status: 204 });
      }
      return Response.json(sessions);
    }));
    const me = { subject: "s", email: "a@aegis.test", role: "super_admin", permissions: [], auth_time: "2026-12-18T10:00:00Z" };
    const { container } = render(<Session.Provider value={me as unknown as Me}><Account /></Session.Provider>);
    const end = await screen.findByRole("button", { name: "End" }); // one: not for this session
    noMarkup(container);
    fireEvent.click(end);
    await waitFor(() => expect(screen.queryByRole("button", { name: "End" })).toBeNull());
    expect(asked).toEqual(["DELETE /sessions/theirs"]);
    expect((screen.getByRole("button", { name: "End all other sessions" }) as HTMLButtonElement).disabled).toBe(true);
  });
});

describe("navigation follows permissions", () => {
  it("shows nothing without permissions", () => {
    expect(allowed([])).toEqual([]);
  });
  it("hides threats and incidents without their permissions", () => {
    expect(allowed(["events:read"]).map((p) => p.path)).toEqual(["/", "/traffic", "/search", "/events"]);
  });
  it("platform administrators see no tenant pages", () => {
    const platform = ["tenants:read", "tenants:write", "gateways:read", "models:read", "models:write", "platform-events:read"];
    expect(allowed(platform).map((p) => p.group)).toEqual(["Platform", "Platform", "Platform"]);
  });
  it("analysts see no administration pages", () => {
    const analyst = ["apis:read", "policies:read", "events:read", "credentials:read", "alerts:read", "rules:read",
      "scans:read", "predictions:read", "incidents:read", "alerts:write", "incidents:write"];
    const paths = allowed(analyst).map((p) => p.path);
    expect(paths).not.toContain("/audit");
    expect(paths).not.toContain("/tenants");
    expect(paths).toContain("/identity"); // keys and revocations, read only
  });
});

describe("requests per minute", () => {
  it("places counts in their minute and keeps empty minutes", () => {
    const since = "2026-12-18T10:00:00Z";
    const rows = [
      { minute: "2026-12-18T10:00:00Z", action: "ALLOWED", count: 5 },
      { minute: "2026-12-18T10:02:00Z", action: "BLOCKED", count: 2 },
      { minute: "2026-12-18T12:00:00Z", action: "BLOCKED", count: 9 }, // outside: dropped
    ];
    const points = perMinute(rows, since, 3);
    expect(points.map((p) => p.values)).toEqual([{ ALLOWED: 5 }, {}, { BLOCKED: 2 }]);
  });
});

describe("incidents show evidence as text", () => {
  it("hostile evidence, titles and targets", async () => {
    const { Session } = await import("./session");
    const { IncidentView } = await import("./pages/Incidents");
    const { Route, Routes } = await import("react-router");
    const hostile = HOSTILE[0]!;
    const incident = {
      id: "i1", title: hostile, severity: "HIGH", status: "open", summary: HOSTILE[1], assignee: hostile, resolution: null,
      created_by: hostile, created_at: "2026-12-18T10:00:00Z", updated_at: "2026-12-18T10:00:00Z", closed_at: null,
      alerts: [{ id: "a1", title: hostile, severity: "HIGH", entity_kind: "ip", entity_id: hostile, event_count: 1, last_seen: "2026-12-18T10:00:00Z" }],
      evidence: HOSTILE.map((h, i) => ({ id: `e${i}`, seq: i, kind: "note", body: i % 2 ? { note: h } : { path: h }, added_by: h, added_at: "2026-12-18T10:00:00Z", previous: null, hash: "ab".repeat(32) })),
      responses: [{ id: "r1", kind: "block_ip", target: hostile, minutes: 30, reason: hostile, state: "proposed", proposed_by: "someone", proposed_at: "2026-12-18T10:00:00Z", decided_by: null, decided_at: null, comment: null, result: null }],
    };
    vi.stubGlobal("fetch", vi.fn(async (url: string) =>
      new Response(JSON.stringify(
        String(url).endsWith("/verify") ? { intact: true, entries: 5 }
          : String(url).endsWith("/graph") ? { nodes: [], edges: [], truncated: false, window: null }
            : incident), { status: 200 })));
    const me = { subject: "me", email: "me@x", role: "security_admin", permissions: ["incidents:read", "incidents:write", "responses:approve"], tenant_id: "t", auth_time: "", csrf_token: "c" };
    const { container } = render(
      <Session.Provider value={me}>
        <MemoryRouter initialEntries={["/incidents/i1"]}>
          <Routes><Route path="/incidents/:id" element={<IncidentView />} /></Routes>
        </MemoryRouter>
      </Session.Provider>,
    );
    await waitFor(() => expect(screen.getByText("Approve")).toBeTruthy());
    noMarkup(container);
    expect(container.textContent).toContain(hostile);
    // Someone else's proposal: this administrator may approve it.
    expect(screen.getByText("Reject")).toBeTruthy();
  });
});

describe("administration pages show their data as text", () => {
  const me = { subject: "me", email: "me@x", role: "security_admin", permissions: ["audit:read", "policies:read", "policies:write", "policies:approve"], tenant_id: "t", auth_time: "", csrf_token: "c" };
  async function page(element: React.ReactNode, data: (url: string) => unknown) {
    const { Session } = await import("./session");
    vi.stubGlobal("fetch", vi.fn(async (url: string) => new Response(JSON.stringify(data(String(url))), { status: 200 })));
    return render(<Session.Provider value={me}><MemoryRouter>{element}</MemoryRouter></Session.Provider>);
  }

  it("the audit log", async () => {
    const { Audit } = await import("./pages/Audit");
    const entries = HOSTILE.map((h, i) => ({ id: `a${i}`, seq: i, occurred_at: "2026-12-18T10:00:00Z", actor: h, action: h, target_type: h, target_id: h, detail: { reason: h } }));
    const { container } = await page(<Audit />, (url) => (url.includes("verify") ? { entries: 5, first_broken: null } : entries));
    await waitFor(() => expect(screen.getByRole("table")).toBeTruthy());
    noMarkup(container);
    expect(container.textContent).toContain("<script>");
  });

  it("policies", async () => {
    const { Policies } = await import("./pages/Policies");
    const policies = HOSTILE.map((h, i) => ({ id: `p${i}`, name: h, version: 1, enabled: true, definition: { type: h, match: { path: h } }, content_hash: "ab".repeat(32), updated_at: "2026-12-18T10:00:00Z", created_by: h }));
    const { container } = await page(<Policies />, () => policies);
    await waitFor(() => expect(screen.getByRole("table")).toBeTruthy());
    noMarkup(container);
  });
});

describe("attack graph", () => {
  it("lays out columns and shows hostile labels as text", async () => {
    const { layout, COLUMNS } = await import("./components/Graph");
    const nodes = [
      { id: "incident:1", kind: "incident", label: HOSTILE[0]! },
      { id: "alert:1", kind: "alert", label: HOSTILE[1]!, severity: "HIGH" },
      { id: "identity:user:eve", kind: "identity", label: HOSTILE[2]! },
      { id: "address:198.51.100.7", kind: "address", label: "198.51.100.7" },
    ];
    const graph = { nodes, edges: [{ source: "identity:user:eve", target: "address:198.51.100.7", relation: "from", requests: 3, refused: 1 }], truncated: false, window: null };
    const { place } = layout(graph);
    expect(place["alert:1"]!.x).toBeGreaterThan(place["incident:1"]!.x);
    expect(COLUMNS.indexOf("address")).toBeGreaterThan(COLUMNS.indexOf("identity"));
    const { IncidentGraph } = await import("./components/Graph");
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(graph), { status: 200 })));
    const { container } = render(<IncidentGraph incident="1" />);
    await waitFor(() => expect(container.querySelector("svg.graph")).toBeTruthy());
    expect(container.querySelectorAll("svg")).toHaveLength(1); // only the graph's own
    expect(container.querySelector("img, script, iframe, foreignObject, a")).toBeNull();
    expect((window as unknown as { __owned?: number }).__owned).toBeUndefined();
    expect([...container.querySelectorAll("svg.graph g title")].map((t) => t.textContent)).toContain(HOSTILE[2]);
    expect(screen.getByRole("table", { name: "Attack graph links" }).textContent).toContain("198.51.100.7");
  });
});
