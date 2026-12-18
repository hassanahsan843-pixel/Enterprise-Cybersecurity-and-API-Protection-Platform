import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Fields } from "./components/ui";
import { allowed } from "./nav";
import { Events } from "./pages/Events";
import { perMinute } from "./pages/Overview";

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

describe("navigation follows permissions", () => {
  it("shows nothing without permissions", () => {
    expect(allowed([])).toEqual([]);
  });
  it("hides threats without alerts:read", () => {
    expect(allowed(["events:read"]).map((p) => p.path)).toEqual(["/", "/traffic", "/events"]);
  });
  it("platform administrators see no tenant pages", () => {
    expect(allowed(["tenants:read", "models:read"])).toEqual([]);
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
