# 0019: A dashboard served by the control plane, with event text shown only as text

**Status:** accepted (G6)

## Context

Analysts need a dashboard: live traffic, events, alerts and risk. The dashboard displays text that attackers control, such as paths, user agents, principal names and rule evidence. It runs in the browser of people with the most authority over the platform. It must not:
- run attacker-supplied text as code (stored cross-site scripting);
- hold tokens that a script could steal;
- become an authorization boundary of its own;
- slow the gateways, or the database the pipeline writes to, when many people watch live traffic.

## Decision

### Served by the control plane, on one origin

The dashboard is a React application. It is built inside the control-plane image (Node 24, pinned by digest) and served by FastAPI:
- Built files are served under `/assets/`. They have content hashes in their names and are cached as immutable.
- Every other path that is not `/api/`, `/internal/`, `/healthz` or `/readyz` gets the page, so links into the dashboard work. A missing API route is always a JSON 404, never the page.
- The page and the API share one origin, so cross-origin requests are not needed: no CORS, and `connect-src 'self'`.

This is the backend-for-frontend arrangement from G2b: the login runs in the control plane, the session is an `HttpOnly`, `SameSite=Lax` cookie, and the provider's tokens never reach the browser. After a login, the browser lands on the dashboard rather than on `/auth/me`.

### A page policy that allows only its own files

The page is sent with:
- `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`
- `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, and a `Permissions-Policy` that denies the camera, microphone, location, payment and USB.

There is no `unsafe-inline` and no `unsafe-eval`. The build is set to inline nothing, so the page has no inline script for the policy to allow. A test checks both.

### Event text is text

- Nothing uses `dangerouslySetInnerHTML`, `innerHTML` or `eval`. React writes values as text nodes.
- Record details show each field as a string. Nested values go through `JSON.stringify`, never through markup.
- Links are never built from event data.
- Tests render hostile values in the event explorer and in record details: `<img onerror>`, `<script>`, `<svg onload>`, `javascript:` addresses and `<iframe srcdoc>`. They check that no such element appears and that no script ran.
- Semgrep now also runs its TypeScript and React rule sets.

### Navigation follows permissions; the API decides

Each page names the permission it needs, and the navigation shows only the pages the signed-in role has. That is for clarity only. Every request is authorised by the control plane as before: the route matrix in `test_authorization.py` now includes the two new routes for every role. A platform administrator sees no tenant pages, and the API refuses them tenant data.

### Live traffic: counts from the database, a sample of events

`GET /api/v1/stream/traffic` is a server-sent event stream. Each second it sends:
- requests per second for each decision, counted from every stored event in the last ten seconds (one second behind, so that late writes are counted);
- the 95th percentile gateway time over the same window;
- up to ten of the newest events, as a sample. The browser drops events it already shows and keeps 200 rows.

A browser cannot show a thousand rows a second, and counts taken from a sample would be wrong. So the counts are exact and the table is labelled as a sample.

One snapshot a second is taken for each tenant and shared by everyone watching it, so the database load does not grow with the number of viewers. A session may hold three streams. Each stream:
- checks the login again every 15 seconds, and ends with an `end` message when the login is gone or no longer has `events:read`;
- closes after an hour, and the browser reconnects, so the login is checked again then too.

Messages are JSON, so a newline in event text cannot start a message of its own. A test checks this too.

### No chart library

Charts are SVG drawn by our own code, a stacked bar per minute with a text summary for screen readers. That is less code to trust than a chart library, and it is enough for now.

## Accessibility

- Dark first, with a light theme, following the system setting until the user picks one.
- Colours meet WCAG AA contrast. Status is always shown as a word, never by colour alone.
- Focus is always visible. A skip link leads to the content. Details open in a native modal dialog, which holds focus and closes with Escape. Rows open with Enter.
- Motion respects `prefers-reduced-motion`.

Automated accessibility checks are part of the G6 gate, with Playwright, in G6d.

## Consequences

- The control-plane image now also builds the dashboard, and fails to build if its type check or tests fail.
- The live view reads `security_events` at most once a second per watched tenant. On this machine, with the view open during the load test, gateway p95 stayed under its 100 ms limit.
- OpenSearch is not used yet. G6b adds it for search across events, always filtered by tenant.
