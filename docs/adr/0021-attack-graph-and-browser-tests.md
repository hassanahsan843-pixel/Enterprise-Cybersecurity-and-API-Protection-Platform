# 0021: The attack graph from Postgres rows; the dashboard tested in a real browser

**Status:** accepted (G6)

## Context

An investigator looking at an incident wants to know how it connects:
- who the alerts are about;
- where those identities came from;
- what they called;
- who else used the same addresses.

The plan rules out a graph database: the relationships already exist as rows in Postgres.

A graph like this has its own risks:
- It joins across many records, so a slip could join across tenants.
- It can grow without bound.
- Every label in it is attacker-controlled text: identities, paths, titles.

G6 also needs a gate that tests the dashboard as people use it: the specification's workflow in a real browser, hostile text, low roles, accessibility, and the live view under heavy traffic.

## Decision

### The graph is computed per request, around one incident

`GET /incidents/{id}/graph` (`incidents:read`) runs inside the caller's tenant transaction, so row-level security also applies to it.

- **Seeds.** The incident's alerts give identities, addresses and endpoints. Its event evidence adds more identities and addresses.
- **Window.** The seeds' first and last times, plus one hour either side, capped at two days.
- **One grouped query** over `security_events`. It counts requests and refusals per identity, address and endpoint for:
  - the seeds;
  - anyone else who used the seeds' addresses in the window (one hop out, not followed further).
- **Limits.**
  - At most 300 groups and 60 nodes.
  - The incident's own identities and addresses are read first. Behind a shared address, such as a proxy or a NAT, everyone is a neighbour, and the cap must drop neighbours, not the subject.
  - A capped graph says so.
- **Nodes and links.**
  - Nodes: incident, alert, identity, address, endpoint, API.
  - Links: includes, about, evidence, from, called (with request and refusal counts), part of.

The page draws the graph in plain SVG, in fixed columns: incident, alerts, who, from, what they called, API.
- The same incident always looks the same.
- Every label is a React text node or an SVG `<title>`, never markup.
- Nodes can be reached and selected by keyboard.
- A table lists every link, as the text alternative.

### The dashboard is tested in a real browser

The `e2e` service runs Playwright 1.66.1 (Chromium) in the Compose network.
- A small TCP forwarder gives the browser the same addresses as on the developer's machine: `127.0.0.1:18000` for the dashboard and `127.0.0.1:18081` for Keycloak. Login therefore goes through Keycloak's own pages.
- One-time codes are computed as an authenticator app would compute them.

Tests:
- **Workflow (specification 17.4).**
  1. Sign in as a security administrator.
  2. Register an API.
  3. Import its OpenAPI document.
  4. Propose a policy; a second administrator approves the exact content; the author activates it.
  5. Send customer traffic, then a controlled attack with the wrong role.
  6. Find the blocked request in search.
  7. Open the alert that results and create an incident from it.
  8. Investigate it in the attack graph and add a note to the chained record.
- **Hostile strings.** Markup is put into paths, an incident title, a summary and a note, and viewed on every page that shows it. A dialog, a page error, a CSP violation, the `__owned` flag or an injected element fails the test.
- **Low roles.** An analyst's own valid session calls twelve administrator and platform routes directly; each must be refused. A change without the CSRF token is refused too.
- **Accessibility.** axe-core checks WCAG 2.2 A and AA on every tenant page, in both themes, and on the platform pages. The keyboard can open a record, close it with Escape, and land back on the row.
- **Live view.** `dev.py` offers 1,000 requests a second through k6 while the browser watches the traffic page for 60 seconds. The page must:
  - stay live;
  - show more than 500 requests a second for at least 50 of the 60 seconds (200 in CI, `LIVE_RATE`: a slow shared runner completed only 344);
  - keep at most 200 rows;
  - have no main-thread task over 200 ms;
  - grow its heap by less than 30 MB.

  Under this load k6 enforces only that no attack is allowed and no answer is wrong.

## Consequences

- The graph needs no new storage and is always current. Its cost is one indexed, time-bounded query per view.
- In the lab, every client shares one source address, so the neighbour hop finds everyone. The graph shows this, and the cap keeps it readable. In production this is what a shared NAT looks like, too.
- The browser tests found five faults, all fixed:
  - Searching again with the same words did not refresh.
  - An activated policy was not shown as in force until the drawer was reopened.
  - Enter on a row opened the drawer, and the same key press then closed it.
  - The drawer did not return focus to the row that opened it.
  - Primary buttons had too little contrast in the light theme, and scrollable tables could not be reached by keyboard.
- **The gateways did not complete 1,000 requests a second on the development laptop:**
  - Offered 1,000 a second, they completed 770 to 820 in two runs, at p95 of about 0.8 s.
  - The lab backend alone answers 1,000 a second at p95 of 66 ms, so the limit is in the gateway path.
  - The live view stayed stable throughout.
  - Gateway throughput is a G7 benchmark (plan section 11). It is recorded there as open, not claimed.
