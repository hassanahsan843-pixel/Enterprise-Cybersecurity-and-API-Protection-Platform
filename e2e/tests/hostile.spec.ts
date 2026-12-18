import { expect, test } from "@playwright/test";
import { HOSTILE, asUser, call, run, watchForScripts } from "./lab";

// Text that attackers control reaches the dashboard: paths, titles, notes.
// It must stay text everywhere it is shown, under the page's strict CSP.
test("hostile strings do not execute", async ({ browser, request }) => {
  const analyst = await asUser(browser, "bank-a-analyst");
  const clean = await watchForScripts(analyst);
  for (const h of HOSTILE) await call(request, `/api/v1/${run}/${h}`);

  const made = await analyst.request.post("/api/v1/incidents", {
    data: { title: `${HOSTILE[0]} ${run}`, severity: "LOW", summary: HOSTILE.join(" ") },
    headers: { "X-CSRF-Token": (await (await analyst.request.get("/api/v1/auth/me")).json()).csrf_token },
  });
  expect(made.status()).toBe(201);
  const incident = (await made.json()).id;

  await analyst.goto(`/incidents/${incident}`);
  await expect(analyst.getByRole("heading", { level: 1 })).toHaveText(`${HOSTILE[0]} ${run}`);
  await analyst.getByLabel("Note for the record").fill(HOSTILE[2]!);
  await analyst.getByRole("button", { name: "Add note" }).click();
  await expect(analyst.getByText(HOSTILE[2]!).first()).toBeVisible();

  await analyst.goto("/incidents");
  await expect(analyst.getByText(`${HOSTILE[0]} ${run}`)).toBeVisible();
  await analyst.goto("/search");
  await analyst.getByPlaceholder("a path, a user, a request ID").fill(run);
  await analyst.getByRole("button", { name: "Search", exact: true }).click();
  await expect
    .poll(async () => {
      await analyst.getByRole("button", { name: "Search", exact: true }).click();
      return analyst.getByRole("table", { name: "Matching events" }).getByRole("row").count();
    }, { timeout: 30_000 })
    .toBeGreaterThan(1);
  await analyst.goto("/events");
  await analyst.goto("/traffic");
  await analyst.waitForTimeout(3000); // the live sample includes the requests above
  await clean();
});
