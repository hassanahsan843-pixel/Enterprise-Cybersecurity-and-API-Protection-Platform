import { expect, test } from "@playwright/test";
import { asUser, call, run, token, watchForScripts } from "./lab";

// The workflow of the specification (17.4), in a real browser, through the
// real login pages, against the running lab. Nothing is set up behind its back.
test("from a new API to an investigated incident", async ({ browser, request }) => {
  const path = `/e2e-${run}`;
  const name = `e2e-${run}`;
  const policy = `E2E customers read ${run}`;
  const admin = await asUser(browser, "bank-a-admin");
  const clean = await watchForScripts(admin);

  await test.step("register an API", async () => {
    await admin.getByRole("link", { name: "API inventory" }).click();
    await admin.getByRole("button", { name: "Register an API" }).click();
    const form = admin.getByRole("form", { name: "Register an API" });
    await form.getByLabel("Name").fill(name);
    await form.getByLabel("Backend").selectOption("bank-a-customer");
    await form.getByLabel("Owner team").fill("e2e");
    await form.getByRole("button", { name: "Register" }).click();
    await expect(admin.getByRole("heading", { name })).toBeVisible();
  });

  await test.step("import its OpenAPI specification", async () => {
    await admin.getByRole("tab", { name: "Specifications" }).click();
    const document = {
      openapi: "3.0.3",
      info: { title: name, version: "1" },
      paths: { [path]: { get: { responses: { "200": { description: "ok" } } } } },
    };
    await admin.getByLabel(/OpenAPI 3 document/).fill(JSON.stringify(document, null, 2));
    await admin.getByRole("button", { name: "Import" }).click();
    await expect(admin.getByText("Imported as version 1, with 1 endpoints.")).toBeVisible();
  });

  await test.step("create a security policy", async () => {
    await admin.getByRole("link", { name: "Security policies" }).click();
    await admin.getByRole("button", { name: "New policy" }).click();
    const form = admin.getByRole("form", { name: "Propose a policy" });
    await form.getByLabel("Name").fill(policy);
    await form.getByLabel("Reason").fill("End-to-end test: only customers may read it");
    const definition = { type: "authorization", match: { path, methods: ["GET"] }, roles: ["customer"] };
    await form.getByLabel(/Definition/).fill(JSON.stringify(definition));
    await form.getByRole("button", { name: "Propose" }).click();
    await expect(admin.getByRole("cell", { name: policy })).toBeVisible();
  });

  await test.step("a second administrator approves it, the first activates it", async () => {
    const reviewer = await asUser(browser, "bank-a-reviewer");
    await reviewer.getByRole("link", { name: "Security policies" }).click();
    await reviewer.getByRole("cell", { name: policy }).click();
    await reviewer.getByRole("button", { name: "Approve this content" }).click();
    await expect(reviewer.getByText(/approved by/)).toBeVisible();
    await reviewer.context().close();

    await admin.reload();
    await admin.getByRole("cell", { name: policy }).click();
    // Its author cannot approve it.
    await expect(admin.getByRole("button", { name: "Approve this content" })).toHaveCount(0);
    await admin.getByRole("button", { name: "Activate" }).click();
    await expect(admin.getByText("Version 1 · in force")).toBeVisible();
    await admin.getByRole("button", { name: "Close" }).click();
  });

  const customer = await token(request, `e2e-customer-${run}`, { roles: ["customer"] });
  await test.step("generate test traffic", async () => {
    // Allowed through to the bank, which has no such page: 404 from the backend,
    // on every gateway, once the bundle is everywhere. Several rounds: six calls
    // alone can all meet the same gateway.
    await expect
      .poll(async () => {
        const answers = new Set<number>();
        for (let i = 0; i < 24; i++) answers.add((await call(request, path, customer)).status());
        return [...answers];
      }, { timeout: 30_000 })
      .toEqual([404]);
  });

  const attacker = `e2e-attacker-${run}`;
  let refused = "";
  await test.step("trigger a controlled attack and see it blocked", async () => {
    const wrongRole = await token(request, attacker, { roles: ["bank_admin"], clearance: 1 });
    for (let i = 0; i < 6; i++) {
      const reply = await call(request, path, wrongRole);
      expect(reply.status()).toBe(403);
      refused = reply.headers()["x-request-id"] ?? refused;
    }
    expect((await call(request, path)).status()).toBe(401); // and without a token
  });

  await test.step("verify the request was blocked, in search", async () => {
    await admin.getByRole("link", { name: "Search" }).click();
    await expect
      .poll(async () => {
        await admin.getByPlaceholder("a path, a user, a request ID").fill(refused);
        await admin.getByRole("button", { name: "Search", exact: true }).click();
        return admin.getByRole("table", { name: "Matching events" }).getByRole("row").count();
      }, { timeout: 30_000 })
      .toBe(2); // the heading and the event
    const row = admin.getByRole("table", { name: "Matching events" }).getByRole("row").nth(1);
    await expect(row).toContainText("Blocked");
    await expect(row).toContainText("ROLE_REQUIRED");
  });

  await test.step("open the security alert", async () => {
    await admin.getByRole("link", { name: "Threat detection" }).click();
    const alertRow = admin.getByRole("row").filter({ hasText: attacker });
    await expect
      .poll(async () => {
        await admin.getByRole("button", { name: "Refresh" }).click();
        return alertRow.count();
      }, { timeout: 60_000 })
      .toBeGreaterThan(0);
    await expect(alertRow.first()).toContainText("Repeatedly tried functions of another role");
    await alertRow.first().click();
    const form = admin.getByRole("form", { name: "Open an incident" });
    await form.getByLabel("Title").fill(`Wrong role on ${path}`);
    await form.getByRole("button", { name: "Open" }).click();
    await expect(admin.getByRole("heading", { name: `Wrong role on ${path}` })).toBeVisible();
  });

  await test.step("investigate the incident", async () => {
    await expect(admin.getByRole("table", { name: "Linked alerts" })).toContainText(attacker);
    const graph = admin.locator("svg.graph");
    await expect(graph.getByRole("button", { name: `Who: ${attacker}` })).toBeVisible();
    await expect(graph.getByRole("button", { name: `What they called: GET ${path}` })).toBeVisible();
    await graph.getByRole("button", { name: `Who: ${attacker}` }).click();
    const links = admin.getByRole("table", { name: "Attack graph links" });
    await expect(links.getByRole("row").filter({ hasText: `GET ${path}` })).toContainText("6");
    await admin.getByLabel("Note for the record").fill("Six refused calls with a bank administrator's role; none reached the bank.");
    await admin.getByRole("button", { name: "Add note" }).click();
    await expect(admin.getByText(/Chain intact: 3 entries/)).toBeVisible();
  });

  await clean();
});
