import { expect, test } from "@playwright/test";
import { asUser, direct } from "./lab";

// Hiding a control is a convenience. The server is the control: a low role
// calling the API directly, with its own valid session, is refused.
test("an analyst's direct API calls beyond its role are refused", async ({ browser }) => {
  const analyst = await asUser(browser, "bank-a-analyst");
  const nav = analyst.getByRole("navigation");
  for (const hidden of ["Audit log", "Tenants", "System health", "Model registry"]) {
    await expect(nav.getByRole("link", { name: hidden })).toHaveCount(0);
  }
  const policies = await (await direct(analyst, "GET", "/policies")).json();
  const definition = { type: "authorization", match: { path: "/x", methods: ["GET"] }, public: true };
  const attempts: [string, string, unknown?][] = [
    ["POST", "/policies", { name: "analyst policy", definition, reason: "should not work" }],
    ["POST", `/policies/${policies[0].id}/versions/1/approve`, { content_hash: "0".repeat(64) }],
    ["POST", `/policies/${policies[0].id}/versions/1/activate`],
    ["GET", "/audit-logs"],
    ["GET", "/members"],
    ["POST", "/members", { email: "friend@aegis.test" }],
    ["POST", "/credentials", { name: "backdoor", roles: ["reporting"] }],
    ["PUT", "/rules/function_abuse", { enabled: false, reason: "too noisy" }],
    ["POST", "/apis", { name: "shadow", upstream: "bank-a-customer" }],
    ["POST", "/revocations", { kind: "subject", value: "bank-a-admin", reason: "lock the admin out" }],
    ["GET", "/tenants"],
    ["GET", "/platform/health"],
  ];
  const results = [];
  for (const [method, path, data] of attempts) {
    results.push(`${method} ${path} ${(await direct(analyst, method, path, data)).status()}`);
  }
  expect(results).toEqual(attempts.map(([method, path]) => `${method} ${path} 403`));

  // Without the CSRF token, even what the analyst may do is refused.
  const noToken = await direct(analyst, "POST", "/incidents", { title: "no token", severity: "LOW" }, false);
  expect(noToken.status()).toBe(403);
});

test("ending the other sessions logs the other browser out, and not this one", async ({ browser }) => {
  const other = await asUser(browser, "bank-b-analyst");
  const mine = await asUser(browser, "bank-b-analyst");
  await mine.getByRole("link", { name: /bank-b-analyst/ }).click();
  await expect(mine.getByRole("heading", { level: 1, name: "Your account" })).toBeVisible();
  await expect(mine.getByRole("table", { name: "Your sessions" })).toContainText("this one");
  await mine.getByRole("button", { name: "End all other sessions" }).click();
  await expect(mine.getByRole("button", { name: "End", exact: true })).toHaveCount(0);
  await other.goto("/");
  await expect(other.getByRole("button", { name: "Sign in" })).toBeVisible();
  await mine.reload();
  await expect(mine.getByRole("button", { name: "Log out" })).toBeVisible();
});
