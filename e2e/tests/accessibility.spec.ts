import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { asUser } from "./lab";

const TENANT = ["/", "/traffic", "/threats", "/events", "/search", "/incidents", "/reports", "/inventory",
  "/policies", "/scanner", "/ml", "/identity", "/audit", "/settings", "/account"];
const PLATFORM = ["/tenants", "/health", "/models", "/account"];
const WCAG = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

async function problems(page: Page, paths: string[]): Promise<string[]> {
  const found: string[] = [];
  for (const path of paths) {
    await page.goto(path);
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    await page.waitForLoadState("networkidle").catch(() => undefined); // the live page never idles
    await page.waitForTimeout(500);
    const result = await new AxeBuilder({ page }).withTags(WCAG).analyze();
    for (const v of result.violations) {
      found.push(`${path} ${v.impact}: ${v.id} (${v.nodes.length}) ${v.nodes[0]?.target.join(" ")}`);
    }
  }
  return found;
}

test("tenant pages meet WCAG 2.2 AA, in both themes", async ({ browser }) => {
  const admin = await asUser(browser, "bank-a-admin");
  const first = await problems(admin, TENANT);
  await admin.getByRole("button", { name: /theme$/ }).click();
  const other = await problems(admin, TENANT);
  expect([...first, ...other.map((p) => `other theme ${p}`)]).toEqual([]);
});

test("platform pages meet WCAG 2.2 AA", async ({ browser }) => {
  const platform = await asUser(browser, "platform-admin");
  expect(await problems(platform, PLATFORM)).toEqual([]);
});

test("the keyboard reaches a record and the drawer returns focus", async ({ browser }) => {
  const admin = await asUser(browser, "bank-a-admin");
  await admin.goto("/policies");
  const row = admin.getByRole("table", { name: "Policies" }).getByRole("row").nth(1);
  await row.focus();
  await admin.keyboard.press("Enter");
  const dialog = admin.getByRole("dialog");
  await expect(dialog).toBeVisible();
  await admin.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  await expect(row).toBeFocused();
});
