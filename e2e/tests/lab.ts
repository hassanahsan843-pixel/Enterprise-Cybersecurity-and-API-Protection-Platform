import { createHmac, randomUUID } from "node:crypto";
import { expect, type APIRequestContext, type Browser, type Page } from "@playwright/test";

export const GATEWAY = "https://envoy:8080";
export const ISSUER = "https://issuer:8000";
export const BANK_A = { Host: "bank-a.lab.test" };
export const run = randomUUID().slice(0, 8);

const used: Record<string, number> = {};

// RFC 6238, as an authenticator app computes it. A code works once, so each
// login takes the next unused one; Keycloak accepts one step ahead.
function oneTimeCode(user: string, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const digest = createHmac("sha1", process.env.AEGIS_LAB_OTP_SECRET ?? "").update(counter).digest();
  const start = digest[digest.length - 1]! & 15;
  return String((digest.readUInt32BE(start) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

async function nextStep(user: string): Promise<number> {
  let step = Math.max(Math.floor(Date.now() / 30_000), (used[user] ?? 0) + 1);
  while (step > Math.floor(Date.now() / 30_000) + 1) {
    await new Promise((r) => setTimeout(r, 1000));
  }
  used[user] = step;
  return step;
}

// Through Keycloak's own pages, as a person does.
export async function logIn(page: Page, user: string): Promise<void> {
  await page.goto("/");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.locator("#username").fill(user);
  await page.locator("#password").fill(process.env.AEGIS_LAB_PASSWORD ?? "");
  await page.locator("#kc-login").click();
  // An earlier run may have used this step's code already.
  for (let attempt = 0; attempt < 3 && (await page.locator("#otp").count()); attempt++) {
    await page.locator("#otp").fill(oneTimeCode(user, await nextStep(user)));
    await page.locator("#kc-login").click();
    await page.waitForLoadState();
    if (await page.locator("#otp").count()) await page.waitForTimeout(1200);
  }
  await expect(page.getByRole("button", { name: "Log out" })).toBeVisible();
}

export async function asUser(browser: Browser, user: string): Promise<Page> {
  const page = await (await browser.newContext()).newPage();
  await logIn(page, user);
  return page;
}

export async function token(request: APIRequestContext, sub: string, claims: Record<string, unknown>): Promise<string> {
  const reply = await request.post(`${ISSUER}/bank-a/token`, { data: { sub, claims } });
  expect(reply.ok()).toBeTruthy();
  return (await reply.json()).access_token;
}

export async function call(request: APIRequestContext, path: string, bearer?: string) {
  const headers: Record<string, string> = { ...BANK_A };
  if (bearer) headers.Authorization = `Bearer ${bearer}`;
  return request.get(`${GATEWAY}${path}`, { headers, maxRedirects: 0 });
}

// The dashboard's own API with this page's session, as a script on it could.
export async function direct(page: Page, method: string, path: string, data?: unknown, csrf = true) {
  const me = await (await page.request.get("/api/v1/auth/me")).json();
  const headers: Record<string, string> = csrf ? { "X-CSRF-Token": me.csrf_token } : {};
  return page.request.fetch(`/api/v1${path}`, { method, data, headers });
}

// Hostile markup in data must stay text: any of these running sets the flag.
export const HOSTILE = [
  `<img src=x onerror="window.__owned=1">`,
  `<script>window.__owned=1</script>`,
  `"><svg onload="window.__owned=1">`,
];

export async function watchForScripts(page: Page) {
  const problems: string[] = [];
  page.on("dialog", (d) => { problems.push(`dialog: ${d.message()}`); void d.dismiss(); });
  page.on("pageerror", (e) => problems.push(`page error: ${e.message}`));
  await page.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", (e) => {
      (window as unknown as { __csp: string[] }).__csp = [...((window as unknown as { __csp?: string[] }).__csp ?? []), e.violatedDirective];
    });
  });
  return async () => {
    const state = await page.evaluate(() => ({
      owned: (window as unknown as { __owned?: number }).__owned,
      csp: (window as unknown as { __csp?: string[] }).__csp ?? [],
      injected: document.querySelectorAll("img[src='x'], main script, svg[onload]").length,
    }));
    expect(problems).toEqual([]);
    expect(state).toEqual({ owned: undefined, csp: [], injected: 0 });
  };
}
