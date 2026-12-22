import { expect, test } from "@playwright/test";
import { asUser } from "./lab";

// Run by scripts/dev.py while k6 offers 1,000 requests a second to the gateways.
// The live view must keep up without growing or freezing. How many the gateways
// complete on this machine is reported by k6, not claimed here.
// Events a second the page must show: lower where the machine cannot complete 500.
const ENOUGH = Number(process.env.LIVE_RATE || 500);

test("the live view stays stable while 1,000 requests a second are offered @live", async ({ browser }) => {
  test.skip(!process.env.LIVE, "needs the load that dev.py runs alongside");
  test.setTimeout(240_000);
  const analyst = await asUser(browser, "bank-a-analyst");
  await analyst.addInitScript(() => {
    const w = window as unknown as { __long: number[] };
    w.__long = [];
    new PerformanceObserver((list) => { for (const e of list.getEntries()) w.__long.push(e.duration); })
      .observe({ type: "longtask", buffered: true });
  });
  await analyst.goto("/traffic");
  await expect(analyst.getByText("Live", { exact: true })).toBeVisible();
  const tiles = analyst.getByRole("region", { name: "Rates over the last ten seconds" });
  const rate = async () => {
    const values = await tiles.locator(".value").allTextContents();
    return values.slice(0, 4).reduce((sum, v) => sum + Number(v.replace(/[^0-9.]/g, "") || 0), 0);
  };
  await expect.poll(rate, { timeout: 60_000, intervals: [1000] }).toBeGreaterThan(ENOUGH);

  const heap = () => analyst.evaluate(() => (performance as unknown as { memory: { usedJSHeapSize: number } }).memory.usedJSHeapSize);
  const startHeap = await heap();
  const rates: number[] = [];
  let mostRows = 0;
  for (let second = 0; second < 60; second++) {
    await analyst.waitForTimeout(1000);
    rates.push(await rate());
    mostRows = Math.max(mostRows, await analyst.getByRole("table", { name: "Sampled live events" }).getByRole("row").count());
  }
  const long = await analyst.evaluate(() => (window as unknown as { __long: number[] }).__long);
  const grown = (await heap()) - startHeap;
  const steady = rates.filter((r) => r > ENOUGH).length;
  console.log(`rates min ${Math.min(...rates)} max ${Math.max(...rates)}; ${steady}/60 s above ${ENOUGH}; rows ${mostRows}; ` +
    `long tasks ${long.length} (longest ${Math.round(Math.max(0, ...long))} ms); heap +${Math.round(grown / 1e6)} MB`);
  await expect(analyst.getByText("Live", { exact: true })).toBeVisible(); // never dropped
  expect(steady).toBeGreaterThanOrEqual(50);
  expect(mostRows).toBeLessThanOrEqual(201); // the heading and at most 200 events
  expect(long.filter((d) => d > 200)).toEqual([]);
  expect(grown).toBeLessThan(30e6);
});
