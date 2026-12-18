import { defineConfig } from "@playwright/test";

// The browser sees the platform at the same addresses as on the developer's
// machine; tests/proxy.ts forwards them inside the Compose network.
export default defineConfig({
  testDir: "tests",
  globalSetup: "./tests/proxy.ts",
  workers: 1, // one-time codes are used up in order, one login at a time
  fullyParallel: false,
  retries: 0,
  timeout: 180_000,
  expect: { timeout: 15_000 },
  reporter: [["list"]],
  use: {
    baseURL: "http://127.0.0.1:18000",
    trace: "off",
    screenshot: "off",
    actionTimeout: 15_000,
    launchOptions: { args: ["--enable-precise-memory-info"] },
  },
});
