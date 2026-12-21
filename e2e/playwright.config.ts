import { createHash, X509Certificate } from "node:crypto";
import { defineConfig } from "@playwright/test";

// The browser accepts exactly two certificates, the dashboard's and the
// identity provider's, by the hash of their public keys: nothing else, and no
// blanket exception for certificate errors.
const pins = ["AEGIS_CONTROL_PLANE_CERT", "AEGIS_KEYCLOAK_CERT"].map((name) => {
  const pem = Buffer.from(process.env[name] ?? "", "base64").toString();
  const spki = new X509Certificate(pem).publicKey.export({ type: "spki", format: "der" });
  return createHash("sha256").update(spki).digest("base64");
});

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
    baseURL: "https://127.0.0.1:18000",
    trace: "off",
    screenshot: "off",
    actionTimeout: 15_000,
    launchOptions: { args: ["--enable-precise-memory-info", `--ignore-certificate-errors-spki-list=${pins.join(",")}`] },
  },
});
