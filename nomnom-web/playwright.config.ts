import { defineConfig, devices } from "@playwright/test";
import { randomBytes } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// Browser tests of the *built* app, in three groups:
//
//   desktop, phone  the whole UI on two viewports, with no relay at all: every
//                   request to it is aborted and state is seeded into the
//                   browser. Also the installable/offline shell (pwa.spec.ts).
//   relay           the app against a real relay running on this machine
//                   (`wrangler dev` from ../relay-worker), two browser contexts
//                   standing in for two devices (relay.spec.ts).
//
// Nothing here can reach the production relay or needs a real secret: the
// local relay gets a secret and a channel password made up for the run, and
// an empty data directory.

const APP = "http://localhost:4173";
const RELAY = "http://localhost:8799";
const RELAY_APP = "http://localhost:4174";

// Made up once per run. Workers re-read this file, so the values travel in the
// environment and are only generated if not already there.
process.env.NOMNOM_E2E_RELAY_SECRET ??= randomBytes(24).toString("base64url");
process.env.NOMNOM_E2E_PASSWORD ??= `e2e ${randomBytes(12).toString("base64url")}`;
process.env.NOMNOM_E2E_RELAY_STATE ??= mkdtempSync(join(tmpdir(), "nomnom-e2e-relay-"));

const relayOnly = /relay\.spec\.ts/;

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  workers: process.env.CI ? 1 : undefined,
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "html",
  use: {
    baseURL: APP,
    trace: "on-first-retry",
    // A service worker would sit between the page and the request blocking
    // the tests rely on. Only pwa.spec.ts turns it on.
    serviceWorkers: "block",
  },
  // Self-building so a stale dist can never mask a regression, locally or in CI.
  webServer: [
    {
      command: "npm run build && npm run preview -- --port 4173 --strictPort",
      url: APP,
      reuseExistingServer: !process.env.CI,
      timeout: 120_000,
    },
    {
      // Vars given here override wrangler.toml and any local .dev.vars.
      command:
        "npx wrangler dev --port 8799 --persist-to \"$NOMNOM_E2E_RELAY_STATE\" " +
        "--var NOMNOM_HMAC_SECRET:$NOMNOM_E2E_RELAY_SECRET " +
        `--var CORS_ORIGINS:${RELAY_APP} --var VERSION:e2e`,
      cwd: "../relay-worker",
      url: `${RELAY}/health`,
      reuseExistingServer: false,
      timeout: 120_000,
      env: { WRANGLER_SEND_METRICS: "false", CI: "1" },
    },
    {
      // The same app, built to talk to the local relay.
      command:
        "npx vite build --outDir dist-e2e --emptyOutDir && " +
        "npx vite preview --outDir dist-e2e --port 4174 --strictPort",
      url: RELAY_APP,
      reuseExistingServer: false,
      timeout: 120_000,
      env: { VITE_RELAY_URL: RELAY },
    },
  ],
  projects: [
    // Every UI test runs on a desktop and on a phone-sized touch viewport: the
    // layout differs (sidebar vs top bar) and phones are where it has broken.
    { name: "desktop", testIgnore: relayOnly, use: { ...devices["Desktop Chrome"] } },
    { name: "phone", testIgnore: relayOnly, use: { ...devices["Pixel 7"] } },
    { name: "relay", testMatch: relayOnly, use: { ...devices["Desktop Chrome"], baseURL: RELAY_APP } },
  ],
});
