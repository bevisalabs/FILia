import { defineConfig, devices } from "@playwright/test";

// The same specs run against `filia serve` and against the offline HTML export.
export default defineConfig({
  testDir: "e2e",
  globalSetup: "./e2e/global-setup.ts",
  globalTeardown: "./e2e/global-teardown.ts",
  fullyParallel: true,
  reporter: [["list"]],
  use: { trace: "off", viewport: { width: 1280, height: 900 } },
  projects: [
    { name: "server", use: { ...devices["Desktop Chrome"] }, metadata: { mode: "server" } },
    { name: "export", use: { ...devices["Desktop Chrome"] }, metadata: { mode: "export" } },
  ],
});
