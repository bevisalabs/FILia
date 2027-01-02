import { defineConfig, devices } from "@playwright/test";

// The README screenshots (docs/images/), not a test: run by scripts/screenshots.sh, never by
// `npx playwright test` (that one reads playwright.config.ts, whose testDir is e2e/).
export default defineConfig({
  testDir: "screenshots",
  workers: 1,
  reporter: [["list"]],
  timeout: 600_000,
  use: {
    ...devices["Desktop Chrome"],
    viewport: { width: 1280, height: 800 },
    deviceScaleFactor: 2,
    colorScheme: "light",
    trace: "off",
  },
});
