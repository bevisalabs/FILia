import { test as base, expect, type Page } from "@playwright/test";
import { pathToFileURL } from "node:url";
import { loadState, type State } from "./state";

type Fixtures = {
  state: State;
  mode: "server" | "export";
  /** Opens a UI route (hash part, e.g. "/groups?kind=full") in the current mode. */
  open: (route?: string) => Promise<void>;
  /** Console errors and CSP violations collected during the test; `allow` excuses expected ones. */
  problems: { list: string[]; allow: (re: RegExp) => void };
};

export const test = base.extend<Fixtures>({
  state: async ({}, use) => use(loadState()),
  mode: async ({}, use, info) => use(info.project.metadata.mode as "server" | "export"),
  problems: async ({ page }, use) => {
    const list: string[] = [];
    const allowed: RegExp[] = [];
    page.on("console", (m) => { if (m.type() === "error") list.push(m.text()); });
    page.on("pageerror", (e) => list.push(String(e)));
    await use({ list, allow: (re) => allowed.push(re) });
    expect(list.filter((m) => !allowed.some((re) => re.test(m))), "no console errors or CSP violations").toEqual([]);
  },
  open: async ({ page, state, mode, problems }, use) => {
    void problems;
    let loggedIn = false;
    await use(async (route = "/") => {
      if (mode === "server") {
        if (!loggedIn) { await page.goto(state.loginUrl); loggedIn = true; }
        await page.goto(`${state.origin}/#${route}`);
      } else {
        await page.goto(`${pathToFileURL(state.exportFile).href}#${route}`);
      }
      await page.locator("h1, [data-testid=not-found]").first().waitFor();
    });
  },
});

export { expect };

/** Full paths shown in the first column of the duplicates table. */
export async function groupPaths(page: Page): Promise<string[]> {
  await page.locator("tbody tr").first().waitFor();
  return page.locator("tbody tr td:nth-child(2) a span[title]").evaluateAll((els) => els.map((e) => e.getAttribute("title") ?? ""));
}
