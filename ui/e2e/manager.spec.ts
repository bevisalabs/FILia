import { expect, test } from "@playwright/test";
import { loadState } from "./state";

// `filia manager`: the watches page and the results of each watch (read-only)
test.beforeEach(async ({ page }, info) => {
  test.skip(info.project.name !== "server", "server only");
  const errors: string[] = [];
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  page.on("pageerror", (e) => errors.push(String(e)));
  (page as unknown as { errors: string[] }).errors = errors;
  await page.goto(loadState().manager.loginUrl);
});

test.afterEach(async ({ page }, info) => {
  if (info.project.name !== "server") return;
  expect((page as unknown as { errors: string[] }).errors).toEqual([]);
});

test("watches page shows every watch with its last scan", async ({ page }) => {
  await expect(page.getByRole("heading", { name: "Watched folders" })).toBeVisible();
  await expect(page.getByTestId("mode")).toHaveText("Manager · read-only");
  const cards = page.getByTestId("watch");
  await expect(cards).toHaveCount(2);
  const lib = page.locator("[data-testid=watch][data-name=library]");
  await expect(lib).toContainText("every 1d");
  await expect(lib.getByTestId("last-run")).toContainText(/Last scan .* files/);
  await expect(lib.getByTestId("state")).toContainText("Next scan in");
  await expect(page.locator("[data-name=docs]")).toContainText("every 6h");
  await lib.getByText("History (1)").click();
  await expect(lib.locator("tbody tr")).toHaveCount(1);
  // read-only: no buttons that change anything
  await expect(page.getByRole("button", { name: /run|delete|remove|add/i })).toHaveCount(0);
});

test("a watch's result is browsed like a report", async ({ page }) => {
  await page.locator("[data-name=library]").getByRole("link", { name: "Open latest result →" }).click();
  await expect(page).toHaveURL(/#\/w\/library\/$/);
  await expect(page.getByRole("heading", { name: "Scan overview" })).toBeVisible();
  await expect(page.getByTestId("crumb")).toHaveText("library");
  await page.getByRole("link", { name: "Duplicates" }).click();
  await expect(page).toHaveURL(/#\/w\/library\/groups/);
  await expect(page.locator("tbody tr").first()).toBeVisible();
  await page.getByRole("radio", { name: "Truncated" }).click();
  await expect(page).toHaveURL(/#\/w\/library\/groups\?kind=truncated/);
  await page.locator("tbody tr").first().click();
  await expect(page).toHaveURL(/#\/w\/library\/groups\/\d+/);
  await expect(page.getByRole("heading", { name: "Partial match" })).toBeVisible();
  await page.getByRole("link", { name: "Watches" }).click();
  await expect(page.getByRole("heading", { name: "Watched folders" })).toBeVisible();
});

test("deep links select the watch", async ({ page }) => {
  const { origin } = loadState().manager;
  await page.goto(`${origin}/#/w/docs/folders`);
  await expect(page.getByTestId("crumb")).toHaveText("docs");
  await expect(page.getByRole("heading", { name: "Folders with shared files" })).toBeVisible();
  // the docs watch only covers Documents: no music in its duplicates
  await page.goto(`${origin}/#/w/docs/groups?q=Song`);
  await expect(page.getByTestId("group-total")).toHaveText("0 groups");
});

test("an unknown watch shows that there is no result", async ({ page }) => {
  const { origin } = loadState().manager;
  (page as unknown as { errors: string[] }).errors.length = 0;
  page.removeAllListeners("console");
  await page.goto(`${origin}/#/w/nope/`);
  await expect(page.getByTestId("no-result")).toContainText("No result for nope yet");
});
