import { expect, test } from "./fixtures";

// Folder sets: tile maps of a folder and every folder sharing files with it
test("the set list leads to the tile maps of a folder", async ({ page, open }) => {
  await open("/sets");
  await expect(page.getByRole("heading", { name: "Folder sets" })).toBeVisible();
  await expect(page.getByTestId("set-root").first()).toBeVisible();
  await page.getByRole("searchbox").fill("Pictures/2023/Summer");
  await expect(page).toHaveURL(/#\/sets\?q=/);
  await page.getByTestId("set-root").filter({ hasNotText: "Copy" }).first().click();
  await expect(page).toHaveURL(/#\/sets\/\d+$/);
  await expect(page.getByRole("heading", { name: /share files with/ })).toContainText("Pictures/2023/Summer");
  const folders = page.getByTestId("set-folder");
  await expect(folders.first()).toContainText("ROOT");
  expect(await folders.count()).toBeGreaterThanOrEqual(3);
  await expect(page.getByTestId("set-scroll")).toHaveAttribute("role", "region");
});

test("selecting a tile lights up every copy and lists its locations", async ({ page, open }) => {
  await open("/sets?q=Pictures/2023/Summer");
  await page.getByTestId("set-root").filter({ hasNotText: "Copy" }).first().click();
  const root = page.getByTestId("set-folder").first();
  // IMG_1000.jpg is in Summer, Summer - Copy and the backup
  const tile = root.getByRole("button", { name: /^IMG_1000\.jpg: 3 copies/ });
  await tile.click();
  await expect(tile).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByTestId("copy-count")).toHaveText("×3");
  const locations = page.getByTestId("location");
  await expect(locations).toHaveCount(3);
  await expect(locations.first()).toHaveAttribute("data-kind", "this");
  const key = await tile.getAttribute("data-key");
  await expect(page.locator(`[data-key="${key}"][aria-pressed=true]`)).toHaveCount(3);
  await tile.click();
  await expect(page.getByTestId("copies")).toContainText("Select a tile");
});

test("truncated copies show how much of the file is there", async ({ page, open }) => {
  await open("/sets?q=Album");
  await page.getByTestId("set-root").first().click();
  const part = page.getByRole("button", { name: /truncated copy \(\d+ %\)/ }).first();
  await expect(part).toBeVisible();
  await part.click();
  await expect(page.locator("[data-testid=location][data-kind=complete]")).toHaveCount(1);
  await page.getByTestId("set-folder").nth(1).getByRole("link", { name: "make root" }).click();
  await expect(page.getByTestId("set-folder").first()).toContainText("ROOT");
});

test("a folder pair links to the sets of both folders", async ({ page, open }) => {
  await open("/folders?q=Album (2)");
  await page.getByTestId("pair").first().click();
  await page.getByTestId("set-a").click();
  await expect(page).toHaveURL(/#\/sets\/\d+$/);
  await expect(page.getByTestId("set-folder").first()).toBeVisible();
});
