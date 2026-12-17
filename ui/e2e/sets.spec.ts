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

test("a duplicate group opens as tile maps with all copies lit", async ({ page, open }) => {
  await open("/groups?kind=full&sort=members");
  const row = page.locator("tbody tr").first();
  const copies = Number(await row.locator("td").nth(2).innerText());
  await row.click();
  await expect(page.getByRole("heading", { name: "Identical files" })).toBeVisible();
  await expect(page.getByTestId("copy-count")).toHaveText(`×${copies}`);
  await expect(page.getByTestId("location")).toHaveCount(copies);
  await expect(page.locator("[data-testid=set-folder] button[aria-pressed=true]")).toHaveCount(copies);
});

test("a partial match shows its versions and lights up all of them", async ({ page, open }) => {
  await open("/groups?q=holiday.mp4");
  await page.locator("tbody tr").first().click();
  await expect(page.getByRole("heading", { name: "Partial match" })).toBeVisible();
  await expect(page.getByTestId("variant")).toHaveCount(2);
  const lit = page.locator("[data-testid=set-folder] button[data-key^=p]");
  expect(await lit.count()).toBeGreaterThanOrEqual(2);
  await page.getByRole("button", { name: /holiday\.mp4\.part: .*truncated copy/ }).click();
  await expect(page.locator("[data-testid=location][data-kind=complete]")).toHaveCount(1);
});

test("the versions of a partial match are compared block by block and byte by byte", async ({ page, open, mode }) => {
  await open("/groups?q=holiday.mp4");
  await page.locator("tbody tr").first().click();
  const diff = page.getByTestId("version-diff");
  if (mode === "export") {
    await expect(diff.getByTestId("no-bytes")).toContainText("filia serve");
    return;
  }
  const rows = diff.getByTestId("version-row");
  await expect(rows).toHaveCount(2);
  // the interrupted download: identical, then it ends, the rest is missing
  const part = rows.nth(1);
  await expect(part.getByTestId("missing")).toContainText("blocks missing");
  await part.locator("button[data-kind=end]").click();
  await expect(diff.getByTestId("hex-summary")).toContainText(/Identical up to 0x[0-9a-f]+, where version \d ends/);
  await expect(diff.getByTestId("hex-row").first()).toBeVisible();
  // each side also shows its bytes as text, 16 characters a row, dots for non-printable bytes
  const text = diff.getByTestId("hex-row").first().getByTestId("hex-ascii");
  await expect(text).toHaveCount(2);
  expect((await text.first().textContent())!.length).toBe(16);
});
