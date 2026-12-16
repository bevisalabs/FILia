import { expect, groupPaths, test } from "./fixtures";
import { GROUP_QUERIES, PAIR_QUERIES } from "./state";

test("overview shows the scan summary", async ({ page, open, mode, state }) => {
  await open("/");
  await expect(page.getByRole("heading", { name: "Scan overview" })).toBeVisible();
  await expect(page.getByTestId("mode")).toContainText(mode === "server" ? "Local server" : "Offline export");
  await expect(page.getByText(state.root, { exact: true })).toBeVisible();
  for (const label of ["Reclaimable", "Identical groups", "Partial groups", "Folder pairs"]) {
    await expect(page.getByText(label, { exact: true })).toBeVisible();
  }
  await expect(page.getByText(/truncated copies/)).toBeVisible();
});

for (const q of GROUP_QUERIES) {
  test(`duplicates list matches the SQL result: ${q}`, async ({ page, open, state }) => {
    await open(`/groups?${q}`);
    const want = state.groupLists[q]!;
    expect(want.length).toBeGreaterThan(0);
    await expect.poll(async () => (await groupPaths(page)).slice(0, want.length)).toEqual(want);
  });
}

for (const q of PAIR_QUERIES) {
  test(`folder pairs list matches the SQL result: ${q}`, async ({ page, open, state }) => {
    await open(`/folders?${q}`);
    const want = state.pairLists[q]!;
    expect(want.length).toBeGreaterThan(0);
    const got = async () =>
      page.getByTestId("pair").evaluateAll((els) =>
        els.map((e) => [...e.querySelectorAll("span[title]")].map((s) => s.getAttribute("title")).join("|")));
    await expect.poll(async () => (await got()).slice(0, want.length)).toEqual(want);
  });
}

test("filters and search update the list and the URL", async ({ page, open }) => {
  await open("/groups");
  await page.getByRole("radio", { name: "Truncated" }).click();
  await expect(page).toHaveURL(/kind=truncated/);
  await expect(page.locator("tbody tr").first()).toContainText("truncated");
  await page.getByRole("radio", { name: "All" }).click();
  await page.getByRole("searchbox").fill("setup (1)");
  await expect(page.getByTestId("group-total")).toHaveText("1 groups");
  await expect(page).toHaveURL(/q=setup/);
});

test("partial match explains truncated and complete versions", async ({ page, open }) => {
  await open("/groups?q=holiday.mp4");
  await page.locator("tbody tr").first().click();
  await expect(page.getByRole("heading", { name: "Partial match" })).toBeVisible();
  const variants = page.getByTestId("variant");
  await expect(variants).toHaveCount(2);
  await expect(variants.nth(0)).toContainText("Truncated copy of version 2");
  await expect(variants.nth(0)).toContainText("holiday.mp4.part");
  await expect(variants.nth(1)).toContainText("Complete version");
});

test("folder comparison suggests the complete folder", async ({ page, open, state }) => {
  await open("/folders?q=Album (2)");
  await page.getByTestId("pair").first().click();
  const reason = page.getByTestId("reason");
  await expect(reason).toContainText("Keep Music/Artist/Album –");
  await expect(reason).toContainText("1 file in the other folder is an incomplete version");
  await expect(reason).not.toContainText(state.root);
  const keep = page.getByTestId("keep-column");
  await expect(keep).toContainText("SUGGESTED TO KEEP");
  await expect(keep.locator("[data-status=complete]")).toHaveCount(1);
  const other = page.getByTestId("other-column");
  await expect(other.locator("[data-status=truncated]")).toContainText("beginning of 02 - Song.mp3");
  await page.getByLabel("Hide files identical in both folders").check();
  await expect(other.locator("[data-status=identical]")).toHaveCount(0);
});

test("dark mode toggle persists", async ({ page, open }) => {
  await open("/");
  const before = await page.evaluate(() => document.documentElement.dataset.theme ?? "");
  await page.getByRole("button", { name: "Toggle dark mode" }).click();
  const after = await page.evaluate(() => document.documentElement.dataset.theme);
  expect(after).not.toBe(before);
  await page.reload();
  await expect.poll(() => page.evaluate(() => document.documentElement.dataset.theme)).toBe(after);
});

test("unknown ids show a not-found message", async ({ page, open, problems }) => {
  problems.allow(/status of 404/);
  await open("/groups/987654");
  await expect(page.getByText("Group not found.")).toBeVisible();
  await open("/folders/987654");
  await expect(page.getByText("Folder pair not found.")).toBeVisible();
});

test("server: the API refuses requests without the session", async ({ page, state, mode }) => {
  test.skip(mode !== "server", "server only");
  const res = await page.request.get(`${state.origin}/api/overview`);
  expect(res.status()).toBe(401);
  await page.goto(`${state.origin}/`);
  await expect(page.getByRole("alert")).toContainText("session required");
});

test("rescan: overview summarizes the changes and the exclude pattern", async ({ page, open }) => {
  await open("/");
  const sum = page.getByTestId("changes-summary");
  await expect(sum).toContainText("Changes since the previous scan");
  for (const [n, label] of [["1", "New"], ["1", "Modified"], ["1", "Moved"], ["1", "Removed"]]) {
    await expect(sum.getByRole("link", { name: `${n} ${label}` })).toBeVisible();
  }
  await expect(page.getByTestId("excluded")).toContainText("Excluded 1 file or folder by *.tmp");
  await sum.getByRole("link", { name: "1 Moved" }).click();
  await expect(page).toHaveURL(/#\/changes\?kind=moved/);
});

test("rescan: the changes page lists and filters every change", async ({ page, open }) => {
  await open("/changes");
  await expect(page.getByRole("link", { name: "Changes", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(page.getByTestId("change-total")).toHaveText("4 changes");
  const rows = page.getByTestId("change");
  await expect(rows).toHaveCount(4);
  const moved = page.locator("[data-testid=change][data-kind=moved]");
  await expect(moved).toContainText("letter-renamed.txt");
  await expect(moved).toContainText("from");
  await expect(moved).toContainText("letter-000.txt");
  await expect(page.locator("[data-kind=removed]")).toContainText("letter-001.txt");
  await expect(page.locator("[data-kind=new]")).toContainText("new-note.txt");
  await expect(page.locator("[data-kind=modified]")).toContainText("error.log");

  await page.getByRole("radio", { name: "Removed" }).click();
  await expect(page).toHaveURL(/kind=removed/);
  await expect(rows).toHaveCount(1);
  await page.getByRole("radio", { name: "All" }).click();
  await page.getByRole("searchbox").fill("letter-000");
  await expect(page.getByTestId("change-total")).toHaveText("1 changes");
  await expect(rows.first()).toHaveAttribute("data-kind", "moved");
});
