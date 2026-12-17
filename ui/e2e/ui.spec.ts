import { expect, groupPaths, test } from "./fixtures";
import { pathToFileURL } from "node:url";
import { GROUP_QUERIES } from "./state";

test("overview shows the scan summary", async ({ page, open, mode, state }) => {
  await open("/");
  await expect(page.getByRole("heading", { name: "Scan overview" })).toBeVisible();
  await expect(page.getByTestId("mode")).toContainText(mode === "server" ? "Local server" : "Offline export");
  await expect(page.getByText(state.root, { exact: true }).first()).toBeVisible();
  for (const label of ["Reclaimable", "Identical groups", "Partial groups", "Folder pairs"]) {
    await expect(page.getByText(label, { exact: true })).toBeVisible();
  }
  await expect(page.getByText(/truncated copies/)).toBeVisible();
});

test("overview shows the parameters and times of the scan", async ({ page, open, state }) => {
  await open("/");
  const p = page.getByTestId("scan-parameters");
  await expect(p.getByRole("heading", { name: "Scan parameters" })).toBeVisible();
  await expect(p.getByTestId("param-started")).not.toContainText("not recorded");
  await expect(p.getByTestId("param-finished")).toContainText("took");
  // the rescan repeated the configuration stored in the first result, with overrides
  await expect(p.getByTestId("param-config")).toContainText(`stored in ${state.first}`);
  await expect(p.getByTestId("param-overrides")).toContainText("--set inspect.enabled=true");
  await expect(p.getByTestId("param-paths")).toContainText(state.root);
  await expect(p.getByTestId("param-exclude")).toHaveText("*.tmp");
  await expect(p.getByTestId("param-symlinks")).toHaveText("not followed");
  await expect(p.getByTestId("param-prefix-size")).toHaveText("50.0 KiB");
  await expect(p.getByTestId("param-inspection")).toContainText("on");
  await expect(p.getByTestId("param-time-limit")).toHaveText("5 min");
  await expect(p.getByTestId("param-open-archives")).toHaveText("not opened");
  await expect(p.getByTestId("param-temp-limit")).toHaveCount(0); // only with open archives
  await expect(p.getByTestId("param-yara")).toHaveText("every installed set");
  await expect(p.getByTestId("param-rulesets")).toContainText("filia-media@");
  await expect(p.getByTestId("param-rulesets")).not.toContainText("setting:");
  await expect(p.getByTestId("param-sha256")).toHaveText(/^[0-9a-f]{16}…$/);
  const toml = p.getByTestId("config-toml");
  await expect(toml).toBeHidden();
  await p.getByText("Full configuration (TOML)").click();
  await expect(toml).toContainText("[inspect]");
  await expect(toml).toContainText("enabled = true");
  await expect(toml).toContainText('exclude = ["*.tmp"]');
});

test("a result without a stored configuration still opens: not recorded", async ({ page, state, problems }) => {
  void problems;
  await page.goto(pathToFileURL(state.oldExportFile).href);
  const p = page.getByTestId("scan-parameters");
  await expect(p.getByTestId("param-config")).toContainText("not recorded");
  await expect(p.getByTestId("param-finished")).toHaveText("not recorded");
  await expect(p.getByTestId("param-started")).not.toContainText("not recorded");
  await expect(p.getByTestId("config-toml")).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Scan overview" })).toBeVisible();
});

for (const q of GROUP_QUERIES) {
  test(`duplicates list matches the SQL result: ${q}`, async ({ page, open, state }) => {
    await open(`/groups?${q}`);
    const want = state.groupLists[q]!;
    expect(want.length).toBeGreaterThan(0);
    await expect.poll(async () => (await groupPaths(page)).slice(0, want.length)).toEqual(want);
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

test("a folder set shows which folder to keep, and why", async ({ page, open, state }) => {
  await open("/sets?q=Album (2)");
  await page.getByTestId("set-root").first().click();
  const partner = page.getByTestId("set-folder").nth(1);
  await expect(partner).toContainText("Music/Artist/Album");
  await expect(partner.getByTestId("keep")).toHaveText("KEEP THIS");
  const reason = partner.getByTestId("reason");
  await expect(reason).toContainText("Keep Music/Artist/Album –");
  await expect(reason).toContainText("1 file in the other folder is an incomplete version");
  await expect(reason).not.toContainText(state.root);
  // old links to the folders page land on the sets
  await open("/folders");
  await expect(page.getByRole("heading", { name: "Folder sets" })).toBeVisible();
});

test("dark is the default, light can be chosen and is kept", async ({ page, open }) => {
  await open("/");
  const bg = () => page.evaluate(() => getComputedStyle(document.documentElement).colorScheme);
  expect(await bg()).toBe("dark");
  await page.getByRole("button", { name: "Toggle dark mode" }).click();
  await expect.poll(bg).toBe("light");
  await expect.poll(() => page.evaluate(() => document.documentElement.dataset.theme)).toBe("light");
  await page.reload();
  await expect.poll(bg).toBe("light");
  await page.getByRole("button", { name: "Toggle dark mode" }).click();
  await expect.poll(bg).toBe("dark");
});

test("unknown ids show a not-found message", async ({ page, open, problems }) => {
  problems.allow(/status of 404/);
  await open("/groups/987654");
  await expect(page.getByText("Group not found.")).toBeVisible();
  await open("/sets/987654");
  await expect(page.getByText("This folder shares no files with other folders.")).toBeVisible();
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
