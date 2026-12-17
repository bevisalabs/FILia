import { expect, test } from "./fixtures";

// The inspection add-on: anomalies in photos and videos (scan --inspect)
test("findings are listed, counted and explained", async ({ page, open }) => {
  await open("/");
  await expect(page.getByText("Anomalies", { exact: true })).toBeVisible();
  await page.getByRole("link", { name: /^Findings \(\d+\)$/ }).click();
  await expect(page.getByRole("heading", { name: "Anomalies in photos and videos" })).toBeVisible();
  await expect(page.getByTestId("sev-high")).toContainText(/[1-9]/);
  const djvu = page.locator("[data-testid=finding][data-rule=FM-001]");
  await expect(djvu).toContainText("Downloads/invoice.jpg");
  await expect(djvu).toContainText("DjVu document disguised");
  await expect(page.locator("[data-testid=finding][data-rule=FM-011]")).toContainText("Pictures/avatar.gif");

  // the reason and the references of a rule
  const rule = page.locator("[data-testid=rule][data-rule=FM-001]");
  await rule.getByRole("button", { name: "why?" }).click();
  await expect(rule.getByTestId("rule-description")).toContainText("CVE-2021-22204");
});

test("findings can be filtered by severity, rule and text", async ({ page, open }) => {
  await open("/findings");
  const rows = page.getByTestId("finding");
  // the list loads after the page (one page of rows at once): count it once it is there
  await expect(rows.first()).toBeVisible();
  const all = await rows.count();
  await page.getByTestId("sev-high").click();
  await expect(page).toHaveURL(/severity=high/);
  await expect(rows.first()).toHaveAttribute("data-severity", "high");
  await page.getByRole("radio", { name: "All" }).click();
  await page.getByRole("searchbox").fill("avatar");
  await expect(rows.first()).toContainText("avatar.gif");
  expect(await rows.count()).toBeLessThan(all);
  await page.getByRole("searchbox").fill("");
  await page.locator("[data-testid=rule][data-rule=FM-001]").getByRole("button", { name: /FM-001/ }).click();
  await expect(page).toHaveURL(/rule=FM-001/);
  await expect(rows).toHaveCount(1);
});

test("the bytes behind a finding: the script as text, its hex, and the file now", async ({ page, open, mode }) => {
  await open("/findings?q=avatar");
  const row = page.locator("[data-testid=finding][data-rule=FM-011]");
  await expect(row).toContainText("Pictures/avatar.gif");
  if (mode === "export") {
    // the export holds no file contents
    await expect(row.getByTestId("show-bytes")).toHaveCount(0);
    return;
  }
  await row.getByTestId("show-bytes").click();
  const ev = page.getByTestId("evidence");
  // the PHP appended after the GIF trailer, as text and as bytes
  await expect(ev.getByTestId("evidence-text")).toContainText("<?php system($_GET['c']); ?>");
  await expect(ev.getByTestId("evidence-match")).not.toBeEmpty();
  await expect(ev.getByTestId("evidence-location")).toContainText("after the end of the GIF");
  const hex = ev.getByTestId("evidence-hex");
  await expect(hex.locator("[data-marked]").first()).toBeVisible();
  await expect(hex.getByTestId("hex-ascii").filter({ hasText: "system($_GET" }).first()).toBeVisible();
  // the file as it is on disk: the GIF header and the mark
  await ev.getByRole("radio", { name: "File now" }).click();
  const file = ev.getByTestId("file-hex");
  await expect(file.getByTestId("hex-row").first()).toContainText("00000000");
  await expect(file.getByTestId("hex-ascii").first()).toContainText("GIF89a");
  await expect(file.locator("[data-marked]").first()).toBeVisible();
  await row.getByTestId("show-bytes").click();
  await expect(page.getByTestId("evidence")).toHaveCount(0);
});
