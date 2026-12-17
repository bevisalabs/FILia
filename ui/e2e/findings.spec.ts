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
