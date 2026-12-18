import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { expect, test } from "./fixtures";

const repo = resolve(import.meta.dirname, "..", "..");

function filiaBin(): string {
  if (process.env.FILIA_BIN) return process.env.FILIA_BIN;
  const exe = process.platform === "win32" ? "filia.exe" : "filia";
  const found = ["release", "debug"].map((m) => join(repo, "target", m, exe)).filter((p) => existsSync(p));
  found.sort((a, b) => statSync(b).mtimeMs - statSync(a).mtimeMs);
  if (!found[0]) throw new Error("build the CLI first: cargo build -p filia-cli");
  return found[0];
}

// The single-file check of `filia serve`: one uploaded file through every engine.
// A GIF with PHP after its end, named with a right-to-left override.
const GIF = Buffer.concat([
  Buffer.from("474946383961010001000000002c00000000010001000002024401003b", "hex"),
  Buffer.from("<?php system($_GET['c']); ?>"),
]);
const NAME = "avatar\u202Egpj.gif";

test.describe("single-file check", () => {
  test.beforeEach(({ mode }) => {
    test.skip(mode !== "server", "uploads need the server");
  });

  test("the result links to the start screen, which shows the host and the CLI", async ({ page, open }) => {
    await open("/");
    await page.getByRole("link", { name: "Check a file" }).click();
    await expect(page.getByRole("heading", { name: "Check one file with every engine" })).toBeVisible();
    await expect(page.getByTestId("check-drop")).toBeVisible();
    // no container engine here: the sandbox cannot be chosen, and says why
    await expect(page.getByTestId("check-sandbox")).toBeDisabled();
    await expect(page.getByTestId("host-sandbox")).toContainText("not available");
    await expect(page.getByText("$ filia check FILE")).toBeVisible();
    await page.getByRole("link", { name: "Result" }).click();
    await expect(page.getByRole("heading", { name: "Scan overview" })).toBeVisible();
  });

  test("uploads one file, follows it, and shows every engine honestly", async ({ page, open }) => {
    test.setTimeout(120_000);
    await open("/check");
    await page.getByTestId("check-file").setInputFiles({ name: NAME, mimeType: "image/gif", buffer: GIF });
    // the name is shown escaped, never as it would act
    await expect(page.getByTestId("check-picked")).toHaveText("avatar<U+202E>gpj.gif");
    await page.getByTestId("check-go").click();
    await expect(page).toHaveURL(/#\/check\/[0-9a-f]{32}$/);

    const res = page.getByTestId("check-result");
    await expect(res).toBeVisible({ timeout: 60_000 });
    await expect(page.getByTestId("check-name")).toHaveText("avatar<U+202E>gpj.gif");
    await expect(page.getByTestId("check-verdict")).toHaveAttribute("data-verdict", "high");
    await expect(page.getByTestId("check-type")).toContainText("gif");
    await expect(page.getByTestId("check-sha256")).toHaveText(/^[0-9a-f]{64}$/);

    const engine = (key: string) => page.locator(`[data-testid=engine][data-key="${key}"]`);
    await expect(engine("structure")).toHaveAttribute("data-state", "findings");
    await expect(engine("structure")).toContainText("FM-042");
    await expect(engine("names")).toHaveAttribute("data-state", "findings");
    await expect(engine("bitstream")).toHaveAttribute("data-state", "not-applicable");
    // engines that did not run are shown as such, never as clean
    await expect(engine("yara")).toHaveAttribute("data-state", /^not-(installed|available)$/);
    await expect(engine("models")).toHaveAttribute("data-state", "not-available");
    await expect(engine("clamav")).toHaveAttribute("data-state", "planned");
    await expect(engine("sandbox")).toHaveAttribute("data-state", "not-available");
    await expect(engine("sandbox-vm")).toHaveAttribute("data-state", "not-available");
    await expect(page.getByTestId("engine-android")).toContainText("planned");
    const clean = await page.locator("[data-testid=engine][data-state=clean]").count();
    await expect(page.getByTestId("count-clean")).toHaveText(String(clean));
    await expect(page.getByTestId("check-donut")).toHaveAttribute("aria-label", /^2 of \d+ engines reported findings$/);

    // the same findings view as a file of a mass scan
    await page.getByTestId("tab-findings").click();
    await expect(page).toHaveURL(/tab=findings/);
    await expect(page.locator("[data-testid=finding][data-rule=FM-042]")).toBeVisible();
    await page.locator("[data-testid=rule][data-rule=FM-042]").getByRole("button", { name: /FM-042/ }).click();
    await expect(page).toHaveURL(/tab=findings.*rule=FM-042|rule=FM-042.*tab=findings/);
    await expect(page.getByTestId("finding")).toHaveCount(1);

    // the result can be kept
    await expect(page.getByTestId("check-save")).toHaveAttribute("href", /^\/api\/check\/[0-9a-f]{32}\/result\.filia$/);
    await page.getByTestId("check-another").click();
    await expect(page.getByTestId("check-start")).toBeVisible();
  });

  test("filia check FILE --serve opens the check of that file", async ({ page }) => {
    const dir = mkdtempSync(join(tmpdir(), "filia-check-"));
    const file = join(dir, "invoice.gif");
    writeFileSync(file, GIF);
    const env = { ...process.env, FILIA_SANDBOX_ENGINE: "filia-test-no-engine" };
    const child = spawn(filiaBin(), ["check", file, "--serve", "--no-config", "--set", "serve.open=false",
      "--set", `serve.check_dir=${JSON.stringify(join(dir, "work"))}`], { env, stdio: ["ignore", "ignore", "pipe"] });
    try {
      const loginUrl = await new Promise<string>((ok, fail) => {
        let buf = "";
        child.stderr!.on("data", (d: Buffer) => {
          buf += d.toString();
          const m = /Open: (\S+)/.exec(buf);
          if (m?.[1]) ok(m[1]);
        });
        child.on("exit", (c) => fail(new Error(`filia check exited (${c}): ${buf}`)));
      });
      await page.goto(loginUrl);
      await expect(page.getByTestId("check-result")).toBeVisible({ timeout: 60_000 });
      await expect(page.getByTestId("check-name")).toHaveText("invoice.gif");
      await expect(page.getByTestId("check-verdict")).toHaveAttribute("data-verdict", "high");
      // only checks here: no scan result to go back to, but another file can be checked
      await expect(page.getByRole("link", { name: "Result" })).toHaveCount(0);
      await page.getByRole("link", { name: "Check a file" }).click();
      await expect(page.getByTestId("check-start")).toBeVisible();
    } finally {
      child.kill("SIGINT");
      await new Promise((r) => child.once("exit", r));
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
