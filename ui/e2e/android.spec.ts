import { type ChildProcess, execFileSync, spawn } from "node:child_process";
import { existsSync, statSync } from "node:fs";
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

/** The phone's phase as the background worker writes it (crates/filia-store/examples/android_fixture.rs,
 *  built by the global setup next to the filia binary). */
function fixture(...args: string[]): string {
  const exe = join(repo, "target", "debug", "examples", process.platform === "win32" ? "android_fixture.exe" : "android_fixture");
  return execFileSync(exe, args, { encoding: "utf8" }).trim();
}

async function serve(result: string): Promise<{ child: ChildProcess; loginUrl: string }> {
  const child = spawn(filiaBin(), ["serve", result, "--no-open", "--no-config"], { stdio: ["ignore", "ignore", "pipe"] });
  let buf = "";
  const loginUrl = await new Promise<string>((ok, fail) => {
    child.stderr!.on("data", (d: Buffer) => {
      buf += d.toString();
      const m = /Open: (\S+)/.exec(buf);
      if (m?.[1]) ok(m[1]);
    });
    child.on("exit", (c) => fail(new Error(`filia serve exited (${c}): ${buf}`)));
  });
  return { child, loginUrl };
}

// owner, 2 Jan 2027: the phone runs in the background, the other results are already there; the
// page shows "Android: N of M files done" and each file pending → done while the page is open
test("the sandbox panel follows the phone from pending to done without a reload", async ({ page, mode, state, problems }) => {
  void problems;
  test.skip(mode !== "server", "an export is a snapshot: nothing runs behind it");
  test.setTimeout(90_000);
  const result = fixture("make", join(state.dir, "r.filia"), join(state.dir, "android.filia"));
  const s = await serve(result);
  try {
    await page.goto(s.loginUrl);
    await page.locator("h1").first().waitFor();
    await expect(page.getByTestId("sandbox-phase"), "the result's sandbox panel").toBeVisible({ timeout: 15_000 });
    const phase = page.getByTestId("android-phase");
    await expect(phase).toBeVisible({ timeout: 15_000 });
    await expect(phase).toHaveAttribute("data-status", "running");
    await expect(page.getByTestId("android-status")).toContainText("running in the background");
    await expect(page.getByTestId("android-progress")).toContainText("Android: 0 of 3 files done");
    const rows = page.getByTestId("sandbox-android");
    await expect(rows).toHaveCount(3);
    await expect(page.locator('[data-testid=sandbox-android][data-android=pending]')).toHaveCount(3);
    await expect(rows.first()).toContainText("phone: pending");

    // the worker finishes one file: the page picks it up by itself
    fixture("step", result);
    await expect(page.getByTestId("android-progress")).toContainText("Android: 1 of 3 files done", { timeout: 15_000 });
    await expect(page.locator('[data-testid=sandbox-android][data-android=done]')).toHaveCount(1);
    await expect(page.locator('[data-testid=sandbox-android][data-android=pending]')).toHaveCount(2);

    fixture("step", result);
    fixture("step", result);
    await expect(phase).toHaveAttribute("data-status", "done", { timeout: 15_000 });
    await expect(page.getByTestId("android-status")).toContainText("done");
    await expect(page.getByTestId("android-progress")).toContainText("Android: 3 of 3 files done");
    await expect(page.locator('[data-testid=sandbox-android][data-android=done]')).toHaveCount(3);

    // the phone's findings are in the result's findings list
    await page.goto(`${new URL(s.loginUrl).origin}/#/findings?rule=FM-114`);
    await expect(page.getByText("the phone's viewer behaved unlike").first()).toBeVisible();
  } finally {
    s.child.kill();
  }
});
