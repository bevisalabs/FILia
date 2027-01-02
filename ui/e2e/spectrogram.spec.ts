import { type ChildProcess, spawn } from "node:child_process";
import { existsSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { expect, test } from "./fixtures";
import type { Page } from "@playwright/test";

const repo = resolve(import.meta.dirname, "..", "..");

function filiaBin(): string {
  if (process.env.FILIA_BIN) return process.env.FILIA_BIN;
  const exe = process.platform === "win32" ? "filia.exe" : "filia";
  const found = ["release", "debug"].map((m) => join(repo, "target", m, exe)).filter((p) => existsSync(p));
  found.sort((a, b) => statSync(b).mtimeMs - statSync(a).mtimeMs);
  if (!found[0]) throw new Error("build the CLI first: cargo build -p filia-cli");
  return found[0];
}

async function serve(result: string): Promise<{ child: ChildProcess; loginUrl: string; log: () => string }> {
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
  return { child, loginUrl, log: () => buf };
}

/** The picture is loaded and decoded (not a broken image). */
async function rendered(page: Page, testId = "spectrogram-img") {
  const img = page.getByTestId(testId).first();
  await expect(img).toBeVisible();
  await expect.poll(() => img.evaluate((e) => (e as HTMLImageElement).complete && (e as HTMLImageElement).naturalWidth)).toBe(400);
}

// the audio analysis' spectrograms (phase 5): in the sandbox panel and beside FM-118
test("spectrograms render with their stream, axes and the beacon band", async ({ page, mode, state, problems }) => {
  void problems;
  let server: ChildProcess | undefined;
  let log = () => "";
  let base: string;
  if (mode === "server") {
    const s = await serve(state.audioResult);
    server = s.child;
    log = s.log;
    // the login sets the session cookie and redirects to the page itself
    await page.goto(s.loginUrl);
    base = `${new URL(s.loginUrl).origin}/`;
  } else {
    base = pathToFileURL(state.audioExportFile).href;
    await page.goto(`${base}#/`);
  }
  try {
    await page.locator("h1").first().waitFor();
    const panel = page.getByTestId("sandbox-pictures");
    try {
      await expect(panel).toBeVisible({ timeout: 15_000 });
    } catch (e) {
      throw new Error(`no sandbox panel: ${e}\npage: ${await page.locator("body").innerText()}\nserver: ${log()}`);
    }
    await expect(panel.getByTestId("sandbox-picture-file")).toHaveCount(1);
    const name = state.audioFile.split(/[\\/]/).pop()!;
    await expect(panel).toContainText(name);
    const pics = panel.getByTestId("spectrogram");
    await expect(pics).toHaveCount(2);
    // an audio file, 44.1 kHz: axis to 22.05 kHz; the beacon band marked
    const a = pics.nth(0);
    await expect(a.getByTestId("spectrogram-label")).toHaveText("audio");
    await expect(a).toContainText("0–22.05 kHz");
    await expect(a).toContainText("12 s");
    await expect(a.getByTestId("beacon-band")).toBeVisible();
    await rendered(page);
    // the stream of a video, named as the finding names it
    const b = pics.nth(1);
    await expect(b.getByTestId("spectrogram-label")).toHaveText("audio stream 2 (aac, eng, 12.0 s)");
    await expect(b).toContainText("0–24 kHz");
    await expect(b.getByTestId("beacon-band")).toBeVisible();
    // where the picture comes from: the server's id route, or a data: URI in the export
    const src = await a.getByTestId("spectrogram-img").getAttribute("src");
    if (mode === "server") expect(src).toMatch(/^\/api\/artifacts\/\d+$/);
    else expect(src).toMatch(/^data:image\/png;base64,/);

    // beside the FM-118 finding of that file
    await page.goto(`${base}#/findings?rule=FM-118`);
    const row = page.locator("[data-testid=finding][data-rule=FM-118]");
    await expect(row).toHaveCount(1);
    await row.getByTestId("show-spectrogram").click();
    const detail = page.getByTestId("finding-spectrograms");
    await expect(detail.getByTestId("spectrogram")).toHaveCount(2);
    await expect(detail.getByTestId("spectrogram-img").first()).toBeVisible();
    await row.getByTestId("show-spectrogram").click();
    await expect(page.getByTestId("finding-spectrograms")).toHaveCount(0);
  } finally {
    server?.kill();
  }
});
