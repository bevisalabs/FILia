// The README screenshots (docs/images/), from a real scan of a generated sample folder
// (sample.ts). Run by scripts/screenshots.sh; see docs/BUILDING.md. Not part of the UI tests.
import { expect, test, type Browser, type Page } from "@playwright/test";
import { type ChildProcess, execFileSync, spawn } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import { makeSample, type Sample } from "./sample";

const repo = resolve(import.meta.dirname, "..", "..");
const images = join(repo, "docs", "images");
/** Fixed, so the paths in the pictures are the same on every run. */
const work = join(tmpdir(), "filia-demo");
/** No container engine: the sandbox says "not available" rather than what this machine has. */
const env = { ...process.env, FILIA_SANDBOX_ENGINE: "filia-test-no-engine", NO_COLOR: undefined };

function filiaBin(): string {
  if (process.env.FILIA_BIN) return process.env.FILIA_BIN;
  const exe = process.platform === "win32" ? "filia.exe" : "filia";
  const found = ["release", "debug"].map((m) => join(repo, "target", m, exe)).filter((p) => existsSync(p));
  found.sort((a, b) => statSync(b).mtimeMs - statSync(a).mtimeMs);
  if (!found[0]) throw new Error("build the CLI first: cargo build -p filia-cli");
  return found[0];
}

/** Starts a serving filia command and waits for the URL it prints. */
async function start(args: string[], cwd: string): Promise<{ child: ChildProcess; loginUrl: string }> {
  const child = spawn(filiaBin(), args, { cwd, env, stdio: ["ignore", "ignore", "pipe"] });
  let buf = "";
  const loginUrl = await new Promise<string>((ok, fail) => {
    child.stderr!.on("data", (d: Buffer) => {
      buf += d.toString();
      const m = /Open: (\S+)/.exec(buf);
      if (m?.[1]) ok(m[1]);
    });
    child.on("exit", (c) => fail(new Error(`filia ${args[0]} exited (${c}): ${buf}`)));
  });
  return { child, loginUrl };
}

async function stop(child: ChildProcess) {
  if (child.exitCode !== null) return;
  child.kill("SIGINT");
  await new Promise((ok) => child.once("exit", ok));
}

/**
 * Saves a screenshot (taken at device scale 2) as WebP, `width` pixels wide, in docs/images.
 * The browser does the scaling and the encoding, so no image tool is needed.
 */
async function save(browser: Browser, name: string, png: Buffer, width = 1600) {
  const page = await browser.newPage();
  try {
    let quality = 0.86;
    for (;;) {
      const url: string = await page.evaluate(async ({ src, width, quality }) => {
        const img = new Image();
        img.src = src;
        await img.decode();
        const c = document.createElement("canvas");
        c.width = Math.min(width, img.naturalWidth);
        c.height = Math.round((img.naturalHeight * c.width) / img.naturalWidth);
        const g = c.getContext("2d")!;
        g.imageSmoothingQuality = "high";
        g.drawImage(img, 0, 0, c.width, c.height);
        return c.toDataURL("image/webp", quality);
      }, { src: `data:image/png;base64,${png.toString("base64")}`, width, quality });
      const bytes = Buffer.from(url.split(",")[1]!, "base64");
      if (bytes.length <= 240_000 || quality < 0.5) {
        mkdirSync(images, { recursive: true });
        writeFileSync(join(images, `${name}.webp`), bytes);
        console.log(`${name}.webp: ${Math.round(bytes.length / 1024)} KB (quality ${quality.toFixed(2)})`);
        return;
      }
      quality -= 0.06;
    }
  } finally {
    await page.close();
  }
}

async function theme(page: Page, t: "light" | "dark") {
  await page.addInitScript((t) => localStorage.setItem("filia-theme", t), t);
}

/** Scrolls so that `el` starts just below the sticky header. */
async function toTop(page: Page, el: ReturnType<Page["locator"]>) {
  await el.evaluate((e) => window.scrollTo(0, e.getBoundingClientRect().top + window.scrollY - 76));
}

/** A screenshot from the top of `from` to the bottom of `to` (the page may be taller than the window). */
async function span(page: Page, from: ReturnType<Page["locator"]>, to: ReturnType<Page["locator"]>, pad = 12): Promise<Buffer> {
  const a = (await from.boundingBox())!;
  const b = (await to.boundingBox())!;
  const y = Math.max(0, a.y - pad);
  return page.screenshot({ fullPage: true, animations: "disabled", caret: "hide", clip: { x: 0, y: y + (await page.evaluate(() => window.scrollY)), width: 1280, height: b.y + b.height + pad - y } });
}

/** The findings page scrolled so that the severity filter sits right below the header (room
 *  below the list is added, so the page can scroll that far). */
async function listOnTop(page: Page): Promise<Buffer> {
  await page.evaluate(() => { document.body.style.paddingBottom = "800px"; });
  await toTop(page, page.getByTestId("finding-total"));
  await page.evaluate(() => window.scrollBy(0, -12));
  const last = (await page.locator("[data-testid=finding]").last().boundingBox())!;
  const height = Math.min(800, Math.ceil(last.y + last.height + 20));
  return page.screenshot({ animations: "disabled", caret: "hide", clip: { x: 0, y: 0, width: 1280, height } });
}

/** Finds the row of a finding whose text matches, and the rule id it has. */
function finding(page: Page, text: RegExp) {
  return page.locator("[data-testid=finding]").filter({ hasText: text }).first();
}

let sample: Sample;
let result: string;

test.describe.configure({ mode: "serial" });

test.beforeAll(() => {
  rmSync(work, { recursive: true, force: true });
  mkdirSync(work, { recursive: true });
  sample = makeSample(work, repo, 3 * 1024 ** 3);
  result = join(work, "sample.filia");
});

test("a folder scan: live, overview, findings, one finding explained, the single-file check", async ({ page, browser }) => {
  await theme(page, "light");
  const scan = await start(
    ["scan", sample.root, "-o", result, "--serve", "--no-config", "--set", "serve.open=false"],
    work,
  );
  try {
    await page.goto(scan.loginUrl);
    // 1. while it runs: the large duplicate pair is being compared
    const full = page.locator("[data-testid=live-phase][data-key=full]");
    await expect(full).toHaveAttribute("data-state", "running", { timeout: 120_000 });
    await expect(page.getByTestId("live-eta")).toContainText(/\d+:\d\d/);
    await page.waitForTimeout(2500);
    await save(browser, "scan-live", await page.screenshot({ animations: "disabled", caret: "hide" }));

    // 2. the result, in the same page
    await expect(page.getByRole("heading", { name: "Scan overview" })).toBeVisible({ timeout: 480_000 });
    await page.waitForLoadState("networkidle");
    await save(browser, "scan-overview", await page.screenshot({ animations: "disabled", caret: "hide" }));

    // 3. the findings
    const origin = new URL(scan.loginUrl).origin;
    await page.goto(`${origin}/#/findings`);
    await page.locator("[data-testid=finding]").first().waitFor();
    console.log((await page.locator("[data-testid=finding]").allInnerTexts()).join("\n---\n"));
    // from the severity filter down: every finding of the sample
    await save(browser, "findings", await listOnTop(page));

    // 4. one finding explained: the ZIP after the end of the photo, with its bytes
    const row = finding(page, /cat\.jpg[\s\S]*(after the end|appended|trailing)/i);
    await row.getByTestId("show-bytes").click();
    const bytes = page.getByTestId("finding-bytes");
    // the file itself around the match: the end of the JPEG (FF D9), then the ZIP (PK)
    await bytes.getByRole("radio", { name: "File now" }).click();
    await expect(bytes.getByTestId("file-hex")).toBeVisible();
    await page.waitForTimeout(300);
    await toTop(page, row);
    await save(browser, "finding-explained", await span(page, row, bytes));

    // 5. the single-file check of the page: the same photo through every engine
    await page.goto(`${origin}/#/check`);
    await page.getByTestId("check-file").setInputFiles({ name: basename(sample.appended), mimeType: "image/jpeg", buffer: readFileSync(sample.appended) });
    await page.getByTestId("check-go").click();
    await expect(page.getByTestId("check-result")).toBeVisible({ timeout: 120_000 });
    await page.waitForLoadState("networkidle");
    // tall enough for every engine row, the sandbox ones included
    await page.setViewportSize({ width: 1280, height: 1310 });
    await page.waitForTimeout(300);
    await save(browser, "check-file", await page.screenshot({ animations: "disabled", caret: "hide" }), 1280);

    // the overview once more, dark (the page's default theme), for the README's dark mode
    const dark = await browser.newPage({ viewport: { width: 1280, height: 800 }, deviceScaleFactor: 2, colorScheme: "dark" });
    await theme(dark, "dark");
    await dark.goto(scan.loginUrl);
    await dark.goto(`${origin}/#/findings`);
    await dark.locator("[data-testid=finding]").first().waitFor();
    await save(browser, "findings-dark", await listOnTop(dark));
    await dark.close();
  } finally {
    await stop(scan.child);
  }
});

test("the audio analysis' spectrogram of the beacon", async ({ page, browser }) => {
  // what phase 5 runs in the VM, run here on FILia's own generated file, read by the same code
  const dir = join(work, "audio-analysis");
  mkdirSync(dir, { recursive: true });
  const analyze = execFileSync("cargo", ["run", "-q", "-p", "filia-audio", "--bin", "filia-audio-analyze", "--",
    sample.beacon, "--compact", "--levels", join(dir, "spectrogram-0.lvl")], { cwd: repo, encoding: "utf8" });
  writeFileSync(join(dir, "analysis.json"), analyze);
  const audio = join(work, "audio.filia");
  execFileSync("cargo", ["run", "-q", "-p", "filia-sandbox", "--example", "spectrogram_fixture", "--", result, audio, basename(sample.beacon), dir],
    { cwd: repo, stdio: ["ignore", "ignore", "inherit"] });
  await theme(page, "light");
  const s = await start(["serve", audio, "--no-open", "--no-config"], work);
  try {
    await page.goto(s.loginUrl);
    const origin = new URL(s.loginUrl).origin;
    await page.goto(`${origin}/#/findings?rule=FM-118`);
    const row = page.locator("[data-testid=finding][data-rule=FM-118]").first();
    await row.getByTestId("show-spectrogram").click();
    const img = page.getByTestId("finding-spectrograms").getByTestId("spectrogram-img").first();
    await expect.poll(() => img.evaluate((e) => (e as HTMLImageElement).complete && (e as HTMLImageElement).naturalWidth > 0)).toBe(true);
    await page.waitForTimeout(300);
    await toTop(page, row);
    await save(browser, "spectrogram", await span(page, row, page.getByTestId("finding-spectrograms")));
  } finally {
    await stop(s.child);
  }
});

/** ANSI text (SGR colours only) as HTML. */
function ansiHtml(text: string): string {
  const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const colours: Record<string, string> = { "31": "#ff6b6b", "32": "#7bd88f", "33": "#f2c14e", "34": "#6cb6ff", "36": "#5ee7ff", "90": "#8b97a8" };
  let out = "";
  let open = false;
  for (const part of text.split(/(\x1b\[[0-9;]*m)/)) {
    const m = /^\x1b\[([0-9;]*)m$/.exec(part);
    if (!m) { out += esc(part); continue; }
    if (open) { out += "</span>"; open = false; }
    const codes = (m[1] || "0").split(";");
    if (codes.every((c) => c === "0")) continue;
    const style = codes.map((c) => (c === "1" ? "font-weight:700" : c === "2" ? "opacity:.6" : colours[c] ? `color:${colours[c]}` : "")).filter(Boolean).join(";");
    out += `<span style="${style}">`;
    open = true;
  }
  return out + (open ? "</span>" : "");
}

test("the terminal: filia scan FILE", async ({ page, browser }) => {
  const file = "Downloads/cat.jpg";
  // in a pseudo-terminal (script), so FILia colours its output as in a real terminal
  const raw = execFileSync("script", ["-qec", `${filiaBin()} scan ${file} --no-config`, "/dev/null"], {
    cwd: sample.root,
    env: { ...env, COLUMNS: "96", LINES: "60", TERM: "xterm-256color" },
    encoding: "utf8",
  }).replace(/\r\n/g, "\n");
  // keep what a terminal ends up showing: the text after the last carriage return of a line,
  // without cursor movements of the progress line
  const shown = raw.split("\n").map((l) => l.replace(/\x1b\[[0-9;?]*[A-HJKSTfhlsu]/g, "").split("\r").pop()!).join("\n").trimEnd();
  console.log(shown);
  await page.setViewportSize({ width: 1000, height: 200 });
  await page.setContent(`<!doctype html><html><body style="margin:0;background:transparent">
    <div id="t" style="display:inline-block;margin:16px;border-radius:10px;overflow:hidden;box-shadow:0 8px 24px rgba(5,11,20,.35);background:#0b1220;width:960px">
      <div style="display:flex;gap:7px;padding:10px 12px;background:#16202f">
        <span style="width:11px;height:11px;border-radius:50%;background:#ff5f57"></span>
        <span style="width:11px;height:11px;border-radius:50%;background:#febc2e"></span>
        <span style="width:11px;height:11px;border-radius:50%;background:#28c840"></span>
      </div>
      <pre style="margin:0;padding:14px 18px 18px;color:#d6e2f0;font:13px/1.45 'DejaVu Sans Mono','Liberation Mono',ui-monospace,monospace;white-space:pre-wrap">` +
    `<span style="color:#5ee7ff">~/Sample $</span> filia scan ${file}\n${ansiHtml(shown)}</pre></div></body></html>`);
  await save(browser, "terminal-scan-file", await page.locator("#t").screenshot({ omitBackground: true }), 1400);
});
