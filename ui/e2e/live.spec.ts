import { type ChildProcess, spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, statSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { expect, test } from "./fixtures";
import type { LiveStatus } from "../src/lib/types";

const repo = resolve(import.meta.dirname, "..", "..");

function filiaBin(): string {
  if (process.env.FILIA_BIN) return process.env.FILIA_BIN;
  const exe = process.platform === "win32" ? "filia.exe" : "filia";
  const found = ["release", "debug"].map((m) => join(repo, "target", m, exe)).filter((p) => existsSync(p));
  found.sort((a, b) => statSync(b).mtimeMs - statSync(a).mtimeMs);
  if (!found[0]) throw new Error("build the CLI first: cargo build -p filia-cli");
  return found[0];
}

/** A sparse file of `size` bytes: costs no disk, but is read in full when compared. */
function sparse(path: string, size: number) {
  writeFileSync(path, "");
  truncateSync(path, size);
}

/** Starts `filia scan --serve` and waits for the URL it prints. */
async function startScan(args: string[], cwd: string): Promise<{ child: ChildProcess; loginUrl: string; log: () => string }> {
  // no container engine: phase 5 records its selection and says that it did not run
  const env = { ...process.env, FILIA_SANDBOX_ENGINE: "filia-test-no-engine" };
  const child = spawn(filiaBin(), args, { cwd, env, stdio: ["ignore", "ignore", "pipe"] });
  let buf = "";
  const loginUrl = await new Promise<string>((ok, fail) => {
    child.stderr!.on("data", (d: Buffer) => {
      buf += d.toString();
      const m = /Open: (\S+)/.exec(buf);
      if (m?.[1]) ok(m[1]);
    });
    child.on("exit", (c) => fail(new Error(`filia scan exited (${c}): ${buf}`)));
  });
  return { child, loginUrl, log: () => buf };
}

// one scan, run once: the live page belongs to the server, not to the export
test.describe("filia scan --serve", () => {
  test("shows the running scan live, then the result", async ({ page, mode, problems }) => {
    test.skip(mode !== "server", "the live page needs the server");
    test.setTimeout(240_000);
    const dir = mkdtempSync(join(tmpdir(), "filia-live-"));
    const root = join(dir, "data");
    mkdirSync(join(root, "big"), { recursive: true });
    // two identical large files keep the full comparison busy for a while
    sparse(join(root, "big", "disk-a.img"), 2 * 1024 ** 3);
    sparse(join(root, "big", "disk-b.img"), 2 * 1024 ** 3);
    writeFileSync(join(root, "note.txt"), "a note");
    writeFileSync(join(root, "note-copy.txt"), "a note");
    // a crafted anomaly for the inspection, and an archive for the sandbox selection
    writeFileSync(join(root, "avatar.gif"), Buffer.concat([Buffer.from("474946383961010001000000002c00000000010001000002024401003b", "hex"), Buffer.from("<?php system($_GET['c']); ?>")]));
    writeFileSync(join(root, "bundle.zip"), Buffer.from("504b0506000000000000000000000000000000000000", "hex"));
    const out = join(dir, "live.filia");
    const scan = await startScan(
      ["scan", root, "-o", out, "--serve", "--no-config", "--set", "serve.open=false", "--set", "inspect.enabled=true", "--set", "sandbox.enabled=true"],
      dir,
    );
    try {
      // the same login as `filia serve`: token once, then a cookie
      expect(new URL(scan.loginUrl).hostname).toBe("127.0.0.1");
      await page.goto(scan.loginUrl);
      const live = page.getByTestId("live-scan");
      await expect(live).toBeVisible();
      await expect(page.getByTestId("live-title")).toHaveText("Scan in progress");
      await expect(page.getByTestId("mode")).toContainText("Live scan");
      await expect(live).toContainText(root);

      // every step is listed, with the inspection and the sandbox
      const phases = page.getByTestId("live-phase");
      await expect(phases).toHaveCount(6);
      await expect(phases.nth(0)).toContainText("Listing files");
      await expect(page.locator("[data-testid=live-phase][data-key=sandbox]")).toContainText("Sandbox");

      // the comparison of the large files runs: progress, throughput and ETA update live
      const full = page.locator("[data-testid=live-phase][data-key=full]");
      await expect(full).toHaveAttribute("data-state", "running", { timeout: 60_000 });
      await expect(page.locator("[data-testid=live-phase][data-key=walk]")).toHaveAttribute("data-state", "done");
      await expect(page.getByTestId("live-found")).toContainText("6");
      await expect(page.getByTestId("live-found")).toContainText("4.00 GiB");
      await expect(full.getByTestId("live-phase-detail")).toContainText(/\/ 4\.00 GiB/);
      await expect(page.getByTestId("live-throughput")).toContainText(/\/s/);
      await expect(page.getByTestId("live-eta")).toContainText(/\d+:\d\d/);
      const read1 = await page.getByTestId("live-read").innerText();
      await expect.poll(async () => page.getByTestId("live-read").innerText(), { timeout: 10_000 }).not.toBe(read1);
      await expect(page.getByTestId("live-duplicates")).toContainText("Known once the candidates are compared");
      // the API answers the page only: the result is not there yet
      const early = await page.request.get(new URL("/api/overview", scan.loginUrl).href);
      expect(early.status()).toBe(503);

      // the scan ends: the page turns into the result, without a reload
      await expect(page.getByRole("heading", { name: "Scan overview" })).toBeVisible({ timeout: 180_000 });
      await expect(page.getByTestId("mode")).toContainText("Local server");
      await expect(page.getByText("Identical groups", { exact: true })).toBeVisible();
      await expect(page.getByTestId("sandbox-phase")).toHaveAttribute("data-status", "not-run");
      await expect(page.getByTestId("sandbox-status")).toContainText("did not run");
      await expect(page.getByTestId("sandbox-phase")).toContainText("no container engine found");
      await expect(page.getByTestId("sandbox-file")).toHaveCount(2);
      await expect(page.getByTestId("sandbox-phase")).toContainText("avatar.gif");
      await expect(page.getByTestId("sandbox-phase")).toContainText("bundle.zip");
      await expect(page.getByTestId("scan-parameters").getByTestId("param-sandbox")).toContainText("on · suspicious");
      await page.goto(new URL("/#/findings", scan.loginUrl).href);
      await expect(page.locator("[data-testid=finding][data-rule=FM-011]")).toHaveCount(1);

      // the process keeps serving until Ctrl+C
      expect(scan.log()).toContain("Press Ctrl+C to stop");
      expect(existsSync(out)).toBe(true);
    } finally {
      void problems;
      scan.child.kill("SIGINT");
      await new Promise((ok) => scan.child.once("exit", ok));
      rmSync(dir, { recursive: true, force: true });
    }
    expect(scan.log()).toContain("Stopped.");
  });

  test("shows the duplicates and findings found so far", async ({ page, mode, state, problems }) => {
    test.skip(mode !== "server", "the live page needs the server");
    // the end of the test cuts the connection on purpose
    problems.allow(/ERR_FAILED|Failed to load resource/);
    // a scan in the middle of its inspection, as /api/live reports it
    const status: LiveStatus = {
      state: "scanning", error: null, started_unix_ms: Date.now() - 65_000, elapsed_ms: 65_000,
      output: "/data/r.filia", roots: ["/data"], config: "built-in defaults (no configuration file)",
      step: 5, steps: 5, overall: 0.9, found_files: 1200, found_bytes: 5 << 20, read_bytes: 3 << 20, inspected_files: 300,
      phases: [
        ...["walk", "prefix", "full", "folders"].map((key) => ({ key, label: key, state: "done" as const, done: 10, total: 10, bytes: 0, total_bytes: 0, elapsed_ms: 1000, fraction: 1, rate: null, rate_unit: "files/s" as const, eta_secs: null, note: null })),
        { key: "inspect", label: "Inspecting files", state: "running", done: 300, total: 600, bytes: 0, total_bytes: 0, elapsed_ms: 6000, fraction: 0.5, rate: 50, rate_unit: "files/s", eta_secs: 6, note: null },
      ],
      duplicates: { full_groups: 7, partial_groups: 2, hardlink_groups: 0, reclaimable_bytes: 3 << 20, folder_pairs: 1, top: [{ size: 1 << 20, copies: 3, reclaimable_bytes: 2 << 20, paths: ["/data/a/song.mp3", "/data/b/song.mp3"] }] },
      findings: { total: 2, by_severity: { high: 1, medium: 0, low: 1, info: 0 }, items: [
        { path: "/data/Pictures/avatar.gif", rule: "FM-011", severity: "high", detail: "PHP code after the end of the GIF" },
        { path: "/data/x.zip", rule: "FM-060", severity: "low", detail: "a zip archive" },
      ] },
      sandbox: null,
    };
    let calls = 0;
    await page.route("**/api/live", (r) => { calls++; return r.fulfill({ json: status }); });
    await page.goto(state.loginUrl);
    await expect(page.getByTestId("live-title")).toHaveText("Scan in progress");
    await expect(page.getByTestId("live-step")).toContainText("Step 5 of 5 · Inspecting files");
    await expect(page.getByTestId("live-eta")).toContainText("0:06");
    await expect(page.getByTestId("live-throughput")).toContainText("50 files/s");
    await expect(page.getByTestId("live-duplicates-summary")).toContainText("7 identical groups");
    await expect(page.getByTestId("live-group")).toContainText("a/song.mp3");
    await expect(page.getByTestId("live-sev-high")).toContainText("1");
    const rows = page.getByTestId("live-finding");
    await expect(rows).toHaveCount(2);
    await expect(rows.first()).toHaveAttribute("data-rule", "FM-011");
    await expect(rows.first()).toContainText("Pictures/avatar.gif");
    // it keeps polling, and new findings show up
    status.findings.total = 3;
    status.findings.by_severity.medium = 1;
    status.findings.items.splice(1, 0, { path: "/data/doc.pdf", rule: "FM-072", severity: "medium", detail: "a form that sends data" });
    await expect(rows).toHaveCount(3);
    expect(calls).toBeGreaterThan(1);
    // the process ends without a result: the page says so
    await page.unroute("**/api/live");
    await page.route("**/api/live", (r) => r.abort());
    await expect(page.getByTestId("live-lost")).toBeVisible({ timeout: 10_000 });
  });
});
