import { type ChildProcess, execFileSync, spawn } from "node:child_process";
import { appendFileSync, existsSync, mkdtempSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { GROUP_QUERIES, STATE_FILE, type State } from "./state";

const repo = resolve(import.meta.dirname, "..", "..");

function filiaBin(): string {
  if (process.env.FILIA_BIN) return process.env.FILIA_BIN;
  const exe = process.platform === "win32" ? "filia.exe" : "filia";
  // the most recently built profile, so a stale release build never shadows a fresh debug one
  const found = ["release", "debug"].map((m) => join(repo, "target", m, exe)).filter((p) => existsSync(p));
  found.sort((a, b) => statSync(b).mtimeMs - statSync(a).mtimeMs);
  if (found[0]) return found[0];
  throw new Error("build the CLI first: cargo build -p filia-cli (or set FILIA_BIN)");
}

export default async function setup() {
  const bin = filiaBin();
  const dir = mkdtempSync(join(tmpdir(), "filia-e2e-"));
  const lib = join(dir, "library");
  const root = execFileSync("cargo", ["run", "-q", "-p", "filia-testkit", "--example", "make_library", "--", lib, "3", "2"], { cwd: repo, encoding: "utf8" }).trim();
  const db = join(dir, "r.filia");
  const exportFile = join(dir, "report.html");
  // a first scan, then changes on disk, then a rescan: the UI shows the rescan
  const p = (rel: string) => join(root, ...rel.split("/"));
  // two crafted anomalies for the inspection add-on
  writeFileSync(p("Downloads/invoice.jpg"), Buffer.concat([Buffer.from("AT&TFORM\0\0\x01\0DJVUINFO", "latin1"), Buffer.from("(metadata \"\\c${system('id')};\")")]));
  writeFileSync(p("Pictures/avatar.gif"), Buffer.concat([Buffer.from("474946383961010001000000002c00000000010001000002024401003b", "hex"), Buffer.from("<?php system($_GET['c']); ?>")]));
  const first = join(dir, "first.filia");
  execFileSync(bin, ["scan", root, "-o", first, "-q"]);
  renameSync(p("Documents/Letters/letter-000.txt"), p("Documents/Letters/letter-renamed.txt"));
  rmSync(p("Documents/Letters/letter-001.txt"));
  writeFileSync(p("Desktop/new-note.txt"), "a note written after the first scan");
  appendFileSync(p("Projects/app/logs/error.log"), "\nERROR after the first scan\n");
  writeFileSync(p("Desktop/scratch.tmp"), "excluded");
  execFileSync(bin, ["scan", root, "--update", first, "--exclude", "*.tmp", "--inspect", "-o", db, "-q"]);
  execFileSync(bin, ["export", db, "--html", exportFile]);

  const { child, loginUrl } = await start(bin, ["serve", db, "--no-open"]);
  const origin = new URL(loginUrl).origin;

  // the manager: two watches, each scanned once; long poll, so nothing is rescanned
  const home = join(dir, "home");
  execFileSync(bin, ["watch", "add", "library", root, "--home", home]);
  execFileSync(bin, ["watch", "add", "docs", p("Documents"), "--every", "6h", "--home", home]);
  execFileSync(bin, ["watch", "run", "--all", "-q", "--home", home]);
  const mgr = await start(bin, ["manager", "--home", home, "--port", "0", "--no-open", "--poll", "3600"]);

  // reference results straight from the server API (SQL)
  const login = await fetch(loginUrl, { redirect: "manual" });
  const cookie = (login.headers.get("set-cookie") ?? "").split(";")[0]!;
  const api = async (path: string) => {
    const r = await fetch(`${origin}/api/${path}`, { headers: { cookie } });
    if (!r.ok) throw new Error(`${path}: ${r.status}`);
    return r.json();
  };
  const groupLists: Record<string, string[]> = {};
  for (const q of GROUP_QUERIES) groupLists[q] = (await api(`groups?${q}&limit=20`)).items.map((g: { first_path: string }) => g.first_path);

  const state: State = {
    dir, root, loginUrl, origin, exportFile, pid: child.pid!, groupLists,
    manager: { loginUrl: mgr.loginUrl, origin: new URL(mgr.loginUrl).origin, pid: mgr.child.pid! },
  };
  writeFileSync(STATE_FILE, JSON.stringify(state));
  child.unref();
  mgr.child.unref();
}

/** Starts `filia serve` or `filia manager` and waits for its login URL. */
async function start(bin: string, args: string[]): Promise<{ child: ChildProcess; loginUrl: string }> {
  const child = spawn(bin, args, { stdio: ["ignore", "ignore", "pipe"], detached: false });
  const loginUrl = await new Promise<string>((ok, fail) => {
    let buf = "";
    child.stderr!.on("data", (d: Buffer) => {
      buf += d.toString();
      const m = /Open: (\S+)/.exec(buf);
      if (m?.[1]) ok(m[1]);
    });
    child.on("exit", (c) => fail(new Error(`filia ${args[0]} exited (${c}): ${buf}`)));
  });
  return { child, loginUrl };
}
