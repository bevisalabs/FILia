import { rmSync } from "node:fs";
import { loadState } from "./state";

export default async function teardown() {
  const s = loadState();
  try { process.kill(s.pid); } catch { /* already gone */ }
  rmSync(s.dir, { recursive: true, force: true });
}
