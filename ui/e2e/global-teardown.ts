import { rmSync } from "node:fs";
import { loadState } from "./state";

export default async function teardown() {
  const s = loadState();
  for (const pid of [s.pid, s.manager.pid]) {
    try { process.kill(pid); } catch { /* already gone */ }
  }
  rmSync(s.dir, { recursive: true, force: true });
}
