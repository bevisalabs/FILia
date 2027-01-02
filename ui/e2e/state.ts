import { readFileSync } from "node:fs";
import { join } from "node:path";

export interface State {
  dir: string;
  root: string;
  loginUrl: string;
  origin: string;
  exportFile: string;
  /** Export of a result without a stored configuration (as FILia 0.1 wrote them). */
  oldExportFile: string;
  /** The first scan, whose configuration the served rescan repeats. */
  first: string;
  pid: number;
  /** first_path of the first rows per groups query string, from the server API (SQL). */
  groupLists: Record<string, string[]>;
  /** A result with two audio spectrograms of one file (audioFile) and an FM-118 finding, and its export. */
  audioResult: string;
  audioExportFile: string;
  audioFile: string;
}

export const STATE_FILE = join(import.meta.dirname, ".state.json");
export const loadState = (): State => JSON.parse(readFileSync(STATE_FILE, "utf8")) as State;

export const GROUP_QUERIES = ["sort=path", "kind=full&sort=size", "kind=partial", "kind=truncated", "q=song&sort=members", "sort=reclaimable"];
