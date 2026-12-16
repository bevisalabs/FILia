import { readFileSync } from "node:fs";
import { join } from "node:path";

export interface State {
  dir: string;
  root: string;
  loginUrl: string;
  origin: string;
  exportFile: string;
  pid: number;
  /** `filia manager` with the watches "library" and "docs". */
  manager: { loginUrl: string; origin: string; pid: number };
  /** first_path of the first rows per groups query string, from the server API (SQL). */
  groupLists: Record<string, string[]>;
  pairLists: Record<string, string[]>;
}

export const STATE_FILE = join(import.meta.dirname, ".state.json");
export const loadState = (): State => JSON.parse(readFileSync(STATE_FILE, "utf8")) as State;

export const GROUP_QUERIES = ["sort=path", "kind=full&sort=size", "kind=partial", "kind=truncated", "q=song&sort=members", "sort=reclaimable"];
export const PAIR_QUERIES = ["sort=path", "relation=contains", "sort=similarity", "q=summer"];
