import { getContext, setContext } from "svelte";
import type { DataSource } from "./source";
import type { Overview } from "./types";

export interface AppCtx {
  source: DataSource;
  /** Loaded once at start; roots are used to shorten paths. */
  overview: Overview;
}

const KEY = Symbol("filia");
export const setApp = (c: AppCtx) => setContext(KEY, c);
export const app = () => getContext<AppCtx>(KEY);
