/** Hash router: `#/groups?kind=full&q=foo`. Works under file:// too.
 *  In the manager, a watch is selected by a prefix: `#/w/photos/groups?…`;
 *  `href` and `navigate` keep the current watch. */
export interface Route {
  /** Selected watch (manager only). */
  watch: string | null;
  path: string;
  params: URLSearchParams;
}

function parse(): Route {
  const h = location.hash.replace(/^#/, "") || "/";
  const [full = "/", query = ""] = h.split("?", 2);
  const params = new URLSearchParams(query);
  const m = /^\/w\/([^/]+)(\/.*)?$/.exec(full);
  if (m) return { watch: decodeURIComponent(m[1] ?? ""), path: m[2] || "/", params };
  return { watch: null, path: full, params };
}

export const route = $state<Route>(parse());

function sync() {
  const r = parse();
  route.watch = r.watch;
  route.path = r.path;
  route.params = r.params;
}

window.addEventListener("hashchange", sync);

type Params = Record<string, string | number | undefined | null>;

export function href(path: string, params: Params = {}, watch: string | null = route.watch): string {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "") qs.set(k, String(v));
  const s = qs.toString();
  const prefix = watch ? `/w/${encodeURIComponent(watch)}` : "";
  return `#${prefix}${path}${s ? `?${s}` : ""}`;
}

export function navigate(path: string, params: Params = {}, replace = false) {
  const h = href(path, params);
  if (replace) history.replaceState(null, "", h);
  else history.pushState(null, "", h);
  sync();
}
