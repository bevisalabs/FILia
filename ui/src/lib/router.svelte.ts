/** Hash router: `#/groups?kind=full&q=foo`. Works under file:// too. */
export interface Route {
  path: string;
  params: URLSearchParams;
}

function parse(): Route {
  const h = location.hash.replace(/^#/, "") || "/";
  const [path = "/", query = ""] = h.split("?", 2);
  return { path, params: new URLSearchParams(query) };
}

export const route = $state<Route>(parse());

function sync() {
  const r = parse();
  route.path = r.path;
  route.params = r.params;
}

window.addEventListener("hashchange", sync);

type Params = Record<string, string | number | undefined | null>;

export function href(path: string, params: Params = {}): string {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "") qs.set(k, String(v));
  const s = qs.toString();
  return `#${path}${s ? `?${s}` : ""}`;
}

export function navigate(path: string, params: Params = {}, replace = false) {
  const h = href(path, params);
  if (replace) history.replaceState(null, "", h);
  else history.pushState(null, "", h);
  sync();
}
