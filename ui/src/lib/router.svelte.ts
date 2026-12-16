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

window.addEventListener("hashchange", () => {
  const r = parse();
  route.path = r.path;
  route.params = r.params;
});

export function href(path: string, params: Record<string, string | number | undefined | null> = {}): string {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "") qs.set(k, String(v));
  const s = qs.toString();
  return `#${path}${s ? `?${s}` : ""}`;
}

export function navigate(path: string, params: Record<string, string | number | undefined | null> = {}, replace = false) {
  const h = href(path, params);
  if (replace) history.replaceState(null, "", h);
  else history.pushState(null, "", h);
  const r = parse();
  route.path = r.path;
  route.params = r.params;
}
