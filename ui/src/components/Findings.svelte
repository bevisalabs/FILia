<script lang="ts">
  import { app } from "../lib/context";
  import { bytes, num, relative } from "../lib/format";
  import { href, navigate, route } from "../lib/router.svelte";
  import type { FindingRow, Severity } from "../lib/types";
  import FindingEvidence from "./FindingEvidence.svelte";
  import Spectrogram from "./Spectrogram.svelte";
  import Loading from "./Loading.svelte";
  import SearchBox from "./SearchBox.svelte";
  import Segmented from "./Segmented.svelte";

  /** Anomalies found by the inspection add-on (`scan --inspect`). `path` and
   *  `params`: where the filters live in the address (another page can embed the list). */
  let { path = "/findings", params = {}, heading = true }: { path?: string; params?: Record<string, string>; heading?: boolean } = $props();
  const { source, overview } = app();
  const ins = overview.inspection!;
  const PAGE = 100;
  const severity = $derived(route.params.get("severity") ?? "");
  const rule = $derived(route.params.get("rule") ?? "");
  const q = $derived(route.params.get("q") ?? "");

  let items = $state<FindingRow[]>([]);
  let total = $state(0);
  let busy = $state(false);
  let error = $state<unknown>(null);
  let gen = 0;
  let open = $state<string | null>(null);
  /** Findings whose bytes are shown. */
  let shown = $state<Set<number>>(new Set());
  function toggle(id: number) {
    const n = new Set(shown);
    if (!n.delete(id)) n.add(id);
    shown = n;
  }

  function set(k: string, v: string) {
    navigate(path, { ...params, severity, rule, q, [k]: v }, true);
  }

  async function load(reset: boolean) {
    const my = reset ? ++gen : gen;
    busy = true;
    try {
      const p = await source.findings({ severity, rule, q, offset: reset ? 0 : items.length, limit: PAGE });
      if (my !== gen) return;
      items = reset ? p.items : [...items, ...p.items];
      total = p.total;
      error = null;
    } catch (e) { if (my === gen) error = e; } finally { if (my === gen) busy = false; }
  }
  $effect(() => { void severity; void rule; void q; load(true); });

  const SEV: Record<Severity, { label: string; color: string; icon: string }> = {
    high: { label: "High", color: "var(--critical)", icon: "▲" },
    medium: { label: "Medium", color: "var(--serious)", icon: "◆" },
    low: { label: "Low", color: "var(--warning)", icon: "●" },
    info: { label: "Info", color: "var(--n-dim)", icon: "○" },
  };
  const ruleInfo = $derived(new Map(ins.rules.map((r) => [r.id, r])));
  /** The audio analysis' spectrograms per file, shown beside its findings (FM-117 hidden data, FM-118 beacons). */
  const pictures = new Map((overview.sandbox?.pictures ?? []).map((f) => [f.file_id, f.items]));
  const AUDIO_RULES = new Set(["FM-117", "FM-118"]);
  let pictured = $state<Set<number>>(new Set());
  function togglePictures(id: number) {
    const n = new Set(pictured);
    if (!n.delete(id)) n.add(id);
    pictured = n;
  }
  const hx = (n: number) => `0x${n.toString(16)}`;
</script>

<section class="neon space-y-5 text-[var(--n-text)]">
  {#if heading}
  <div>
    <div class="font-mono text-xs text-zinc-500">add-on / anomalies</div>
    <h1 class="mt-1 text-2xl font-bold text-zinc-900 dark:text-zinc-50">Anomalies in photos and videos</h1>
    <p class="mt-1 text-sm text-zinc-600 dark:text-zinc-400">
      {num(ins.inspected)} files checked (photos, videos, PDFs and archives also by content, whatever their name){ins.reused ? ` (${num(ins.reused)} unchanged, results reused)` : ""} with
      {#each ins.rulesets as r, i (r)}<code class="font-mono">{r}</code>{i < ins.rulesets.length - 1 ? ", " : ""}{/each}.
      {num(ins.total)} {ins.total === 1 ? "finding" : "findings"} in {num(ins.files)} {ins.files === 1 ? "file" : "files"}.
      An anomaly is not proof of an attack: it marks files that are not what they claim to be or carry what a photo does not need.
    </p>
    {#if ins.covered}
      <p class="mt-1 text-sm text-zinc-600 dark:text-zinc-400" data-testid="coverage">
        Coverage: {num(ins.covered.full)} fully inspected, {num(ins.covered.partial)} partly
        (an archive or attachment not opened, encrypted or damaged parts, a time or space limit: see their findings),
        {num(ins.covered.name_only)} by name only, {num(ins.covered.none)} not inspected (unreadable).
      </p>
    {/if}
  </div>
  {/if}

  <div class="grid grid-cols-2 gap-3 md:grid-cols-4">
    {#each ["high", "medium", "low", "info"] as const as s (s)}
      <button class="glow rounded-xl border p-4 text-left transition {severity === s ? 'border-[var(--n-accent)]' : 'border-zinc-200 dark:border-zinc-800'} bg-white dark:bg-zinc-900"
        onclick={() => set("severity", severity === s ? "" : s)} aria-pressed={severity === s} data-testid="sev-{s}">
        <div class="flex items-center gap-2 text-xs font-medium uppercase tracking-wide text-zinc-500">
          <span aria-hidden="true" style="color:{SEV[s].color}">{SEV[s].icon}</span>{SEV[s].label}
        </div>
        <div class="mt-1 font-mono text-2xl font-semibold tabular-nums text-zinc-900 dark:text-zinc-50">{num(ins.by_severity[s] ?? 0)}</div>
      </button>
    {/each}
  </div>

  {#if ins.rules.length}
    <div>
      <h2 class="mb-2 text-sm font-semibold uppercase tracking-wide text-zinc-500">Rules that fired</h2>
      <ul class="divide-y divide-zinc-200 rounded-xl border border-zinc-200 bg-white dark:divide-zinc-800 dark:border-zinc-800 dark:bg-zinc-900">
        {#each ins.rules as r (r.id)}
          <li data-testid="rule" data-rule={r.id}>
            <div class="flex flex-wrap items-center gap-3 px-4 py-2.5">
              <span class="w-20 text-xs font-semibold uppercase text-zinc-700 dark:text-zinc-300"><span aria-hidden="true" style="color:{SEV[r.severity].color}">{SEV[r.severity].icon}</span> {SEV[r.severity].label}</span>
              <button class="min-w-0 flex-1 text-left text-sm hover:underline" onclick={() => set("rule", rule === r.id ? "" : r.id)} aria-pressed={rule === r.id}>
                <span class="font-mono text-xs text-zinc-500">{r.id}</span> {r.title}
              </button>
              <span class="font-mono text-sm tabular-nums">{num(r.count)}</span>
              <button class="text-xs text-[var(--n-accent)] hover:underline" onclick={() => (open = open === r.id ? null : r.id)} aria-expanded={open === r.id}>why?</button>
            </div>
            {#if open === r.id}
              <div class="px-4 pb-3 text-sm text-zinc-600 dark:text-zinc-400" data-testid="rule-description">
                {r.description}
                {#if r.references.length}<div class="mt-1 font-mono text-xs">{r.references.join(" · ")}</div>{/if}
                <div class="mt-1 font-mono text-xs text-zinc-500">ruleset {r.ruleset}</div>
              </div>
            {/if}
          </li>
        {/each}
      </ul>
    </div>
  {/if}

  <div class="flex flex-wrap items-center gap-3">
    <Segmented label="Severity" value={severity} onchange={(v) => set("severity", v)}
      options={[{ value: "", label: "All" }, { value: "atleast-medium", label: "Medium and up" }, { value: "high", label: "High" }, { value: "medium", label: "Medium" }, { value: "low", label: "Low" }, { value: "info", label: "Info" }]} />
    <SearchBox value={q} onchange={(v) => set("q", v)} placeholder="Filter by path or detail…" />
    {#if rule}<button class="rounded-full border border-[var(--n-accent)] px-3 py-1 font-mono text-xs" onclick={() => set("rule", "")}>{rule} ✕</button>{/if}
    <span class="ml-auto text-sm tabular-nums text-zinc-500" data-testid="finding-total">{num(total)} findings</span>
  </div>

  {#if error}
    <Loading {error} />
  {:else}
    <div class="overflow-x-auto rounded-xl border border-zinc-200 bg-white dark:border-zinc-800 dark:bg-zinc-900">
      <table class="w-full table-fixed text-sm">
        <thead class="border-b border-zinc-200 text-left text-xs uppercase tracking-wide text-zinc-500 dark:border-zinc-800">
          <tr><th class="w-28 px-4 py-2 font-medium">Severity</th><th class="px-4 py-2 font-medium">File and finding</th><th class="w-28 px-4 py-2 text-right font-medium">Offset</th></tr>
        </thead>
        <tbody class="divide-y divide-zinc-100 dark:divide-zinc-800">
          {#each items as f (f.id)}
            {const canShow = $derived(source.mode === "server" && (f.has_evidence || f.offset !== null))}
            {const pics = $derived(AUDIO_RULES.has(f.rule) ? (pictures.get(f.file_id) ?? []) : [])}
            <tr data-testid="finding" data-rule={f.rule} data-severity={f.severity}>
              <td class="px-4 py-2 align-top text-xs font-semibold uppercase text-zinc-700 dark:text-zinc-300"><span aria-hidden="true" style="color:{SEV[f.severity].color}">{SEV[f.severity].icon}</span> {SEV[f.severity].label}</td>
              <td class="max-w-0 px-4 py-2">
                <div class="truncate font-mono text-[13px] text-zinc-900 dark:text-zinc-50" title={f.path}>{relative(f.path, overview.roots)}</div>
                <div class="text-sm">{ruleInfo.get(f.rule)?.title ?? f.title} <span class="font-mono text-xs text-zinc-500">{f.rule} · {bytes(f.size)}</span></div>
                <div class="truncate font-mono text-xs text-zinc-600 dark:text-zinc-400" title={f.detail}>{f.detail}</div>
              </td>
              <td class="px-4 py-2 text-right align-top font-mono text-xs tabular-nums">
                <div>{f.offset === null ? "–" : hx(f.offset)}</div>
                {#if canShow}
                  <button class="mt-1 font-sans text-xs text-[var(--n-accent)] hover:underline" onclick={() => toggle(f.id)} aria-expanded={shown.has(f.id)} data-testid="show-bytes">{shown.has(f.id) ? "hide bytes" : "show bytes"}</button>
                {/if}
                {#if pics.length}
                  <button class="mt-1 block w-full text-right font-sans text-xs text-[var(--n-accent)] hover:underline" onclick={() => togglePictures(f.id)} aria-expanded={pictured.has(f.id)} data-testid="show-spectrogram">{pictured.has(f.id) ? "hide spectrogram" : "spectrogram"}</button>
                {/if}
              </td>
            </tr>
            {#if shown.has(f.id)}
              <tr data-testid="finding-bytes"><td colspan="3" class="px-4 pb-4 pt-1"><FindingEvidence finding={f} /></td></tr>
            {/if}
            {#if pictured.has(f.id) && pics.length}
              <tr data-testid="finding-spectrograms"><td colspan="3" class="px-4 pb-4 pt-1">
                <div class="grid gap-4 lg:grid-cols-2">{#each pics as pic (pic.name)}<Spectrogram picture={pic} />{/each}</div>
              </td></tr>
            {/if}
          {:else}
            {#if !busy}<tr><td colspan="3" class="px-4 py-10 text-center text-zinc-500">No findings match.</td></tr>{/if}
          {/each}
        </tbody>
      </table>
    </div>
    {#if busy}<Loading />{:else if items.length < total}
      <div class="text-center"><button class="rounded-lg border border-zinc-300 px-4 py-1.5 text-sm dark:border-zinc-700" onclick={() => load(false)}>Load more</button></div>
    {/if}
  {/if}
</section>
