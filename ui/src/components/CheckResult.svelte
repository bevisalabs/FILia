<script lang="ts">
  import { untrack } from "svelte";
  import { setApp } from "../lib/context";
  import { bytes, num, visible } from "../lib/format";
  import { href, route } from "../lib/router.svelte";
  import { ApiSource } from "../lib/source";
  import type { CheckStatus, EngineRow, Overview, Severity } from "../lib/types";
  import EngineState from "./EngineState.svelte";
  import Findings from "./Findings.svelte";
  import Loading from "./Loading.svelte";
  import SandboxPhase from "./SandboxPhase.svelte";
  import ScanParameters from "./ScanParameters.svelte";

  /** The result of a single-file check: the file and its verdict, one row per
   *  engine, and the same findings view as a file of a mass scan. */
  let props: { status: CheckStatus } = $props();
  const status = untrack(() => props.status);
  const id = status.id;
  const base = `/check/${id}`;
  const source = new ApiSource(`check/${encodeURIComponent(id)}/r/`);
  const ctx = { source, overview: null as unknown as Overview };
  setApp(ctx);
  let overview = $state<Overview | null>(null);
  let error = $state<unknown>(null);
  source.overview().then((o) => { ctx.overview = o; overview = o; }, (e) => { error = e; });

  const tab = $derived(route.params.get("tab") ?? "engines");
  const c = $derived(overview?.check ?? null);
  const SEV: Record<Severity, { label: string; color: string; icon: string }> = {
    high: { label: "High", color: "var(--critical)", icon: "▲" },
    medium: { label: "Medium", color: "var(--serious)", icon: "◆" },
    low: { label: "Low", color: "var(--warning)", icon: "●" },
    info: { label: "Info", color: "var(--n-dim)", icon: "○" },
  };
  const SEVS: Severity[] = ["high", "medium", "low", "info"];
  const rows = (group: string) => c?.engines.filter((e) => e.group === group) ?? [];
  const staticRows = $derived(c ? c.engines.filter((e) => e.group === "static" || e.key === "clamav") : []);
  const sandboxRows = $derived(rows("sandbox"));
  const observerRows = $derived(rows("observer"));
  const android = $derived(c?.engines.find((e) => e.key === "android") ?? null);
  const total = $derived(overview?.inspection?.total ?? 0);
  const bySev = $derived(overview?.inspection?.by_severity ?? { high: 0, medium: 0, low: 0, info: 0 });
  const circ = 2 * Math.PI * 56;
  const time = (ms: number | null | undefined) => (ms === null || ms === undefined ? "—" : ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`);
  const findingsHref = (e: EngineRow) => href(base, { tab: "findings", rule: e.rules?.[0] });
  const summary = $derived.by(() => {
    if (!c) return "";
    const n = c.counts.findings;
    let t = `${num(total)} ${total === 1 ? "finding" : "findings"} from ${n} ${n === 1 ? "engine" : "engines"}`;
    if (total) t += ` · ${SEVS.filter((v) => bySev[v]).map((v) => `${bySev[v]} ${v}`).join(", ")}`;
    return t;
  });
  const typeLine = $derived.by(() => {
    if (!c) return "";
    const t = c.content ?? "unknown";
    return c.extension ? `${t} · extension .${visible(c.extension)}` : `${t} · no extension`;
  });
</script>

{#snippet engineTable(list: EngineRow[], first: string, testid: string)}
  <div class="overflow-x-auto rounded-xl border border-zinc-200 bg-white dark:border-zinc-800 dark:bg-zinc-900">
    <table class="w-full text-sm" data-testid={testid}>
      <thead class="border-b border-zinc-200 text-left text-xs uppercase tracking-wide text-zinc-500 dark:border-zinc-800">
        <tr>
          <th scope="col" class="w-1/4 px-4 py-2 font-medium">{first}</th>
          <th scope="col" class="px-4 py-2 font-medium">Result</th>
          <th scope="col" class="w-36 px-4 py-2 font-medium">Version</th>
          <th scope="col" class="w-20 px-4 py-2 font-medium">Time</th>
          <th scope="col" class="w-28 px-4 py-2 font-medium">Details</th>
        </tr>
      </thead>
      <tbody class="divide-y divide-zinc-100 dark:divide-zinc-800">
        {#each list as e (e.key)}
          <tr data-testid="engine" data-key={e.key} data-state={e.state}>
            <th scope="row" class="px-4 py-2.5 text-left align-top font-medium">
              <div class="text-zinc-900 dark:text-zinc-50">{visible(e.label)}</div>
              {#if e.detail}<div class="font-mono text-xs font-normal text-zinc-500">{visible(e.detail)}</div>{/if}
            </th>
            <td class="px-4 py-2.5 align-top">
              <EngineState state={e.state} worst={e.worst} />
              {#if e.rules?.length}<span class="font-mono text-xs"> {e.rules.join(", ")}</span>{/if}
              {#if e.note}<div class="text-xs text-zinc-600 dark:text-zinc-400" data-testid="engine-note">{visible(e.note)}</div>{/if}
            </td>
            <td class="px-4 py-2.5 align-top font-mono text-xs text-zinc-500">{e.version ?? "—"}</td>
            <td class="px-4 py-2.5 align-top font-mono text-xs text-zinc-500">{time(e.ms)}</td>
            <td class="px-4 py-2.5 align-top text-xs">
              {#if e.findings > 0}<a class="text-[var(--n-accent)] hover:underline" href={findingsHref(e)}>{e.findings} {e.findings === 1 ? "finding" : "findings"}</a>
              {:else}<span class="text-zinc-500">—</span>{/if}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/snippet}

{#if !overview}
  <Loading {error} />
{:else if !c}
  <p class="text-sm">This result has no engine overview.</p>
{:else}
  <section class="space-y-5" data-testid="check-result">
    <div>
      <div class="font-mono text-xs text-zinc-500">check / single file · started {new Date(status.started_unix_ms).toLocaleString()} · took {time(c.ms)}</div>
      <h1 class="mt-1 text-2xl font-bold text-zinc-900 dark:text-zinc-50">One file, every check</h1>
    </div>

    <section aria-label="File and verdict" class="glow flex flex-wrap items-center gap-6 rounded-2xl border border-zinc-300 bg-white p-5 dark:border-zinc-700 dark:bg-zinc-900" data-testid="check-header">
      <div class="flex flex-none flex-col items-center gap-1.5">
        <svg width="132" height="132" viewBox="0 0 132 132" role="img" aria-label="{c.counts.findings} of {c.counts.total} engines reported findings" data-testid="check-donut">
          <circle cx="66" cy="66" r="56" fill="none" stroke="var(--meter-track)" stroke-width="12"></circle>
          {#if c.counts.findings > 0}
            <circle cx="66" cy="66" r="56" fill="none" stroke={c.verdict ? SEV[c.verdict].color : "var(--serious)"} stroke-width="12"
              stroke-dasharray="{(c.counts.findings / Math.max(c.counts.total, 1)) * circ} {circ}" stroke-linecap="round" transform="rotate(-90 66 66)"></circle>
          {/if}
          <text x="66" y="68" text-anchor="middle" font-size="34" font-weight="700" fill="currentColor" font-family="ui-monospace,monospace">{c.counts.findings}</text>
          <text x="66" y="90" text-anchor="middle" font-size="13" fill="var(--n-muted)">of {c.counts.total} engines</text>
        </svg>
        <span class="text-xs text-zinc-500">reported findings</span>
      </div>
      <div class="flex min-w-0 flex-[999_1_480px] flex-col gap-2.5">
        <div class="flex flex-wrap items-center gap-2.5">
          {#if c.verdict}
            <span class="inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-sm font-bold uppercase tracking-wide" style:border-color={SEV[c.verdict].color} data-testid="check-verdict" data-verdict={c.verdict}>
              <span aria-hidden="true" style:color={SEV[c.verdict].color}>{SEV[c.verdict].icon}</span> {SEV[c.verdict].label}
            </span>
          {:else}
            <span class="inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-sm font-bold uppercase tracking-wide" style:border-color="var(--cat-3)" data-testid="check-verdict" data-verdict="none">
              <span aria-hidden="true" style:color="var(--cat-3)">✓</span> Nothing found
            </span>
          {/if}
          <span class="text-sm" data-testid="check-summary">{summary}</span>
        </div>
        <div class="break-all font-mono text-xl text-zinc-900 dark:text-zinc-50" data-testid="check-name">{visible(c.name)}</div>
        <div class="text-xs text-zinc-500">The name is shown escaped: control and invisible characters appear as &lt;U+XXXX&gt;, never as they would act.</div>
        <dl class="mt-1 grid grid-cols-1 gap-x-6 gap-y-2 text-sm sm:grid-cols-2">
          <div><dt class="text-xs uppercase tracking-wide text-zinc-500">Size</dt><dd class="font-mono">{bytes(c.size)} ({num(c.size)} bytes)</dd></div>
          <div><dt class="text-xs uppercase tracking-wide text-zinc-500">Type by content vs. extension</dt><dd data-testid="check-type">{typeLine}</dd></div>
          <div class="sm:col-span-2"><dt class="text-xs uppercase tracking-wide text-zinc-500">SHA-256</dt><dd class="break-all font-mono" data-testid="check-sha256">{c.sha256}</dd></div>
          {#if c.upload?.stopped}
            <div class="sm:col-span-2"><dt class="text-xs uppercase tracking-wide text-zinc-500">Upload</dt><dd style:color="var(--serious)" data-testid="check-upload-stopped">{c.upload.stopped}</dd></div>
          {/if}
        </dl>
      </div>
      <div class="flex flex-[1_1_240px] flex-col gap-2 border-zinc-200 text-sm text-zinc-600 sm:border-l sm:pl-5 dark:border-zinc-800 dark:text-zinc-400" data-testid="check-counts">
        <div class="flex justify-between"><span>Findings</span><span class="font-mono text-zinc-900 dark:text-zinc-50" data-testid="count-findings">{c.counts.findings}</span></div>
        <div class="flex justify-between"><span>Clean</span><span class="font-mono text-zinc-900 dark:text-zinc-50" data-testid="count-clean">{c.counts.clean}</span></div>
        <div class="flex justify-between"><span>Not run</span><span class="font-mono text-zinc-900 dark:text-zinc-50" data-testid="count-not-run">{c.counts.not_run}</span></div>
        <p class="mt-1 rounded-lg border border-zinc-300 p-2.5 text-zinc-800 dark:border-zinc-700 dark:text-zinc-200">The verdict is the highest severity any engine found. A quiet sandbox never lowers a static finding; an engine that did not run is never counted as clean.</p>
      </div>
    </section>

    <nav aria-label="Views of this file" class="flex flex-wrap gap-1 border-b border-zinc-200 text-sm dark:border-zinc-800">
      {#each [["engines", "Engines"], ["findings", `Findings (${num(total)})`], ["details", "Details"]] as [k, label] (k)}
        <a href={href(base, { tab: k })} aria-current={tab === k ? "page" : undefined} data-testid="tab-{k}"
          class="-mb-px border-b-2 px-3.5 py-2 {tab === k ? 'border-[var(--n-accent)] font-semibold text-zinc-900 dark:text-zinc-50' : 'border-transparent text-zinc-600 dark:text-zinc-400'}">{label}</a>
      {/each}
    </nav>

    {#if tab === "findings"}
      {#if overview.inspection}
        <Findings path={base} params={{ tab: "findings" }} heading={false} />
      {:else}
        <p class="text-sm text-zinc-500">No findings.</p>
      {/if}
    {:else if tab === "details"}
      {#if overview.sandbox}<SandboxPhase />{/if}
      <div class="mt-5"><ScanParameters /></div>
    {:else}
      <section class="space-y-2">
        <div class="flex flex-wrap items-baseline justify-between gap-2">
          <h2 class="text-sm font-semibold uppercase tracking-wide text-zinc-500">Static engines</h2>
          <span class="text-xs text-zinc-500">read the bytes, never run them</span>
        </div>
        {@render engineTable(staticRows, "Engine", "engines-static")}
      </section>
      <section class="space-y-2">
        <div class="flex flex-wrap items-baseline justify-between gap-2">
          <h2 class="text-sm font-semibold uppercase tracking-wide text-zinc-500">Sandbox</h2>
          <span class="text-xs text-zinc-500">each program opens the file in a throw-away container or VM, offline</span>
        </div>
        {@render engineTable(sandboxRows, "Program", "engines-sandbox")}
      </section>
      {#if observerRows.length}
        <section class="space-y-2">
          <h2 class="text-sm font-semibold uppercase tracking-wide text-zinc-500">Sandbox · what the runs left behind</h2>
          {@render engineTable(observerRows, "Observer", "engines-observer")}
        </section>
      {/if}
      {#if android}
        <section class="flex flex-wrap items-center gap-3 rounded-xl border border-dashed border-zinc-300 px-4 py-3.5 dark:border-zinc-700" data-testid="engine-android">
          <div class="min-w-0 flex-1">
            <div class="text-sm font-semibold">{android.label} <span class="ml-1.5 rounded-full border border-dashed border-zinc-400 px-2 py-px text-xs font-normal text-zinc-500 dark:border-zinc-600">planned</span></div>
            <div class="mt-0.5 text-sm text-zinc-600 dark:text-zinc-400">{android.note}</div>
          </div>
        </section>
      {/if}
    {/if}

    <footer class="flex flex-wrap justify-between gap-3 border-t border-zinc-200 pt-3 text-xs text-zinc-500 dark:border-zinc-800">
      <span>FILia {overview.tool_version} · {(overview.inspection?.rulesets ?? []).filter((r) => !r.startsWith("setting:")).join(", ")} · analysis host offline</span>
      <span>
        <a class="text-[var(--n-accent)] hover:underline" href="/api/check/{encodeURIComponent(id)}/result.filia" download data-testid="check-save">Save as .filia</a> ·
        <a class="text-[var(--n-accent)] hover:underline" href="#/check" data-testid="check-another">Check another file</a>
      </span>
    </footer>
  </section>
{/if}
