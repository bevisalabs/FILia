<script lang="ts">
  import { bytes, clock, num, relative } from "../lib/format";
  import { liveStatus } from "../lib/source";
  import type { LivePhase, LiveStatus, Severity } from "../lib/types";
  import Header from "./Header.svelte";
  import StatTile from "./StatTile.svelte";

  /** The scan of `filia scan --serve` while it runs: its phases, counts,
   *  throughput and ETA, and what it found so far. Polls `/api/live`; when the
   *  result is written, `ondone` switches the page to the result. */
  let { initial, ondone }: { initial: LiveStatus; ondone: () => void } = $props();
  // svelte-ignore state_referenced_locally
  let s = $state<LiveStatus>(initial);
  let lost = $state(false);

  $effect(() => {
    let stop = false;
    let failures = 0;
    const tick = async () => {
      try {
        const next = await liveStatus();
        if (stop) return;
        failures = 0;
        lost = false;
        if (next) s = next;
        if (next?.state === "done") { ondone(); return; }
      } catch {
        // the process ended (Ctrl+C, an error): say so after a few tries
        if (++failures >= 3) lost = true;
      }
      if (!stop) setTimeout(tick, 1000);
    };
    const t = setTimeout(tick, 1000);
    return () => { stop = true; clearTimeout(t); };
  });

  const SEV: Record<Severity, { label: string; color: string; icon: string }> = {
    high: { label: "High", color: "var(--critical)", icon: "▲" },
    medium: { label: "Medium", color: "var(--serious)", icon: "◆" },
    low: { label: "Low", color: "var(--warning)", icon: "●" },
    info: { label: "Info", color: "var(--n-dim)", icon: "○" },
  };
  const SEVS: Severity[] = ["high", "medium", "low", "info"];

  const title = $derived(
    s.state === "failed" ? "Scan failed"
      : s.state === "sandbox" ? "Sandbox (phase 5)…"
      : s.state === "writing" ? "Writing the result…"
      : s.state === "done" ? "Scan done"
      : "Scan in progress",
  );
  /** The phase under way (or the last one that ran). */
  const current = $derived(
    s.phases.find((p) => p.state === "running") ?? [...s.phases].reverse().find((p) => p.state === "done") ?? null,
  );
  const rate = (p: LivePhase) => (p.rate === null ? null : p.rate_unit === "B/s" ? `${bytes(Math.round(p.rate))}/s` : `${num(Math.round(p.rate))} files/s`);
  const of = (p: LivePhase) => {
    const parts: string[] = [];
    if (p.key === "sandbox") {
      if (p.state === "done") parts.push(`${num(p.done)} ${p.done === 1 ? "file" : "files"} selected`);
      else if (p.state === "running" && p.total) parts.push(`${num(p.done)} / ${num(p.total)} files opened`);
      return parts;
    }
    parts.push(p.total ? `${num(p.done)} / ${num(p.total)} files` : `${num(p.done)} files`);
    if (p.total_bytes) parts.push(`${bytes(p.bytes)} / ${bytes(p.total_bytes)}`);
    else if (p.key === "walk" && p.bytes) parts.push(bytes(p.bytes));
    else if (p.bytes) parts.push(`read ${bytes(p.bytes)}`);
    if (p.state === "running") {
      const r = rate(p);
      if (r) parts.push(r);
      if (p.eta_secs !== null) parts.push(`ETA ${clock(p.eta_secs)}`);
    }
    return parts;
  };
  const started = $derived(new Date(s.started_unix_ms).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" }));
  const short = (p: string) => relative(p, s.roots);
  const icon = (p: LivePhase) => (p.state === "done" ? "✔" : p.state === "running" ? "◌" : p.state === "skipped" ? "–" : "·");
</script>

<Header nav={[{ key: "/live", label: "Live scan", href: "#/" }]} active="/live" mode="Live scan · read-only" />

<main class="mx-auto max-w-7xl space-y-6 px-4 py-6" data-testid="live-scan" data-state={s.state}>
  <div>
    <h1 class="text-2xl font-semibold text-zinc-900 dark:text-zinc-50" data-testid="live-title">{title}</h1>
    <p class="mt-1 text-sm text-zinc-600 dark:text-zinc-400">
      {s.roots.length === 1 ? "Folder" : "Folders"}:
      {#each s.roots as r, i (r)}<code class="font-mono text-zinc-800 dark:text-zinc-200">{r}</code>{i < s.roots.length - 1 ? ", " : ""}{/each}
      · started {started} · result <code class="font-mono text-zinc-800 dark:text-zinc-200">{s.output}</code>
    </p>
    <p class="mt-1 text-xs text-zinc-500">Configuration: {s.config} · the terminal shows the same progress; this page switches to the result when it is written.</p>
  </div>

  {#if lost}
    <div class="rounded-lg border border-zinc-300 p-4 text-sm dark:border-zinc-700" role="alert" data-testid="live-lost">
      <span aria-hidden="true" style:color="var(--warning)">⚠</span> Lost the connection to the scan: the <code class="font-mono">filia</code> process has ended or was stopped. Its terminal says why.
    </div>
  {/if}
  {#if s.state === "failed"}
    <div class="rounded-lg border border-zinc-300 p-4 text-sm dark:border-zinc-700" role="alert" data-testid="live-error">
      <span aria-hidden="true" style:color="var(--critical)">⚠</span> {s.error}
    </div>
  {/if}

  <article class="rounded-xl border border-zinc-200 bg-white dark:border-zinc-800 dark:bg-zinc-900" data-testid="live-progress">
    <div class="px-4 py-3">
      <div class="flex flex-wrap justify-between gap-2 text-sm">
        <span class="font-medium" data-testid="live-step">Step {s.step} of {s.steps}{current ? ` · ${current.label}` : ""}</span>
        <span class="tabular-nums text-zinc-600 dark:text-zinc-400">{Math.round(s.overall * 100)} % · {clock(s.elapsed_ms / 1000)}</span>
      </div>
      <div class="mt-2 h-2 overflow-hidden rounded-full" style:background-color="var(--meter-track)" role="progressbar" aria-label="Scan progress" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(s.overall * 100)}>
        <div class="h-full rounded-full transition-all" style:width="{Math.max(s.overall * 100, 2)}%" style:background-color="var(--cat-1)"></div>
      </div>
    </div>
    <ul class="divide-y divide-zinc-100 border-t border-zinc-200 dark:divide-zinc-800 dark:border-zinc-800">
      {#each s.phases as p (p.key)}
        <li class="px-4 py-2.5 {p.state === 'pending' || p.state === 'skipped' ? 'opacity-60' : ''}" data-testid="live-phase" data-key={p.key} data-state={p.state}>
          <div class="flex items-center gap-3 text-sm">
            <span class="w-4 text-center {p.state === 'running' ? 'animate-spin' : ''}" aria-hidden="true" style:color={p.state === "done" ? "var(--cat-3)" : p.state === "running" ? "var(--cat-1)" : undefined}>{icon(p)}</span>
            <span class="w-48 {p.state === 'running' ? 'font-semibold' : ''}">{p.label}</span>
            {#if p.state === "running" && p.fraction !== null}
              <div class="h-1.5 w-40 overflow-hidden rounded-full" style:background-color="var(--meter-track)">
                <div class="h-full rounded-full transition-all" style:width="{Math.max(p.fraction * 100, 2)}%" style:background-color="var(--cat-1)"></div>
              </div>
              <span class="w-10 text-right tabular-nums">{Math.round(p.fraction * 100)} %</span>
            {/if}
            <span class="min-w-0 flex-1 truncate tabular-nums text-zinc-600 dark:text-zinc-400" data-testid="live-phase-detail">{p.state === "skipped" ? "skipped" : p.state === "pending" ? "" : of(p).join(" · ")}</span>
            {#if p.state !== "pending" && p.state !== "skipped" && p.key !== "sandbox"}<span class="tabular-nums text-zinc-500">{clock(p.elapsed_ms / 1000)}</span>{/if}
          </div>
          {#if p.note}<p class="ml-7 mt-1 text-xs text-zinc-500">{p.note}</p>{/if}
        </li>
      {/each}
    </ul>
  </article>

  <div class="grid grid-cols-2 gap-3 md:grid-cols-3 lg:grid-cols-6">
    <div data-testid="live-found"><StatTile label="Files found" value={num(s.found_files)} hint={bytes(s.found_bytes)} /></div>
    <div data-testid="live-read"><StatTile label="Read" value={bytes(s.read_bytes)} hint="for comparing" /></div>
    <div data-testid="live-throughput"><StatTile label="Throughput" value={current && current.state === "running" ? rate(current) ?? "–" : "–"} hint={current?.label ?? ""} /></div>
    <div data-testid="live-eta"><StatTile label="ETA" value={current && current.state === "running" && current.eta_secs !== null ? clock(current.eta_secs) : "–"} hint="of the current step" /></div>
    <div data-testid="live-elapsed"><StatTile label="Elapsed" value={clock(s.elapsed_ms / 1000)} /></div>
    <div data-testid="live-checked"><StatTile label="Files checked" value={num(s.inspected_files)} hint="by the inspection" /></div>
  </div>

  <div class="grid gap-6 lg:grid-cols-2">
    <section data-testid="live-duplicates">
      <h2 class="mb-2 text-sm font-semibold uppercase tracking-wide text-zinc-500">Duplicates found</h2>
      {#if s.duplicates}
        {const d = $derived(s.duplicates)}
        <div class="rounded-xl border border-zinc-200 bg-white dark:border-zinc-800 dark:bg-zinc-900">
          <p class="px-4 py-3 text-sm" data-testid="live-duplicates-summary">
            <strong class="tabular-nums">{num(d.full_groups)}</strong> identical groups · <strong class="tabular-nums">{bytes(d.reclaimable_bytes)}</strong> reclaimable ·
            {num(d.partial_groups)} partial groups · {num(d.folder_pairs)} folder pairs · {num(d.hardlink_groups)} hardlink groups
          </p>
          <ul class="divide-y divide-zinc-100 border-t border-zinc-200 dark:divide-zinc-800 dark:border-zinc-800">
            {#each d.top as g, i (i)}
              <li class="flex items-center gap-3 px-4 py-2 text-sm" data-testid="live-group">
                <span class="min-w-0 flex-1 truncate font-mono text-[13px]" title={g.paths.join("\n")}>{short(g.paths[0] ?? "")}</span>
                <span class="whitespace-nowrap tabular-nums text-zinc-600 dark:text-zinc-300">{g.copies}× {bytes(g.size)} · {bytes(g.reclaimable_bytes)}</span>
              </li>
            {:else}
              <li class="px-4 py-4 text-sm text-zinc-500">No identical files.</li>
            {/each}
          </ul>
        </div>
      {:else}
        <p class="rounded-xl border border-zinc-200 bg-white px-4 py-4 text-sm text-zinc-500 dark:border-zinc-800 dark:bg-zinc-900">Known once the candidates are compared and the folders analyzed.</p>
      {/if}
    </section>

    <section data-testid="live-findings">
      <h2 class="mb-2 text-sm font-semibold uppercase tracking-wide text-zinc-500">Findings so far</h2>
      {#if s.phases.some((p) => p.key === "inspect")}
        <div class="rounded-xl border border-zinc-200 bg-white dark:border-zinc-800 dark:bg-zinc-900">
          <p class="flex flex-wrap gap-x-5 gap-y-1 px-4 py-3 text-sm">
            {#each SEVS as v (v)}
              <span data-testid="live-sev-{v}"><span aria-hidden="true" style:color={SEV[v].color}>{SEV[v].icon}</span> <strong class="tabular-nums">{num(s.findings.by_severity[v] ?? 0)}</strong> {SEV[v].label}</span>
            {/each}
          </p>
          <table class="w-full border-t border-zinc-200 text-sm dark:border-zinc-800">
            <tbody class="divide-y divide-zinc-100 dark:divide-zinc-800">
              {#each s.findings.items.slice(0, 50) as f, i (i)}
                <tr data-testid="live-finding" data-rule={f.rule} data-severity={f.severity}>
                  <td class="w-24 whitespace-nowrap px-4 py-1.5 align-top text-xs font-semibold uppercase"><span aria-hidden="true" style:color={SEV[f.severity].color}>{SEV[f.severity].icon}</span> {SEV[f.severity].label}</td>
                  <td class="w-20 whitespace-nowrap px-2 py-1.5 align-top font-mono text-xs">{f.rule}</td>
                  <td class="min-w-0 px-2 py-1.5 align-top"><div class="truncate font-mono text-[13px]" title={f.path}>{short(f.path)}</div><div class="truncate text-xs text-zinc-500">{f.detail}</div></td>
                </tr>
              {:else}
                <tr><td class="px-4 py-4 text-sm text-zinc-500">No findings yet.</td></tr>
              {/each}
            </tbody>
          </table>
          {#if s.findings.total > 50}<p class="border-t border-zinc-200 px-4 py-2 text-xs text-zinc-500 dark:border-zinc-800">The 50 most severe of {num(s.findings.total)}; all of them in the result.</p>{/if}
        </div>
      {:else}
        <p class="rounded-xl border border-zinc-200 bg-white px-4 py-4 text-sm text-zinc-500 dark:border-zinc-800 dark:bg-zinc-900">The inspection is off for this scan (<code class="font-mono">inspect.enabled</code>).</p>
      {/if}
    </section>
  </div>
</main>
