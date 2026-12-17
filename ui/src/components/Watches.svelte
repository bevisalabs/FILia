<script lang="ts">
  import { bytes, date, num } from "../lib/format";
  import { href } from "../lib/router.svelte";
  import { managerStatus } from "../lib/source";
  import type { ManagerStatus, Run, WatchStatus } from "../lib/types";
  import Header from "./Header.svelte";
  import Loading from "./Loading.svelte";

  /** Status of all watches of `filia manager`. Read-only: watches are managed
   *  with `filia watch …` on the command line. */
  let { initial }: { initial: ManagerStatus } = $props();
  // svelte-ignore state_referenced_locally
  let status = $state<ManagerStatus>(initial);
  let error = $state<unknown>(null);

  // refresh while the page is open: running scans, finished scans, new watches
  $effect(() => {
    const t = setInterval(async () => {
      try {
        const s = await managerStatus();
        if (s) { status = s; error = null; }
      } catch (e) { error = e; }
    }, 3000);
    return () => clearInterval(t);
  });

  const PHASE: Record<string, string> = {
    walk: "Listing files",
    prefix: "Comparing the first 50 KB",
    full: "Comparing full files",
    folders: "Comparing folders",
  };

  function relative(t: number): string {
    const d = t - status.now_unix;
    const n = Math.abs(d);
    const s = n < 90 ? `${n} s` : n < 5400 ? `${Math.round(n / 60)} min` : n < 129600 ? `${Math.round(n / 3600)} h` : `${Math.round(n / 86400)} days`;
    return d > 0 ? `in ${s}` : `${s} ago`;
  }

  const duration = (r: Run) => {
    const s = Math.max(0, r.finished_unix - r.started_unix);
    return s < 90 ? `${s} s` : `${Math.round(s / 60)} min`;
  };

  function progress(w: WatchStatus): number {
    const r = w.running;
    if (!r) return 0;
    if (r.bytes_total > 0) return r.bytes_done / r.bytes_total;
    return r.total > 0 ? r.done / r.total : 0;
  }

  const changes = (r: Run) => r.changes
    ? `${num(r.changes.new)} new · ${num(r.changes.modified)} modified · ${num(r.changes.moved)} moved · ${num(r.changes.removed)} removed`
    : "first scan";
  const anomalies = (r: Run) => (r.findings ? ` · ${num(r.findings)} anomalies (medium/high)` : "");
</script>

<Header nav={[{ key: "/watches", label: "Watches", href: href("/", {}, null) }]} active="/watches" mode="Manager · read-only" />

<main class="mx-auto max-w-7xl space-y-6 px-4 py-6">
  <div>
    <h1 class="text-2xl font-semibold text-zinc-900 dark:text-zinc-50">Watched folders</h1>
    <p class="mt-1 text-sm text-zinc-600 dark:text-zinc-400">
      Scanned on schedule by <code class="font-mono">filia manager</code> · home <code class="font-mono">{status.home}</code>.
      Add or change watches with <code class="font-mono">filia watch add</code>.
    </p>
  </div>
  {#if error}<Loading {error} />{/if}

  {#each status.watches as w (w.name)}
    {@const last = w.history[0]}
    <article class="rounded-xl border border-zinc-200 bg-white dark:border-zinc-800 dark:bg-zinc-900" data-testid="watch" data-name={w.name}>
      <div class="flex flex-wrap items-start justify-between gap-3 p-4">
        <div class="min-w-0">
          <h2 class="text-lg font-semibold">
            {#if w.has_report}<a class="hover:underline" href={href("/", {}, w.name)}>{w.name}</a>{:else}{w.name}{/if}
            <span class="ml-2 text-sm font-normal text-zinc-500">every {w.every ?? "?"}</span>
          </h2>
          <ul class="mt-1 space-y-0.5 font-mono text-xs text-zinc-700 dark:text-zinc-300">
            {#each w.paths as p (p)}<li class="truncate">{p}</li>{/each}
          </ul>
          {#if w.exclude.length}<p class="mt-1 text-xs text-zinc-500">excluding {w.exclude.join(", ")}</p>{/if}
        </div>
        <div class="text-right text-sm">
          {#if w.running}
            <div class="font-medium" data-testid="state">Scanning…</div>
          {:else if w.next_run_unix !== null}
            <div class="text-zinc-600 dark:text-zinc-400" data-testid="state">Next scan {w.next_run_unix <= status.now_unix ? "now" : relative(w.next_run_unix)}</div>
          {/if}
          {#if w.has_report}
            <a class="mt-1 inline-block rounded-lg border border-zinc-300 px-3 py-1 text-sm hover:border-zinc-500 dark:border-zinc-700" href={href("/", {}, w.name)}>Open latest result →</a>
          {/if}
        </div>
      </div>

      {#if w.config_error}
        <p class="border-t border-zinc-200 px-4 py-2 text-sm dark:border-zinc-800" role="alert">
          <span aria-hidden="true" style:color="var(--critical)">⚠</span> Configuration error: {w.config_error}
        </p>
      {/if}
      {#if w.start_error}
        <p class="border-t border-zinc-200 px-4 py-2 text-sm dark:border-zinc-800" role="alert">
          <span aria-hidden="true" style:color="var(--warning)">⚠</span> {w.start_error}
        </p>
      {/if}

      {#if w.running}
        {@const r = w.running}
        <div class="border-t border-zinc-200 px-4 py-3 dark:border-zinc-800" data-testid="running">
          <div class="flex justify-between text-sm">
            <span>{PHASE[r.phase] ?? r.phase}</span>
            <span class="tabular-nums text-zinc-600 dark:text-zinc-400">
              {num(r.done)}{r.total ? ` / ${num(r.total)}` : ""} files{#if r.bytes_total} · {bytes(r.bytes_done)} / {bytes(r.bytes_total)}{/if} · started {relative(r.started_unix)}
            </span>
          </div>
          <div class="mt-2 h-1.5 overflow-hidden rounded-full" style:background-color="var(--meter-track)" role="progressbar" aria-label="Scan progress" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(progress(w) * 100)}>
            <div class="h-full rounded-full transition-all" style:width="{Math.max(progress(w) * 100, 2)}%" style:background-color="var(--cat-1)"></div>
          </div>
        </div>
      {/if}

      {#if last}
        <div class="border-t border-zinc-200 px-4 py-3 text-sm dark:border-zinc-800" data-testid="last-run">
          {#if last.ok}
            Last scan {relative(last.started_unix)}: {num(last.files)} files · {num(last.full_groups)} identical groups · {bytes(last.reclaimable_bytes)} reclaimable · {changes(last)}{anomalies(last)}
          {:else}
            <span aria-hidden="true" style:color="var(--critical)">⚠</span> Last scan {relative(last.started_unix)} failed: {last.error}
          {/if}
        </div>
        <details class="border-t border-zinc-200 dark:border-zinc-800">
          <summary class="cursor-pointer px-4 py-2 text-sm text-zinc-600 dark:text-zinc-400">History ({w.history.length})</summary>
          <div class="overflow-x-auto">
            <table class="w-full text-sm">
              <thead class="text-left text-xs uppercase tracking-wide text-zinc-500">
                <tr>
                  <th class="px-4 py-1.5 font-medium">Started</th>
                  <th class="px-4 py-1.5 font-medium">Duration</th>
                  <th class="px-4 py-1.5 font-medium">Result</th>
                  <th class="px-4 py-1.5 text-right font-medium">Files</th>
                  <th class="px-4 py-1.5 text-right font-medium">Read</th>
                  <th class="px-4 py-1.5 text-right font-medium">Reused</th>
                </tr>
              </thead>
              <tbody class="divide-y divide-zinc-100 dark:divide-zinc-800">
                {#each w.history as r, i (i)}
                  <tr>
                    <td class="whitespace-nowrap px-4 py-1.5">{date(r.started_unix)}</td>
                    <td class="whitespace-nowrap px-4 py-1.5">{duration(r)}</td>
                    <td class="px-4 py-1.5">{r.ok ? changes(r) : `failed: ${r.error}`}</td>
                    <td class="px-4 py-1.5 text-right tabular-nums">{num(r.files)}</td>
                    <td class="whitespace-nowrap px-4 py-1.5 text-right tabular-nums">{bytes(r.bytes_read)}</td>
                    <td class="px-4 py-1.5 text-right tabular-nums">{num(r.reused_files)}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        </details>
      {:else if !w.running}
        <p class="border-t border-zinc-200 px-4 py-3 text-sm text-zinc-600 dark:border-zinc-800 dark:text-zinc-400">Not scanned yet.</p>
      {/if}
    </article>
  {:else}
    <div class="rounded-xl border border-zinc-200 bg-white p-6 text-sm dark:border-zinc-800 dark:bg-zinc-900">
      No watches yet. Add one on the command line, for example:
      <pre class="mt-2 font-mono text-xs">filia watch add photos ~/Pictures /mnt/backup/Pictures --every 1d</pre>
    </div>
  {/each}
</main>
