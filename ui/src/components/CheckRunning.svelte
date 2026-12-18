<script lang="ts">
  import { bytes, clock, num, visible } from "../lib/format";
  import type { CheckStatus, LiveEngine, Severity } from "../lib/types";
  import EngineState from "./EngineState.svelte";

  /** A single-file check while it runs: each engine's state as it goes. */
  let { status: s }: { status: CheckStatus } = $props();

  const SEVS: Severity[] = ["high", "medium", "low", "info"];
  const SEV: Record<Severity, { label: string; color: string; icon: string }> = {
    high: { label: "high", color: "var(--critical)", icon: "▲" },
    medium: { label: "medium", color: "var(--serious)", icon: "◆" },
    low: { label: "low", color: "var(--warning)", icon: "●" },
    info: { label: "info", color: "var(--n-dim)", icon: "○" },
  };
  const counted = $derived(s.engines.filter((e) => e.group !== "planned"));
  const done = $derived(counted.filter((e) => e.phase === "done").length);
  const share = $derived(s.state === "failed" ? 1 : counted.length ? done / counted.length : 0);
  const found = $derived(SEVS.filter((v) => (s.findings[v] ?? 0) > 0));
  const phaseText = (e: LiveEngine) => (e.phase === "running" ? "running" : e.phase === "queued" ? (e.group === "planned" ? "planned" : "queued") : "done");
</script>

<section class="space-y-5" data-testid="check-running" data-state={s.state}>
  <div>
    <div class="font-mono text-xs text-zinc-500">check / single file · live</div>
    <h1 class="mt-1 break-all text-2xl font-bold text-zinc-900 dark:text-zinc-50">
      {s.state === "failed" ? "Check failed:" : "Checking"} <span class="font-mono text-xl" data-testid="check-name">{visible(s.name)}</span>
    </h1>
    <p class="mt-1 text-sm text-zinc-600 dark:text-zinc-400">{bytes(s.size)}{#if s.sha256} · SHA-256 <span class="break-all font-mono text-xs">{s.sha256}</span>{/if}</p>
  </div>

  {#if s.state === "failed"}
    <div class="rounded-lg border border-zinc-300 p-4 text-sm dark:border-zinc-700" role="alert" data-testid="check-failed">
      <span aria-hidden="true" style:color="var(--critical)">⚠</span> {s.error}
    </div>
  {/if}

  <article class="rounded-xl border border-zinc-200 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900">
    <div class="flex flex-wrap justify-between gap-2 text-sm">
      <span><strong>{s.step}</strong> <span class="text-zinc-500">· {done} of {counted.length} engines done</span></span>
      <span class="font-mono tabular-nums text-zinc-500">{clock(s.elapsed_ms / 1000)}</span>
    </div>
    <div class="mt-2 h-2 overflow-hidden rounded-full" style:background-color="var(--meter-track)" role="progressbar" aria-label="Check progress" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(share * 100)}>
      <div class="h-full rounded-full transition-all" style:width="{Math.max(share * 100, 2)}%" style:background-color="var(--cat-1)"></div>
    </div>
    <p class="mt-2 flex flex-wrap gap-x-4 text-sm text-zinc-600 dark:text-zinc-400" data-testid="check-found-so-far">
      {#each found as v (v)}<span><span aria-hidden="true" style:color={SEV[v].color}>{SEV[v].icon}</span> {num(s.findings[v])} {SEV[v].label}</span>{/each}
      <span>findings appear as soon as an engine reports; nothing is hidden until the end</span>
    </p>
  </article>

  <div class="overflow-x-auto rounded-xl border border-zinc-200 bg-white dark:border-zinc-800 dark:bg-zinc-900">
    <table class="w-full text-sm">
      <thead class="border-b border-zinc-200 text-left text-xs uppercase tracking-wide text-zinc-500 dark:border-zinc-800">
        <tr><th scope="col" class="w-1/3 px-4 py-2 font-medium">Engine</th><th scope="col" class="w-40 px-4 py-2 font-medium">State</th><th scope="col" class="px-4 py-2 font-medium">So far</th></tr>
      </thead>
      <tbody class="divide-y divide-zinc-100 dark:divide-zinc-800">
        {#each s.engines as e (e.key)}
          <tr data-testid="live-engine" data-key={e.key} data-phase={e.phase} data-state={e.state ?? ""}>
            <th scope="row" class="px-4 py-2 text-left font-medium">{visible(e.label)}</th>
            <td class="px-4 py-2">
              {#if e.phase === "done" && e.state}<EngineState state={e.state} worst={e.worst} />
              {:else if e.phase === "running"}<span style:color="var(--n-accent)"><span class="inline-block animate-spin" aria-hidden="true">◌</span> running</span>
              {:else}<span class="text-zinc-500">◌ {phaseText(e)}</span>{/if}
            </td>
            <td class="px-4 py-2 text-zinc-600 dark:text-zinc-400">
              {#if e.rules.length}<span class="font-mono text-xs">{e.rules.join(", ")}</span> · {/if}{visible(e.note)}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
</section>
