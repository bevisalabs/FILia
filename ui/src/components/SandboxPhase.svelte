<script lang="ts">
  import { app } from "../lib/context";
  import { num } from "../lib/format";
  import PathText from "./PathText.svelte";

  /** Phase 5 of the scan: which files were selected for the sandbox, and what became of them. */
  const { overview: o } = app();
  const p = o.sandbox!;
  const STATUS: Record<string, string> = {
    "not-available": "not available in this build",
    "not-run": "did not run",
    partial: "time budget reached",
    done: "done",
    failed: "failed",
  };
  const OUTCOME: Record<string, string> = { "not-reached": "not reached", error: "could not be opened" };
  const notReached = $derived(p.files.filter((f) => f.outcome === "not-reached").length);
</script>

<div class="rounded-xl border border-zinc-200 bg-white dark:border-zinc-800 dark:bg-zinc-900" data-testid="sandbox-phase" data-status={p.status}>
  <div class="px-4 py-3">
    <div class="flex flex-wrap items-baseline justify-between gap-2">
      <h2 class="text-sm font-semibold uppercase tracking-wide text-zinc-500">Sandbox (phase 5)</h2>
      <span class="text-sm" data-testid="sandbox-status">
        {#if p.status !== "done"}<span aria-hidden="true" style:color={p.status === "failed" || p.status === "not-run" ? "var(--critical)" : "var(--warning)"}>⚠</span>{/if}
        {STATUS[p.status] ?? p.status}
      </span>
    </div>
    <p class="mt-1 text-sm">{p.message}</p>
    <p class="mt-1 text-xs text-zinc-500" data-testid="sandbox-selection">
      Selection: {p.selection} · {num(p.total)} {p.total === 1 ? "file" : "files"}{#if notReached} · {num(notReached)} not reached (sandbox.max_time){/if}
    </p>
  </div>
  {#if p.files.length}
    <ul class="divide-y divide-zinc-100 border-t border-zinc-200 dark:divide-zinc-800 dark:border-zinc-800">
      {#each p.files.slice(0, 50) as f (f.file_id)}
        <li class="flex items-center gap-3 px-4 py-2" data-testid="sandbox-file">
          <span class="min-w-0 flex-1 truncate"><PathText path={f.path} /></span>
          {#if OUTCOME[f.outcome ?? ""]}<span class="whitespace-nowrap text-xs" style:color="var(--warning)" data-testid="sandbox-outcome">{OUTCOME[f.outcome ?? ""]}</span>{/if}
          <span class="whitespace-nowrap font-mono text-xs text-zinc-600 dark:text-zinc-300">{f.reason}</span>
        </li>
      {/each}
    </ul>
    {#if p.files.length > 50}<p class="border-t border-zinc-200 px-4 py-2 text-xs text-zinc-500 dark:border-zinc-800">… and {num(p.total - 50)} more.</p>{/if}
  {/if}
</div>
