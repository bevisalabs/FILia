<script lang="ts">
  import { app } from "../lib/context";
  import { num } from "../lib/format";
  import Meter from "./Meter.svelte";
  import PathText from "./PathText.svelte";
  import Spectrogram from "./Spectrogram.svelte";

  /** Phase 5 of the scan: which files were selected for the sandbox, and what became of them. */
  const { overview: o, source } = app();
  // the phone adds its findings to the result while the page is open: its part is reloaded
  let p = $state(o.sandbox!);
  const STATUS: Record<string, string> = {
    "not-available": "not available in this build",
    "not-run": "did not run",
    partial: "time budget reached",
    done: "done",
    failed: "failed",
  };
  const OUTCOME: Record<string, string> = { "not-reached": "not reached", error: "could not be opened" };
  const notReached = $derived(p.files.filter((f) => f.outcome === "not-reached").length);
  const pictures = o.sandbox?.pictures ?? [];
  const FIRST = 10;
  let allPictures = $state(false);

  const ANDROID: Record<string, string> = {
    pending: "waiting to start",
    running: "running in the background",
    paused: "paused",
    done: "done",
    "not-run": "did not run",
  };
  const PHONE: Record<string, string> = { pending: "phone: pending", done: "phone: done", error: "phone: could not open", "not-run": "phone: not run" };
  const a = $derived(p.android);
  const open = $derived(!!a && (a.status === "pending" || a.status === "running"));
  // while the phone works, reload its part of the result every few seconds (server only; an
  // export is a snapshot)
  $effect(() => {
    if (!open || source.mode !== "server") return;
    const t = setInterval(async () => {
      try {
        const fresh = await source.overview();
        if (fresh.sandbox) p = fresh.sandbox;
      } catch {
        /* the next tick tries again */
      }
    }, 3000);
    return () => clearInterval(t);
  });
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
  {#if a}
    <div class="border-t border-zinc-200 px-4 py-3 dark:border-zinc-800" data-testid="android-phase" data-status={a.status}>
      <div class="flex flex-wrap items-baseline justify-between gap-2">
        <h3 class="text-xs font-semibold uppercase tracking-wide text-zinc-500">Android guest (the phone)</h3>
        <span class="text-sm" data-testid="android-status">
          {#if a.status === "running" || a.status === "pending"}<span class="inline-block animate-spin" aria-hidden="true" style:color="var(--n-accent)">◌</span>
          {:else if a.status !== "done"}<span aria-hidden="true" style:color={a.status === "not-run" ? "var(--critical)" : "var(--warning)"}>⚠</span>{/if}
          {ANDROID[a.status] ?? a.status}
        </span>
      </div>
      <p class="mt-1 text-sm" data-testid="android-progress">Android: {num(a.done)} of {num(a.total)} {a.total === 1 ? "file" : "files"} done{#if a.reused} · {num(a.reused)} taken over from the earlier result{/if}</p>
      {#if a.message}<p class="mt-1 text-xs text-zinc-500">{a.message}</p>{/if}
      {#if open}<p class="mt-1 text-xs text-zinc-500">Every other result is complete. The phone opens every file in scope, one at a time, the files with findings first; its findings are added to this result as each file finishes.</p>{/if}
      {#if a.total}<Meter value={a.total ? a.done / a.total : 0} label="files the phone opened" />{/if}
    </div>
  {/if}
  {#if p.files.length}
    <ul class="divide-y divide-zinc-100 border-t border-zinc-200 dark:divide-zinc-800 dark:border-zinc-800">
      {#each p.files.slice(0, 50) as f (f.file_id)}
        <li class="flex items-center gap-3 px-4 py-2" data-testid="sandbox-file">
          <span class="min-w-0 flex-1 truncate"><PathText path={f.path} /></span>
          {#if OUTCOME[f.outcome ?? ""]}<span class="whitespace-nowrap text-xs" style:color="var(--warning)" data-testid="sandbox-outcome">{OUTCOME[f.outcome ?? ""]}</span>{/if}
          {#if f.android}<span class={["whitespace-nowrap text-xs", f.android === "done" && "text-zinc-500"]} style:color={f.android === "done" ? null : f.android === "pending" ? "var(--n-accent)" : "var(--warning)"} data-testid="sandbox-android" data-android={f.android}>{PHONE[f.android] ?? f.android}</span>{/if}
          <span class="whitespace-nowrap font-mono text-xs text-zinc-600 dark:text-zinc-300">{f.reason}</span>
        </li>
      {/each}
    </ul>
    {#if p.files.length > 50}<p class="border-t border-zinc-200 px-4 py-2 text-xs text-zinc-500 dark:border-zinc-800">… and {num(p.total - 50)} more.</p>{/if}
  {/if}
  {#if pictures.length}
    <div class="border-t border-zinc-200 px-4 py-3 dark:border-zinc-800" data-testid="sandbox-pictures">
      <h3 class="text-xs font-semibold uppercase tracking-wide text-zinc-500">Audio spectrograms</h3>
      <p class="mt-1 text-xs text-zinc-500">Drawn by FILia from the audio analysis' raw levels, one per audio file or audio stream of a video (findings FM-117, FM-118).</p>
      <ul class="mt-2 space-y-4">
        {#each allPictures ? pictures : pictures.slice(0, FIRST) as f (f.file_id)}
          <li data-testid="sandbox-picture-file">
            <div class="mb-1 truncate text-sm"><PathText path={f.path} /></div>
            <div class="grid gap-4 lg:grid-cols-2">
              {#each f.items as pic (pic.name)}<Spectrogram picture={pic} />{/each}
            </div>
          </li>
        {/each}
      </ul>
      {#if pictures.length > FIRST && !allPictures}
        <button class="mt-2 text-xs text-[var(--n-accent)] hover:underline" onclick={() => (allPictures = true)}>Show all {num(pictures.length)} files</button>
      {/if}
    </div>
  {/if}
</div>
