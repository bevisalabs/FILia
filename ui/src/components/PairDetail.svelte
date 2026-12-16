<script lang="ts">
  import { classify, STATUS_COLOR, STATUS_LABEL, STATUS_ORDER, type FileStatus } from "../lib/compare";
  import { app } from "../lib/context";
  import { bytes, date, num, splitPath, shortenRoots } from "../lib/format";
  import { href } from "../lib/router.svelte";
  import type { FileRow, FolderRef, PairDetail } from "../lib/types";
  import Badge from "./Badge.svelte";
  import Loading from "./Loading.svelte";
  import Meter from "./Meter.svelte";
  import PathText from "./PathText.svelte";
  import RelationLabel from "./RelationLabel.svelte";

  let { id }: { id: number } = $props();
  const { source, overview } = app();
  let data = $state<PairDetail | null>(null);
  let error = $state<unknown>(null);
  let missing = $state(false);
  let hideIdentical = $state(false);

  $effect(() => {
    const want = id;
    data = null; missing = false; error = null;
    source.pair(want).then((d) => { if (want === id) { data = d; missing = d === null; } }, (e) => (error = e));
  });

  function side(files: FileRow[], other: FileRow[]) {
    const st = classify(files, other, data!.variants);
    const rows = files
      .map((f) => ({ f, s: st.get(f.id)! }))
      .sort((x, y) => STATUS_ORDER.indexOf(x.s) - STATUS_ORDER.indexOf(y.s) || (x.f.path < y.f.path ? -1 : 1));
    const counts = new Map<FileStatus, number>();
    for (const r of rows) counts.set(r.s, (counts.get(r.s) ?? 0) + 1);
    return { rows, counts };
  }

  const a = $derived(data ? side(data.a_files, data.b_files) : null);
  const b = $derived(data ? side(data.b_files, data.a_files) : null);
</script>

{#snippet column(folder: FolderRef, keep: boolean, s: NonNullable<typeof a>, total: number, shown: number)}
  <div class="min-w-0 rounded-xl border bg-white dark:bg-zinc-900 {keep ? 'border-emerald-500 dark:border-emerald-700' : 'border-zinc-200 dark:border-zinc-800'}" data-testid={keep ? "keep-column" : "other-column"}>
    <div class="border-b border-zinc-200 p-4 dark:border-zinc-800">
      <div class="flex items-center gap-2">
        {#if keep}<span class="rounded bg-emerald-100 px-1.5 py-0.5 text-xs font-semibold text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300">SUGGESTED TO KEEP</span>{/if}
      </div>
      <div class="mt-1"><PathText path={folder.path} /></div>
      <div class="mt-1 text-xs text-zinc-500">{num(folder.file_count)} files · {bytes(folder.total_bytes)} · newest {date(folder.newest_mtime)}</div>
      <div class="mt-2 flex flex-wrap gap-1.5">
        {#each STATUS_ORDER as st (st)}
          {#if s.counts.get(st)}<Badge color={STATUS_COLOR[st]} label="{STATUS_LABEL[st]}: {s.counts.get(st)}" />{/if}
        {/each}
      </div>
    </div>
    <ul class="divide-y divide-zinc-100 dark:divide-zinc-800">
      {#each s.rows as r (r.f.id)}
        {#if !(hideIdentical && r.s === "identical")}
          <li class="flex items-start gap-3 px-4 py-2" data-status={r.s}>
            <div class="min-w-0 flex-1">
              <div class="truncate font-mono text-[13px] text-zinc-900 dark:text-zinc-100" title={r.f.path}>{splitPath(r.f.path).name}</div>
              {#if r.s === "truncated" && r.f.truncated_of_path}
                <div class="truncate text-xs text-zinc-500" title={r.f.truncated_of_path}>beginning of {splitPath(r.f.truncated_of_path).name}</div>
              {/if}
            </div>
            <Badge color={STATUS_COLOR[r.s]} label={STATUS_LABEL[r.s]} />
            <span class="w-20 shrink-0 text-right text-xs tabular-nums text-zinc-600 dark:text-zinc-400">{bytes(r.f.size)}</span>
          </li>
        {/if}
      {/each}
      {#if shown < total}<li class="px-4 py-2 text-xs text-zinc-500">Showing {num(shown)} of {num(total)} files.</li>{/if}
    </ul>
  </div>
{/snippet}

<section class="space-y-5">
  <a class="text-sm text-blue-700 hover:underline dark:text-blue-400" href={href("/folders")}>← All folder pairs</a>
  {#if missing}
    <p data-testid="not-found" class="text-zinc-600">Folder pair not found.</p>
  {:else if !data || !a || !b}
    <Loading {error} />
  {:else}
    {@const p = data.pair}
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div>
        <RelationLabel pair={p} />
        <h1 class="text-2xl font-semibold text-zinc-900 dark:text-zinc-50">Folder comparison</h1>
      </div>
      <Meter value={p.jaccard} />
    </div>
    <div class="rounded-xl border border-emerald-300 bg-emerald-50 p-4 text-sm text-emerald-950 dark:border-emerald-900 dark:bg-emerald-950/40 dark:text-emerald-100" data-testid="reason">
      <strong>Suggestion:</strong> {shortenRoots(p.reason, overview.roots)}
    </div>
    <div class="flex flex-wrap items-center gap-x-6 gap-y-2">
      <label class="flex items-center gap-2 text-sm text-zinc-700 dark:text-zinc-300">
        <input type="checkbox" bind:checked={hideIdentical} /> Hide files identical in both folders
      </label>
      <span class="text-sm text-zinc-600 dark:text-zinc-400">All folders sharing files with
        <a class="text-blue-700 hover:underline dark:text-blue-400" href={href(`/sets/${p.a.id}`)} data-testid="set-a">A</a> ·
        <a class="text-blue-700 hover:underline dark:text-blue-400" href={href(`/sets/${p.b.id}`)}>B</a></span>
    </div>
    <div class="grid gap-4 lg:grid-cols-2">
      {@render column(p.a, p.keep === "A", a, data.a_total, data.a_files.length)}
      {@render column(p.b, p.keep === "B", b, data.b_total, data.b_files.length)}
    </div>
  {/if}
</section>
