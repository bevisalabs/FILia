<script lang="ts">
  import { app } from "../lib/context";
  import { bytes, num, relative } from "../lib/format";
  import { href, navigate, route } from "../lib/router.svelte";
  import type { SetRoot } from "../lib/types";
  import Loading from "./Loading.svelte";
  import SearchBox from "./SearchBox.svelte";

  /** Folders that share files with others: each opens its folder set. */
  const { source, overview } = app();
  const q = $derived(route.params.get("q") ?? "");
  let items = $state<SetRoot[]>([]);
  let total = $state(0);
  let busy = $state(false);
  let error = $state<unknown>(null);
  let gen = 0;

  async function load(reset: boolean) {
    const my = reset ? ++gen : gen;
    busy = true;
    try {
      const p = await source.setRoots({ q, offset: reset ? 0 : items.length, limit: 100 });
      if (my !== gen) return;
      items = reset ? p.items : [...items, ...p.items];
      total = p.total;
      error = null;
    } catch (e) { if (my === gen) error = e; } finally { if (my === gen) busy = false; }
  }
  $effect(() => { void q; load(true); });
</script>

<section class="space-y-4">
  <div>
    <h1 class="text-2xl font-semibold text-zinc-900 dark:text-zinc-50">Folder sets</h1>
    <p class="mt-1 text-sm text-zinc-600 dark:text-zinc-400">
      A folder and every folder that shares files with it, as tile maps side by side. Folders with the most partners first.
    </p>
  </div>
  <div class="flex flex-wrap items-center gap-3">
    <SearchBox value={q} onchange={(v) => navigate("/sets", { q: v }, true)} placeholder="Filter by folder…" />
    <span class="ml-auto text-sm tabular-nums text-zinc-500" data-testid="set-total">{num(total)} folders</span>
  </div>
  {#if error}
    <Loading {error} />
  {:else}
    <ul class="divide-y divide-zinc-200 rounded-xl border border-zinc-200 bg-white dark:divide-zinc-800 dark:border-zinc-800 dark:bg-zinc-900">
      {#each items as r (r.folder.id)}
        <li>
          <a class="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-2.5 hover:bg-zinc-50 dark:hover:bg-zinc-800/60" href={href(`/sets/${r.folder.id}`)} data-testid="set-root">
            <span class="min-w-0 flex-1 truncate font-mono text-sm">{relative(r.folder.path, overview.roots)}</span>
            <span class="text-sm tabular-nums text-zinc-600 dark:text-zinc-300">{num(r.partners)} {r.partners === 1 ? "folder" : "folders"} share files</span>
            <span class="w-40 text-right text-sm tabular-nums text-zinc-500">{num(r.folder.file_count)} files · {bytes(r.folder.total_bytes)}</span>
          </a>
        </li>
      {:else}
        {#if !busy}<li class="px-4 py-10 text-center text-sm text-zinc-500">No folders share files.</li>{/if}
      {/each}
    </ul>
    {#if busy}<Loading />{:else if items.length < total}
      <div class="text-center"><button class="rounded-lg border border-zinc-300 px-4 py-1.5 text-sm dark:border-zinc-700" onclick={() => load(false)}>Load more</button></div>
    {/if}
  {/if}
</section>
