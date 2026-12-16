<script lang="ts">
  import { app } from "../lib/context";
  import { num, shortenRoots } from "../lib/format";
  import { href, navigate, route } from "../lib/router.svelte";
  import type { PairRow } from "../lib/types";
  import Loading from "./Loading.svelte";
  import Meter from "./Meter.svelte";
  import PathText from "./PathText.svelte";
  import RelationLabel from "./RelationLabel.svelte";
  import SearchBox from "./SearchBox.svelte";
  import Segmented from "./Segmented.svelte";
  import SortSelect from "./SortSelect.svelte";

  const { source, overview } = app();
  const PAGE = 50;
  const relation = $derived(route.params.get("relation") ?? "");
  const q = $derived(route.params.get("q") ?? "");
  const sort = $derived(route.params.get("sort") ?? "common");

  let items = $state<PairRow[]>([]);
  let total = $state(0);
  let busy = $state(false);
  let error = $state<unknown>(null);
  let gen = 0;

  function set(k: string, v: string) {
    navigate("/folders", { relation, q, sort, [k]: v }, true);
  }

  async function load(reset: boolean) {
    const my = reset ? ++gen : gen;
    busy = true;
    try {
      const page = await source.pairs({ relation, q, sort, offset: reset ? 0 : items.length, limit: PAGE });
      if (my !== gen) return;
      items = reset ? page.items : [...items, ...page.items];
      total = page.total;
      error = null;
    } catch (e) {
      if (my === gen) error = e;
    } finally {
      if (my === gen) busy = false;
    }
  }

  $effect(() => {
    void relation; void q; void sort;
    load(true);
  });

  let sentinel = $state<HTMLElement>();
  $effect(() => {
    if (!sentinel) return;
    const io = new IntersectionObserver((es) => {
      if (es.some((e) => e.isIntersecting) && !busy && items.length < total) load(false);
    }, { rootMargin: "400px" });
    io.observe(sentinel);
    return () => io.disconnect();
  });
</script>

<section class="space-y-4">
  <h1 class="text-2xl font-semibold text-zinc-900 dark:text-zinc-50">Folders with shared files</h1>
  <div class="flex flex-wrap items-center gap-3">
    <Segmented
      label="Relation"
      value={relation}
      onchange={(v) => set("relation", v)}
      options={[
        { value: "", label: "All" },
        { value: "identical", label: "Identical" },
        { value: "contains", label: "Contains" },
        { value: "overlap", label: "Overlap" },
      ]}
    />
    <SearchBox value={q} onchange={(v) => set("q", v)} placeholder="Filter by folder…" />
    <SortSelect
      value={sort}
      onchange={(v) => set("sort", v)}
      options={[
        { value: "common", label: "Files in common" },
        { value: "similarity", label: "Similarity" },
        { value: "unique", label: "Differences" },
        { value: "path", label: "Path" },
      ]}
    />
    <span class="ml-auto text-sm tabular-nums text-zinc-500" data-testid="pair-total">{num(total)} pairs</span>
  </div>

  {#if error}
    <Loading {error} />
  {:else}
    <ul class="space-y-2">
      {#each items as p (p.id)}
        {@const keepA = p.keep === "A"}
        <li>
          <a class="block rounded-xl border border-zinc-200 bg-white p-4 transition hover:border-zinc-400 dark:border-zinc-800 dark:bg-zinc-900 dark:hover:border-zinc-600" href={href(`/folders/${p.id}`)} data-testid="pair">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <RelationLabel pair={p} />
              <Meter value={p.jaccard} />
            </div>
            <div class="mt-2 grid gap-1 text-sm">
              <div class="flex items-center gap-2">
                <span class="w-12 shrink-0 text-xs font-semibold {keepA ? 'text-emerald-700 dark:text-emerald-400' : 'text-zinc-400'}">{keepA ? "KEEP" : ""}</span>
                <PathText path={p.a.path} />
              </div>
              <div class="flex items-center gap-2">
                <span class="w-12 shrink-0 text-xs font-semibold {!keepA ? 'text-emerald-700 dark:text-emerald-400' : 'text-zinc-400'}">{!keepA ? "KEEP" : ""}</span>
                <PathText path={p.b.path} />
              </div>
            </div>
            <div class="mt-2 flex flex-wrap gap-x-4 text-xs text-zinc-600 dark:text-zinc-400">
              <span>{num(p.common)} in common</span>
              <span>{num(p.only_a)} only in first</span>
              <span>{num(p.only_b)} only in second</span>
              {#if p.a_more_complete + p.b_more_complete > 0}<span>{num(p.a_more_complete + p.b_more_complete)} truncated</span>{/if}
            </div>
            <p class="mt-2 text-sm text-zinc-800 dark:text-zinc-200">{shortenRoots(p.reason, overview.roots)}</p>
          </a>
        </li>
      {:else}
        {#if !busy}<li class="py-10 text-center text-sm text-zinc-500">No folder pairs match.</li>{/if}
      {/each}
    </ul>
    <div bind:this={sentinel}></div>
    {#if busy}<Loading />{:else if items.length < total}
      <div class="text-center"><button class="rounded-lg border border-zinc-300 px-4 py-1.5 text-sm dark:border-zinc-700" onclick={() => load(false)}>Load more</button></div>
    {/if}
  {/if}
</section>
