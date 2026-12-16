<script lang="ts">
  import { app } from "../lib/context";
  import { bytes, num } from "../lib/format";
  import { href, navigate, route } from "../lib/router.svelte";
  import type { GroupRow } from "../lib/types";
  import KindBadge from "./KindBadge.svelte";
  import Loading from "./Loading.svelte";
  import PathText from "./PathText.svelte";
  import SearchBox from "./SearchBox.svelte";
  import Segmented from "./Segmented.svelte";
  import SortSelect from "./SortSelect.svelte";
  import Dot from "./Dot.svelte";

  const { source } = app();
  const PAGE = 100;

  const kind = $derived(route.params.get("kind") ?? "");
  const q = $derived(route.params.get("q") ?? "");
  const sort = $derived(route.params.get("sort") ?? "reclaimable");

  let items = $state<GroupRow[]>([]);
  let total = $state(0);
  let busy = $state(false);
  let error = $state<unknown>(null);
  let gen = 0;

  function set(k: string, v: string) {
    navigate("/groups", { kind, q, sort, [k]: v }, true);
  }

  async function load(reset: boolean) {
    const my = reset ? ++gen : gen;
    busy = true;
    try {
      const page = await source.groups({ kind, q, sort, offset: reset ? 0 : items.length, limit: PAGE });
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
    void kind; void q; void sort;
    load(true);
  });

  // infinite scroll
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
  <h1 class="text-2xl font-semibold text-zinc-900 dark:text-zinc-50">Duplicate files</h1>
  <div class="flex flex-wrap items-center gap-3">
    <Segmented
      label="Match kind"
      value={kind}
      onchange={(v) => set("kind", v)}
      options={[
        { value: "", label: "All" },
        { value: "full", label: "Identical" },
        { value: "partial", label: "Partial" },
        { value: "truncated", label: "Truncated" },
        { value: "hardlink", label: "Hardlinks" },
      ]}
    />
    <SearchBox value={q} onchange={(v) => set("q", v)} placeholder="Filter by path…" />
    <SortSelect
      value={sort}
      onchange={(v) => set("sort", v)}
      options={[
        { value: "reclaimable", label: "Reclaimable space" },
        { value: "size", label: "File size" },
        { value: "members", label: "Number of copies" },
        { value: "path", label: "Path" },
      ]}
    />
    <span class="ml-auto text-sm tabular-nums text-zinc-500" data-testid="group-total">{num(total)} groups</span>
  </div>

  {#if error}
    <Loading {error} />
  {:else}
    <div class="overflow-x-auto rounded-xl border border-zinc-200 bg-white dark:border-zinc-800 dark:bg-zinc-900">
      <table class="w-full table-fixed text-sm">
        <thead class="border-b border-zinc-200 text-left text-xs uppercase tracking-wide text-zinc-500 dark:border-zinc-800">
          <tr>
            <th class="w-32 px-4 py-2 font-medium">Kind</th>
            <th class="px-4 py-2 font-medium">File</th>
            <th class="w-24 px-4 py-2 text-right font-medium">Copies</th>
            <th class="w-28 px-4 py-2 text-right font-medium">Size</th>
            <th class="w-32 px-4 py-2 text-right font-medium">Reclaimable</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-zinc-100 dark:divide-zinc-800">
          {#each items as g (g.id)}
            <tr class="cursor-pointer hover:bg-zinc-50 dark:hover:bg-zinc-800/60" onclick={() => navigate(`/groups/${g.id}`)}>
              <td class="px-4 py-2"><KindBadge kind={g.kind} /></td>
              <td class="max-w-0 px-4 py-2">
                <a class="block truncate" href={href(`/groups/${g.id}`)}><PathText path={g.first_path} /></a>
                {#if g.truncated_count > 0}
                  <span class="mt-0.5 inline-flex items-center gap-1.5 text-xs text-zinc-600 dark:text-zinc-400"><Dot color="var(--cat-2)" />{g.truncated_count} truncated {g.truncated_count === 1 ? "copy" : "copies"}</span>
                {/if}
              </td>
              <td class="px-4 py-2 text-right tabular-nums">{g.member_count}</td>
              <td class="whitespace-nowrap px-4 py-2 text-right tabular-nums">{bytes(g.size)}</td>
              <td class="whitespace-nowrap px-4 py-2 text-right tabular-nums">{g.reclaimable_bytes ? bytes(g.reclaimable_bytes) : "–"}</td>
            </tr>
          {:else}
            {#if !busy}<tr><td colspan="5" class="px-4 py-10 text-center text-zinc-500">No groups match.</td></tr>{/if}
          {/each}
        </tbody>
      </table>
    </div>
    <div bind:this={sentinel}></div>
    {#if busy}<Loading />{:else if items.length < total}
      <div class="text-center"><button class="rounded-lg border border-zinc-300 px-4 py-1.5 text-sm dark:border-zinc-700" onclick={() => load(false)}>Load more</button></div>
    {/if}
  {/if}
</section>
