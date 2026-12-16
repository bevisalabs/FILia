<script lang="ts">
  import { app } from "../lib/context";
  import { bytes, dateNs, num } from "../lib/format";
  import { navigate, route } from "../lib/router.svelte";
  import type { ChangeKind, ChangeRow } from "../lib/types";
  import Loading from "./Loading.svelte";
  import PathText from "./PathText.svelte";
  import SearchBox from "./SearchBox.svelte";
  import Segmented from "./Segmented.svelte";

  const { source, overview } = app();
  const summary = overview.changes;
  const PAGE = 100;

  const kind = $derived(route.params.get("kind") ?? "");
  const q = $derived(route.params.get("q") ?? "");

  let items = $state<ChangeRow[]>([]);
  let total = $state(0);
  let busy = $state(false);
  let error = $state<unknown>(null);
  let gen = 0;

  const LABEL: Record<ChangeKind, string> = { new: "New", modified: "Modified", moved: "Moved", removed: "Removed" };
  const HOW: Record<string, string> = {
    same_volume: "same file on disk (renamed or moved), nothing read",
    content: "same size, date and first bytes as the removed file",
  };

  function set(k: string, v: string) {
    navigate("/changes", { kind, q, [k]: v }, true);
  }

  async function load(reset: boolean) {
    const my = reset ? ++gen : gen;
    busy = true;
    try {
      const page = await source.changes({ kind, q, offset: reset ? 0 : items.length, limit: PAGE });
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
    void kind; void q;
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
  <div>
    <h1 class="text-2xl font-semibold text-zinc-900 dark:text-zinc-50">Changes since the previous scan</h1>
    {#if summary}
      <p class="mt-1 text-sm text-zinc-600 dark:text-zinc-400">
        Previous scan started {dateNs(summary.previous_started_ns)} ·
        {num(summary.unchanged)} unchanged{#if summary.dropped} · {num(summary.dropped)} no longer in the scanned folders (excluded or outside){/if}
      </p>
      {#if summary.fallback}
        <p class="mt-2 text-sm text-zinc-700 dark:text-zinc-300" data-testid="fallback">
          Results were not reused: {summary.fallback}. Every file was read again.
        </p>
      {/if}
    {:else}
      <p class="mt-1 text-sm text-zinc-600 dark:text-zinc-400">This report is not a rescan. Run <code class="font-mono">filia scan --update previous.filia</code> to see changes.</p>
    {/if}
  </div>

  <div class="flex flex-wrap items-center gap-3">
    <Segmented
      label="Change"
      value={kind}
      onchange={(v) => set("kind", v)}
      options={[
        { value: "", label: "All" },
        { value: "new", label: "New" },
        { value: "modified", label: "Modified" },
        { value: "moved", label: "Moved" },
        { value: "removed", label: "Removed" },
      ]}
    />
    <SearchBox value={q} onchange={(v) => set("q", v)} placeholder="Filter by path…" />
    <span class="ml-auto text-sm tabular-nums text-zinc-500" data-testid="change-total">{num(total)} changes</span>
  </div>

  {#if error}
    <Loading {error} />
  {:else}
    <div class="overflow-x-auto rounded-xl border border-zinc-200 bg-white dark:border-zinc-800 dark:bg-zinc-900">
      <table class="w-full table-fixed text-sm">
        <thead class="border-b border-zinc-200 text-left text-xs uppercase tracking-wide text-zinc-500 dark:border-zinc-800">
          <tr>
            <th class="w-32 px-4 py-2 font-medium">Change</th>
            <th class="px-4 py-2 font-medium">File</th>
            <th class="w-28 px-4 py-2 text-right font-medium">Size</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-zinc-100 dark:divide-zinc-800">
          {#each items as c, i (i)}
            <tr data-testid="change" data-kind={c.kind}>
              <td class="px-4 py-2 align-top">
                <span class="whitespace-nowrap rounded-full border border-zinc-200 px-2 py-0.5 text-xs font-medium text-zinc-700 dark:border-zinc-700 dark:text-zinc-200">{LABEL[c.kind]}</span>
              </td>
              <td class="max-w-0 px-4 py-2">
                <div class="truncate"><PathText path={c.path} /></div>
                {#if c.from}
                  <div class="truncate text-xs text-zinc-600 dark:text-zinc-400" title={c.how ? HOW[c.how] : undefined}>
                    from <PathText path={c.from} strong={false} />
                  </div>
                {/if}
              </td>
              <td class="whitespace-nowrap px-4 py-2 text-right align-top tabular-nums">{bytes(c.size)}</td>
            </tr>
          {:else}
            {#if !busy}<tr><td colspan="3" class="px-4 py-10 text-center text-zinc-500">No changes.</td></tr>{/if}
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
