<script lang="ts">
  import { untrack } from "svelte";
  import { setApp } from "./lib/context";
  import { href, route } from "./lib/router.svelte";
  import type { DataSource } from "./lib/source";
  import type { Overview as OverviewData } from "./lib/types";
  import GroupDetail from "./components/GroupDetail.svelte";
  import Groups from "./components/Groups.svelte";
  import Changes from "./components/Changes.svelte";
  import Issues from "./components/Issues.svelte";
  import Loading from "./components/Loading.svelte";
  import Overview from "./components/Overview.svelte";
  import PairDetail from "./components/PairDetail.svelte";
  import Pairs from "./components/Pairs.svelte";

  let props: { source: DataSource } = $props();
  // the data source never changes during the page's lifetime
  const source = untrack(() => props.source);
  let overview = $state<OverviewData | null>(null);
  let error = $state<unknown>(null);
  const ctx = { source, overview: null as unknown as OverviewData };
  setApp(ctx);
  source.overview().then((o) => { ctx.overview = o; overview = o; }, (e) => (error = e));

  const nav = $derived([
    { path: "/", label: "Overview" },
    { path: "/groups", label: "Duplicates" },
    { path: "/folders", label: "Folders" },
    // only for a rescan (scan --update)
    ...(overview?.changes ? [{ path: "/changes", label: "Changes" }] : []),
    { path: "/issues", label: "Issues" },
  ]);
  const section = $derived("/" + (route.path.split("/")[1] ?? ""));
  const detailId = $derived(Number(route.path.split("/")[2]));

  let theme = $state(document.documentElement.dataset.theme ?? "");
  function toggleTheme() {
    const dark = theme ? theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
    theme = dark ? "light" : "dark";
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem("filia-theme", theme); } catch { /* file:// may deny storage */ }
  }
</script>

<div class="min-h-screen bg-zinc-50 text-zinc-900 dark:bg-zinc-950 dark:text-zinc-100">
  <header class="sticky top-0 z-10 border-b border-zinc-200 bg-white/90 backdrop-blur dark:border-zinc-800 dark:bg-zinc-900/90">
    <div class="mx-auto flex max-w-7xl items-center gap-6 px-4 py-3">
      <a href="#/" class="text-lg font-bold tracking-tight">FILia</a>
      <nav class="flex gap-1" aria-label="Main">
        {#each nav as n (n.path)}
          <a
            href={href(n.path)}
            aria-current={section === n.path ? "page" : undefined}
            class="rounded-md px-3 py-1.5 text-sm {section === n.path
              ? 'bg-zinc-100 font-medium text-zinc-900 dark:bg-zinc-800 dark:text-white'
              : 'text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-white'}">{n.label}</a>
        {/each}
      </nav>
      <div class="ml-auto flex items-center gap-3">
        <span class="hidden rounded-full border border-zinc-200 px-2 py-0.5 text-xs text-zinc-500 sm:inline dark:border-zinc-700" data-testid="mode">
          {source.mode === "export" ? "Offline export · read-only" : "Local server · read-only"}
        </span>
        <button class="rounded-md p-1.5 text-zinc-600 hover:bg-zinc-100 dark:text-zinc-300 dark:hover:bg-zinc-800" onclick={toggleTheme} aria-label="Toggle dark mode" title="Toggle dark mode">
          <svg class="size-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z" /></svg>
        </button>
      </div>
    </div>
  </header>

  <main class="mx-auto max-w-7xl px-4 py-6">
    {#if !overview}
      <Loading {error} />
    {:else if section === "/groups" && detailId >= 0}
      <GroupDetail id={detailId} />
    {:else if section === "/groups"}
      <Groups />
    {:else if section === "/folders" && detailId >= 0}
      <PairDetail id={detailId} />
    {:else if section === "/folders"}
      <Pairs />
    {:else if section === "/changes"}
      <Changes />
    {:else if section === "/issues"}
      <Issues />
    {:else}
      <Overview />
    {/if}
  </main>
</div>
