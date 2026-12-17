<script lang="ts">
  import { untrack } from "svelte";
  import { setApp } from "../lib/context";
  import { href, route } from "../lib/router.svelte";
  import { ApiError, type DataSource } from "../lib/source";
  import type { Overview as OverviewData } from "../lib/types";
  import Changes from "./Changes.svelte";
  import Findings from "./Findings.svelte";
  import FolderSet from "./FolderSet.svelte";
  import SetRoots from "./SetRoots.svelte";
  import GroupDetail from "./GroupDetail.svelte";
  import Groups from "./Groups.svelte";
  import Header from "./Header.svelte";
  import Issues from "./Issues.svelte";
  import Loading from "./Loading.svelte";
  import Overview from "./Overview.svelte";

  /** One result: of `filia serve`, of an export, or of a watch of the manager. */
  let props: { source: DataSource; watch?: string | null } = $props();
  // fixed for the lifetime of this component (the parent re-creates it per watch)
  const source = untrack(() => props.source);
  const watch = untrack(() => props.watch ?? null);

  let overview = $state<OverviewData | null>(null);
  let error = $state<unknown>(null);
  let noResult = $state(false);
  const ctx = { source, overview: null as unknown as OverviewData };
  setApp(ctx);
  source.overview().then(
    (o) => { ctx.overview = o; overview = o; },
    (e) => { if (watch && e instanceof ApiError && e.status === 404) noResult = true; else error = e; },
  );

  const nav = $derived([
    ...(watch ? [{ key: "/watches", label: "Watches", href: href("/", {}, null) }] : []),
    { key: "/", label: "Overview", href: href("/") },
    { key: "/groups", label: "Duplicates", href: href("/groups") },
    { key: "/sets", label: "Sets", href: href("/sets") },
    // only for a rescan (scan --update)
    ...(overview?.changes ? [{ key: "/changes", label: "Changes", href: href("/changes") }] : []),
    // only when the inspection add-on ran
    ...(overview?.inspection ? [{ key: "/findings", label: `Findings (${overview.inspection.total})`, href: href("/findings") }] : []),
    { key: "/issues", label: "Issues", href: href("/issues") },
  ]);
  // the former "Folders" pages live on in the sets
  const section = $derived(((s) => (s === "/folders" ? "/sets" : s))("/" + (route.path.split("/")[1] ?? "")));
  const detailId = $derived(Number(route.path.split("/")[2]));
  const mode = source.mode === "export" ? "Offline export · read-only" : watch ? "Manager · read-only" : "Local server · read-only";
</script>

<Header {nav} active={section} {mode} crumb={watch} crumbHref={watch ? href("/", {}, null) : null} />

<main class="mx-auto max-w-7xl px-4 py-6">
  {#if noResult}
    <div class="rounded-xl border border-zinc-200 bg-white p-6 text-sm dark:border-zinc-800 dark:bg-zinc-900" data-testid="no-result">
      <p class="font-medium">No result for <strong>{watch}</strong> yet.</p>
      <p class="mt-1 text-zinc-600 dark:text-zinc-400">The first scan is pending or running. <a class="text-blue-700 hover:underline dark:text-blue-400" href={href("/", {}, null)}>See its status</a>.</p>
    </div>
  {:else if !overview}
    <Loading {error} />
  {:else if section === "/groups" && detailId >= 0}
    <GroupDetail id={detailId} />
  {:else if section === "/groups"}
    <Groups />
  {:else if section === "/sets" && detailId >= 0}
    <FolderSet id={detailId} />
  {:else if section === "/sets"}
    <SetRoots />
  {:else if section === "/findings" && overview.inspection}
    <Findings />
  {:else if section === "/changes"}
    <Changes />
  {:else if section === "/issues"}
    <Issues />
  {:else}
    <Overview />
  {/if}
</main>
