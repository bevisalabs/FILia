<script lang="ts">
  import { untrack } from "svelte";
  import { setApp } from "../lib/context";
  import { href, route } from "../lib/router.svelte";
  import type { DataSource } from "../lib/source";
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

  /** One result: of `filia serve`, or of an export. */
  let props: { source: DataSource; canCheck?: boolean } = $props();
  // fixed for the lifetime of this component
  const source = untrack(() => props.source);

  let overview = $state<OverviewData | null>(null);
  let error = $state<unknown>(null);
  const ctx = { source, overview: null as unknown as OverviewData };
  setApp(ctx);
  source.overview().then(
    (o) => { ctx.overview = o; overview = o; },
    (e) => { error = e; },
  );

  const nav = $derived([
    { key: "/", label: "Overview", href: href("/") },
    { key: "/groups", label: "Duplicates", href: href("/groups") },
    { key: "/sets", label: "Sets", href: href("/sets") },
    // only for a rescan (scan --update)
    ...(overview?.changes ? [{ key: "/changes", label: "Changes", href: href("/changes") }] : []),
    // only when the inspection add-on ran
    ...(overview?.inspection ? [{ key: "/findings", label: `Findings (${overview.inspection.total})`, href: href("/findings") }] : []),
    { key: "/issues", label: "Issues", href: href("/issues") },
    // `filia serve`: one file through every engine
    ...(props.canCheck ? [{ key: "/check", label: "Check a file", href: href("/check") }] : []),
  ]);
  // the former "Folders" pages live on in the sets
  const section = $derived(((s) => (s === "/folders" ? "/sets" : s))("/" + (route.path.split("/")[1] ?? "")));
  const detailId = $derived(Number(route.path.split("/")[2]));
  const mode = source.mode === "export" ? "Offline export · read-only" : "Local server · read-only";
</script>

<Header {nav} active={section} {mode} />

<main class="mx-auto max-w-7xl px-4 py-6">
  {#if !overview}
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
