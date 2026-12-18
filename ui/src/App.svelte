<script lang="ts">
  import { untrack } from "svelte";
  import { route } from "./lib/router.svelte";
  import { checkInfo, liveStatus, type DataSource } from "./lib/source";
  import type { CheckInfo, LiveStatus } from "./lib/types";
  import CheckPage from "./components/CheckPage.svelte";
  import LiveScan from "./components/LiveScan.svelte";
  import Loading from "./components/Loading.svelte";
  import Report from "./components/Report.svelte";

  let props: { source: DataSource } = $props();
  // the data source never changes during the page's lifetime
  const source = untrack(() => props.source);

  // `filia scan --serve`: the running scan first, then its result
  let live = $state<LiveStatus | null | undefined>(source.mode === "server" ? undefined : null);
  // the single-file check of the server (null: none, or an export)
  let checks = $state<CheckInfo | null | undefined>(source.mode === "server" ? undefined : null);
  let error = $state<unknown>(null);
  if (source.mode === "server") {
    liveStatus().then((s) => { live = s; }, (e) => { error = e; });
    checkInfo().then((c) => { checks = c; }, () => { checks = null; });
  }
  const onCheck = $derived(route.path === "/check" || route.path.startsWith("/check/"));
</script>

<div class="neon-bg min-h-screen text-zinc-900 dark:text-zinc-100">
  {#if live === undefined || checks === undefined}
    <main class="mx-auto max-w-7xl px-4 py-6"><Loading {error} /></main>
  {:else if checks && (onCheck || !checks.main)}
    <CheckPage info={checks} />
  {:else if live && live.state !== "done"}
    <LiveScan initial={live} ondone={() => { live = null; }} />
  {:else}
    <Report {source} canCheck={!!checks?.upload} />
  {/if}
</div>
