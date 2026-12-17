<script lang="ts">
  import { untrack } from "svelte";
  import { liveStatus, type DataSource } from "./lib/source";
  import type { LiveStatus } from "./lib/types";
  import LiveScan from "./components/LiveScan.svelte";
  import Loading from "./components/Loading.svelte";
  import Report from "./components/Report.svelte";

  let props: { source: DataSource } = $props();
  // the data source never changes during the page's lifetime
  const source = untrack(() => props.source);

  // `filia scan --serve`: the running scan first, then its result
  let live = $state<LiveStatus | null | undefined>(source.mode === "server" ? undefined : null);
  let error = $state<unknown>(null);
  if (source.mode === "server") liveStatus().then((s) => { live = s; }, (e) => { error = e; });
</script>

<div class="neon-bg min-h-screen text-zinc-900 dark:text-zinc-100">
  {#if live === undefined}
    <main class="mx-auto max-w-7xl px-4 py-6"><Loading {error} /></main>
  {:else if live && live.state !== "done"}
    <LiveScan initial={live} ondone={() => { live = null; }} />
  {:else}
    <Report {source} />
  {/if}
</div>
