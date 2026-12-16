<script lang="ts">
  import { untrack } from "svelte";
  import { route } from "./lib/router.svelte";
  import { ApiSource, managerStatus, type DataSource } from "./lib/source";
  import type { ManagerStatus } from "./lib/types";
  import Loading from "./components/Loading.svelte";
  import Report from "./components/Report.svelte";
  import Watches from "./components/Watches.svelte";

  let props: { source: DataSource } = $props();
  // the data source never changes during the page's lifetime
  const source = untrack(() => props.source);

  // served by `filia manager`? Then there are several watches to choose from.
  let manager = $state<ManagerStatus | null | undefined>(source.mode === "server" ? undefined : null);
  let error = $state<unknown>(null);
  if (source.mode === "server") managerStatus().then((s) => (manager = s), (e) => (error = e));
</script>

<div class="min-h-screen bg-zinc-50 text-zinc-900 dark:bg-zinc-950 dark:text-zinc-100">
  {#if manager === undefined}
    <main class="mx-auto max-w-7xl px-4 py-6"><Loading {error} /></main>
  {:else if manager === null}
    <Report {source} />
  {:else if route.watch === null}
    <Watches initial={manager} />
  {:else}
    {#key route.watch}
      <Report source={new ApiSource(route.watch)} watch={route.watch} />
    {/key}
  {/if}
</div>
