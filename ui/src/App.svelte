<script lang="ts">
  import { untrack } from "svelte";
  import type { DataSource } from "./lib/source";
  import Report from "./components/Report.svelte";

  let props: { source: DataSource } = $props();
  // the data source never changes during the page's lifetime
  const source = untrack(() => props.source);
</script>

<div class="neon-bg min-h-screen text-zinc-900 dark:text-zinc-100">
  <Report {source} />
</div>
