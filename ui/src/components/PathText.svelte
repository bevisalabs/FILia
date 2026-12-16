<script lang="ts">
  import { app } from "../lib/context";
  import { relative, splitPath } from "../lib/format";
  let { path, strong = true }: { path: string; strong?: boolean } = $props();
  const { overview } = app();
  const parts = $derived(splitPath(relative(path, overview.roots)));
</script>

<span class="min-w-0 break-all font-mono text-[13px]" title={path}>
  <span class="text-zinc-500 dark:text-zinc-400">{parts.dir}</span><span
    class={strong ? "font-semibold text-zinc-900 dark:text-zinc-50" : "text-zinc-800 dark:text-zinc-200"}>{parts.name}</span>
</span>
