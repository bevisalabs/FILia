<script lang="ts">
  import Dot from "./Dot.svelte";
  let { color = null, label, title = undefined }: { color?: string | null; label: string; title?: string } = $props();
</script>

<span
  class="inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border border-zinc-200 bg-white px-2 py-0.5 text-xs font-medium text-zinc-700 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-200"
  {title}
>
  <Dot {color} />{label}
</span>
