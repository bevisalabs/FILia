<script lang="ts">
  import { pct } from "../lib/format";
  let { value, label = "Similarity" }: { value: number; label?: string } = $props();
</script>

<div class="flex items-center gap-2" title="{label}: {pct(value)}">
  <div
    class="h-1.5 w-24 overflow-hidden rounded-full"
    style:background-color="var(--meter-track)"
    role="meter"
    aria-label={label}
    aria-valuemin={0}
    aria-valuemax={100}
    aria-valuenow={Math.round(value * 100)}
  >
    <div class="h-full rounded-full" style:width="{Math.max(value * 100, 2)}%" style:background-color="var(--cat-1)"></div>
  </div>
  <span class="w-10 text-right text-xs tabular-nums text-zinc-600 dark:text-zinc-300">{pct(value)}</span>
</div>
