<script lang="ts">
  import type { PairRow } from "../lib/types";
  let { pair }: { pair: PairRow } = $props();
  const text = $derived(
    pair.relation === "identical" ? "Identical folders"
    : pair.relation === "overlap" ? "Partial overlap"
    : "One contains the other",
  );
</script>

<span class="text-xs font-medium uppercase tracking-wide text-zinc-500">{text}</span>
