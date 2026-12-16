<script lang="ts">
  let { options, value, onchange }: { options: { value: string; label: string }[]; value: string; onchange: (v: string) => void } = $props();
</script>

<label class="flex items-center gap-2 text-sm text-zinc-600 dark:text-zinc-400">
  Sort
  <select
    class="rounded-lg border border-zinc-200 bg-white px-2 py-1.5 text-sm text-zinc-900 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-100"
    {value}
    onchange={(e) => onchange((e.currentTarget as HTMLSelectElement).value)}
  >
    {#each options as o (o.value)}<option value={o.value}>{o.label}</option>{/each}
  </select>
</label>
