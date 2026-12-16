<script lang="ts">
  let { options, value, onchange, label }: {
    options: { value: string; label: string }[];
    value: string;
    onchange: (v: string) => void;
    label: string;
  } = $props();
</script>

<div class="inline-flex rounded-lg border border-zinc-200 bg-zinc-100 p-0.5 dark:border-zinc-800 dark:bg-zinc-900" role="radiogroup" aria-label={label}>
  {#each options as o (o.value)}
    <button
      type="button"
      role="radio"
      aria-checked={value === o.value}
      class="rounded-md px-3 py-1 text-sm transition {value === o.value
        ? 'bg-white font-medium text-zinc-900 shadow-sm dark:bg-zinc-700 dark:text-white'
        : 'text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100'}"
      onclick={() => onchange(o.value)}>{o.label}</button>
  {/each}
</div>
