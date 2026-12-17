<script lang="ts">
  let { label, value, hint = undefined, href = undefined }: { label: string; value: string; hint?: string; href?: string } = $props();
</script>

<svelte:element
  this={href ? "a" : "div"}
  {href}
  class="block rounded-xl border border-zinc-200 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900 {href ? 'transition hover:border-[var(--n-accent)] hover:shadow-[var(--glow)]' : ''}"
>
  <div class="text-xs font-medium uppercase tracking-wide text-zinc-500 dark:text-zinc-400">{label}</div>
  <div class="mt-1 font-mono text-2xl font-semibold tabular-nums text-zinc-900 dark:text-zinc-50">{value}</div>
  {#if hint}<div class="mt-1 text-xs text-zinc-500 dark:text-zinc-400">{hint}</div>{/if}
</svelte:element>
