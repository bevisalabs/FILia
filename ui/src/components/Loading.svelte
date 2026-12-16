<script lang="ts">
  let { error = null }: { error?: unknown } = $props();
</script>

{#if error}
  <div class="rounded-lg border border-red-300 bg-red-50 p-4 text-sm text-red-900 dark:border-red-900 dark:bg-red-950 dark:text-red-100" role="alert">
    <strong>Could not load data.</strong> {String(error instanceof Error ? error.message : error)}
  </div>
{:else}
  <div class="py-10 text-center text-sm text-zinc-500" aria-live="polite">Loading…</div>
{/if}
