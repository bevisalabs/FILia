<script lang="ts">
  let { color }: { color: string | null } = $props();
</script>

<span
  class="dot inline-block size-2.5 shrink-0 rounded-full {color ? '' : 'border border-zinc-400 dark:border-zinc-500'}"
  style:background-color={color ?? "transparent"}
  aria-hidden="true"
></span>
