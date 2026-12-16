<script lang="ts">
  let { value, onchange, placeholder }: { value: string; onchange: (v: string) => void; placeholder: string } = $props();
  let text = $state("");
  let timer: ReturnType<typeof setTimeout> | undefined;
  $effect(() => { text = value; });
  function input(e: Event) {
    text = (e.currentTarget as HTMLInputElement).value;
    clearTimeout(timer);
    timer = setTimeout(() => onchange(text), 250);
  }
</script>

<input
  type="search"
  class="w-72 max-w-full rounded-lg border border-zinc-200 bg-white px-3 py-1.5 text-sm text-zinc-900 placeholder:text-zinc-400 focus:border-zinc-400 focus:outline-none dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-100"
  {placeholder}
  aria-label={placeholder}
  value={text}
  oninput={input}
/>
