<script lang="ts">
  import { app } from "../lib/context";
  import { num } from "../lib/format";
  import type { Issues } from "../lib/types";
  import Loading from "./Loading.svelte";
  import PathText from "./PathText.svelte";

  const { source } = app();
  let data = $state<Issues | null>(null);
  let error = $state<unknown>(null);
  source.issues().then((d) => (data = d), (e) => (error = e));
</script>

<section class="space-y-6">
  <h1 class="text-2xl font-semibold text-zinc-900 dark:text-zinc-50">Issues</h1>
  {#if !data}
    <Loading {error} />
  {:else}
    <div>
      <h2 class="mb-2 flex items-center gap-2 text-sm font-semibold uppercase tracking-wide text-zinc-500">
        <span aria-hidden="true" style:color="var(--critical)">⚠</span> Read errors ({num(data.errors_total)})
      </h2>
      {#if data.errors.length}
        <ul class="divide-y divide-zinc-100 rounded-xl border border-zinc-200 bg-white dark:divide-zinc-800 dark:border-zinc-800 dark:bg-zinc-900">
          {#each data.errors as e, i (i)}
            <li class="px-4 py-2"><PathText path={e.path} /><div class="text-xs text-zinc-600 dark:text-zinc-400">{e.message}</div></li>
          {/each}
        </ul>
      {:else}<p class="text-sm text-zinc-500">No files could not be read.</p>{/if}
    </div>
    <div>
      <h2 class="mb-2 text-sm font-semibold uppercase tracking-wide text-zinc-500">Empty files ({num(data.empty_total)})</h2>
      <p class="mb-2 text-sm text-zinc-500">Empty files are all identical by definition and are not reported as duplicates.</p>
      {#if data.empty_files.length}
        <ul class="divide-y divide-zinc-100 rounded-xl border border-zinc-200 bg-white dark:divide-zinc-800 dark:border-zinc-800 dark:bg-zinc-900">
          {#each data.empty_files as p, i (i)}<li class="px-4 py-1.5"><PathText path={p} strong={false} /></li>{/each}
        </ul>
      {/if}
      {#if data.empty_total > data.empty_files.length}<p class="mt-2 text-xs text-zinc-500">Showing {num(data.empty_files.length)} of {num(data.empty_total)}.</p>{/if}
    </div>
  {/if}
</section>
