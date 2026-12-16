<script lang="ts">
  import { app } from "../lib/context";
  import { bytes, date, num } from "../lib/format";
  import { href } from "../lib/router.svelte";
  import type { GroupDetail } from "../lib/types";
  import Badge from "./Badge.svelte";
  import KindBadge from "./KindBadge.svelte";
  import Loading from "./Loading.svelte";
  import PathText from "./PathText.svelte";

  let { id }: { id: number } = $props();
  const { source } = app();
  let data = $state<GroupDetail | null>(null);
  let error = $state<unknown>(null);
  let missing = $state(false);

  $effect(() => {
    const want = id;
    data = null; missing = false; error = null;
    source.group(want).then((d) => { if (want === id) { data = d; missing = d === null; } }, (e) => (error = e));
  });

  const byId = $derived(new Map((data?.members ?? []).map((m) => [m.id, m])));
</script>

<section class="space-y-5">
  <a class="text-sm text-blue-700 hover:underline dark:text-blue-400" href={href("/groups")}>← All duplicates</a>
  {#if missing}
    <p data-testid="not-found" class="text-zinc-600">Group not found.</p>
  {:else if !data}
    <Loading {error} />
  {:else}
    {@const g = data.group}
    <div class="flex flex-wrap items-center gap-3">
      <h1 class="text-2xl font-semibold text-zinc-900 dark:text-zinc-50">{g.kind === "partial" ? "Partial match" : g.kind === "full" ? "Identical files" : "Hardlinks"}</h1>
      <KindBadge kind={g.kind} />
    </div>
    <p class="text-sm text-zinc-600 dark:text-zinc-400">
      {#if g.kind === "full"}
        {g.member_count} files with identical content ({bytes(g.size)} each). Keeping one copy frees <strong class="text-zinc-900 dark:text-zinc-100">{bytes(g.reclaimable_bytes)}</strong>.
      {:else if g.kind === "partial"}
        {g.member_count} files share their first bytes but differ afterwards. A full comparison shows which versions are <em>truncated copies</em> (an exact beginning of a longer version) and which <em>diverge</em>.
      {:else}
        {g.member_count} names for the same stored file ({bytes(g.size)}). Removing a name frees nothing.
      {/if}
    </p>

    {#if g.kind === "partial"}
      <ol class="space-y-3">
        {#each data.variants as v (v.idx)}
          <li class="rounded-xl border border-zinc-200 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900" data-testid="variant">
            <div class="flex flex-wrap items-center gap-2">
              <span class="text-sm font-semibold text-zinc-900 dark:text-zinc-50">Version {v.idx + 1}</span>
              <span class="text-sm tabular-nums text-zinc-600 dark:text-zinc-300">{bytes(v.size)} ({num(v.size)} bytes)</span>
              {#if v.prefix_of.length}
                <Badge color="var(--cat-2)" label="Truncated copy of version {v.prefix_of.map((l) => l + 1).join(', ')}" />
              {:else if data.variants.some((o) => o.prefix_of.includes(v.idx))}
                <Badge color="var(--cat-3)" label="Complete version" />
              {:else}
                <Badge color="var(--cat-4)" label="Diverged" title="Shares the first bytes, but is not a beginning of any other version" />
              {/if}
              <code class="ml-auto font-mono text-xs text-zinc-500">md5 {v.full_md5}</code>
            </div>
            <ul class="mt-2 space-y-1">
              {#each v.files as fid (fid)}
                {@const f = byId.get(fid)}
                {#if f}<li><PathText path={f.path} /> <span class="text-xs text-zinc-500">· {date(f.mtime)}</span></li>{/if}
              {/each}
            </ul>
          </li>
        {/each}
      </ol>
    {:else}
      <ul class="divide-y divide-zinc-100 rounded-xl border border-zinc-200 bg-white dark:divide-zinc-800 dark:border-zinc-800 dark:bg-zinc-900">
        {#each data.members as m (m.id)}
          <li class="flex flex-wrap items-center gap-3 px-4 py-2.5">
            <span class="min-w-0 flex-1"><PathText path={m.path} /></span>
            {#if m.hardlink_of !== null}<Badge label="Hardlink" />{/if}
            <span class="text-xs text-zinc-500">{date(m.mtime)}</span>
          </li>
        {/each}
      </ul>
      {#if data.members[0]?.full_md5}<p class="font-mono text-xs text-zinc-500">md5 {data.members[0].full_md5}</p>{/if}
    {/if}
  {/if}
</section>
