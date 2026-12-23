<script lang="ts">
  import { app } from "../lib/context";
  import { bytes, num, relative } from "../lib/format";
  import { href } from "../lib/router.svelte";
  import type { GroupSet, SetFolder, TileFile } from "../lib/types";
  import Badge from "./Badge.svelte";
  import KindBadge from "./KindBadge.svelte";
  import Loading from "./Loading.svelte";
  import TileStack from "./TileStack.svelte";
  import VersionDiff from "./VersionDiff.svelte";

  /** A duplicate group as tile maps of the folders that hold its files. */
  let { id }: { id: number } = $props();
  const { source, overview } = app();
  const PAGE = 20;

  let data = $state<GroupSet | null>(null);
  let folders = $state<SetFolder[]>([]);
  let missing = $state(false);
  let busy = $state(false);
  let error = $state<unknown>(null);
  let gen = 0;

  async function load(reset: boolean) {
    const my = reset ? ++gen : gen;
    busy = true;
    try {
      const s = await source.groupSet(id, { offset: reset ? 0 : folders.length, limit: PAGE });
      if (my !== gen) return;
      if (!s) { missing = true; return; }
      data = s;
      folders = reset ? s.folders : [...folders, ...s.folders];
      error = null;
    } catch (e) { if (my === gen) error = e; } finally { if (my === gen) busy = false; }
  }
  $effect(() => {
    void id;
    data = null; folders = []; missing = false;
    load(true);
  });

  const members = $derived(new Set((data?.detail.members ?? []).map((m) => m.id)));
  const kind = $derived(data?.detail.group.kind);
  // identical files: the first member is selected, so all copies light up and are listed
  const initial = $derived.by((): TileFile | null => {
    if (kind !== "full" || !folders.length) return null;
    for (const f of folders) for (const t of f.files) if (members.has(t.id)) return t;
    return null;
  });
  const mark = $derived(
    kind === "partial" ? (t: TileFile) => t.key.startsWith(`p${id}.`) : kind === "hardlink" ? (t: TileFile) => members.has(t.id) : null,
  );
  const byId = $derived(new Map((data?.detail.members ?? []).map((m) => [m.id, m])));
</script>

{#snippet header(f: SetFolder)}
  <div class="flex flex-wrap gap-x-3 text-xs text-[var(--n-muted)]">
    <span>{num(f.shared)} {f.shared === 1 ? "file" : "files"} of this group here</span>
    <a class="text-[var(--n-accent)] hover:underline" href={href(`/sets/${f.folder.id}`)}>folders sharing files with it</a>
  </div>
{/snippet}

<section class="space-y-4">
  <a class="text-sm text-blue-700 hover:underline dark:text-blue-400" href={href("/groups")}>← All duplicates</a>
  {#if missing}
    <p data-testid="not-found" class="text-zinc-600">Group not found.</p>
  {:else if !data}
    <Loading {error} />
  {:else}
    {const g = $derived(data.detail.group)}
    <div class="flex flex-wrap items-center gap-3">
      <h1 class="text-2xl font-bold text-zinc-900 dark:text-zinc-50">{g.kind === "partial" ? "Partial match" : g.kind === "full" ? "Identical files" : "Hardlinks"}</h1>
      <KindBadge kind={g.kind} />
      <span class="font-mono text-sm text-[var(--n-accent)]">{g.first_path.split(/[\\/]/).pop()}</span>
    </div>
    <p class="text-sm text-zinc-600 dark:text-zinc-400">
      {#if g.kind === "full"}
        {g.member_count} files with identical content ({bytes(g.size)} each) in {num(data.folders_total)} {data.folders_total === 1 ? "folder" : "folders"}. Keeping one copy frees <strong class="text-zinc-900 dark:text-zinc-100">{bytes(g.reclaimable_bytes)}</strong>.
        {#if data.detail.members[0]?.full_md5}<span class="font-mono text-xs text-zinc-500">md5 {data.detail.members[0].full_md5}</span>{/if}
      {:else if g.kind === "partial"}
        {g.member_count} files share their first bytes but differ afterwards. A full comparison shows which versions are <em>truncated copies</em> (an exact beginning of a longer version) and which <em>diverge</em>.
      {:else}
        {g.member_count} names for the same stored file ({bytes(g.size)}). Removing a name frees nothing.
      {/if}
    </p>

    {#if g.kind === "partial"}
      <div class="grid gap-3" style="grid-template-columns: repeat(auto-fill, minmax(320px, 1fr))">
        {#each data.detail.variants as v (v.idx)}
          <div class="glow rounded-xl border border-zinc-200 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900" data-testid="variant">
            <div class="flex flex-wrap items-center gap-2">
              <span class="text-sm font-semibold text-zinc-900 dark:text-zinc-50">Version {v.idx + 1}</span>
              <span class="font-mono text-sm tabular-nums text-zinc-600 dark:text-zinc-300">{bytes(v.size)}</span>
              {#if v.prefix_of.length}
                <Badge color="var(--cat-2)" label="Truncated copy of version {v.prefix_of.map((l) => l + 1).join(', ')}" />
              {:else if data.detail.variants.some((o) => o.prefix_of.includes(v.idx))}
                <Badge color="var(--cat-3)" label="Complete version" />
              {:else}
                <Badge color="var(--cat-4)" label="Diverged" title="Shares the first bytes, but is not a beginning of any other version" />
              {/if}
            </div>
            <ul class="mt-2 space-y-0.5">
              {#each v.files as fid (fid)}
                {const f = $derived(byId.get(fid))}
                {#if f}<li class="truncate font-mono text-xs text-zinc-700 dark:text-zinc-300" title={f.path}>{relative(f.path, overview.roots)}</li>{/if}
              {/each}
            </ul>
          </div>
        {/each}
      </div>
    {/if}

    {#if g.kind === "partial"}<VersionDiff detail={data.detail} />{/if}

    <TileStack {folders} {busy} {error} {header} {initial} {mark} more={folders.length < data.folders_total} onmore={() => load(false)} label="Folders with files of this group, scrollable" />
  {/if}
</section>
