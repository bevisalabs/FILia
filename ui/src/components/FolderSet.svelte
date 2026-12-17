<script lang="ts">
  import { app } from "../lib/context";
  import { num, relative, shortenRoots } from "../lib/format";
  import { href } from "../lib/router.svelte";
  import type { FolderSet, SetFolder } from "../lib/types";
  import Loading from "./Loading.svelte";
  import TileStack from "./TileStack.svelte";

  /** A folder and every folder that shares files with it, with the suggestion
   *  which of each two to keep. */
  let { id }: { id: number } = $props();
  const { source, overview } = app();
  const PAGE = 20;

  let set = $state<FolderSet | null>(null);
  let folders = $state<SetFolder[]>([]);
  let missing = $state(false);
  let busy = $state(false);
  let error = $state<unknown>(null);
  let gen = 0;

  async function load(reset: boolean) {
    const my = reset ? ++gen : gen;
    busy = true;
    try {
      const offset = reset ? 0 : Math.max(folders.length - 1, 0);
      const s = await source.folderSet(id, { offset, limit: PAGE });
      if (my !== gen) return;
      if (!s) { missing = true; return; }
      set = s;
      folders = reset ? s.folders : [...folders, ...s.folders];
      error = null;
    } catch (e) { if (my === gen) error = e; } finally { if (my === gen) busy = false; }
  }

  $effect(() => {
    void id;
    set = null; folders = []; missing = false;
    load(true);
  });

  const rel = (p: string) => relative(p, overview.roots);
  const REL: Record<string, string> = {
    identical: "identical to the root", root_contains: "the root contains it", contains_root: "contains the root", overlap: "overlaps the root",
  };
</script>

{#snippet header(f: SetFolder)}
  {#if f.pair_id === null}
    <div class="flex flex-wrap items-center gap-2 text-xs text-[var(--n-muted)]">
      <span class="rounded px-1.5 py-0.5 text-[11px] font-semibold" style="background:var(--n-accent-bg);color:var(--n-accent-ink)">ROOT</span>
      {num(f.shared)} files with copies{#if f.partial}{` · ${num(f.partial)} in other versions`}{/if}
    </div>
  {:else}
    <div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-[var(--n-muted)]">
      <span class="rounded border px-1.5 py-0.5 text-[11px] font-semibold" data-testid="keep"
        style="border-color:{f.keep_this ? 'var(--n-accent)' : 'var(--n-line2)'}; color:{f.keep_this ? 'var(--n-accent)' : 'var(--n-muted)'}">{f.keep_this ? "KEEP THIS" : "KEEP ROOT"}</span>
      <span>{`${num(f.shared)} shared with root${f.partial ? ` · ${num(f.partial)} in other versions` : ""} · ${REL[f.relation ?? "overlap"]}`}</span>
      <a class="text-[var(--n-accent)] hover:underline" href={href(`/sets/${f.folder.id}`)}>make root</a>
    </div>
    {#if f.reason}<p class="text-xs text-[var(--n-text)]" data-testid="reason">{shortenRoots(f.reason, overview.roots)}</p>{/if}
  {/if}
{/snippet}

<section class="space-y-3">
  <a class="text-sm text-blue-700 hover:underline dark:text-blue-400" href={href("/sets")}>← All folder sets</a>
  {#if missing}
    <p data-testid="not-found" class="text-zinc-600">This folder shares no files with other folders.</p>
  {:else if !set}
    <Loading {error} />
  {:else}
    <div>
      <div class="font-mono text-xs text-zinc-500">folders / sets / tiles</div>
      <h1 class="mt-1 text-2xl font-bold text-zinc-900 dark:text-zinc-50">
        {num(set.partners)} {set.partners === 1 ? "folder shares" : "folders share"} files with
        <span class="font-mono text-[var(--n-accent)]">{rel(set.root.path)}</span>
      </h1>
    </div>
    <TileStack {folders} {busy} {error} {header} more={folders.length - 1 < set.partners} onmore={() => load(false)} label="Folders of the set, scrollable" />
  {/if}
</section>
