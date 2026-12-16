<script lang="ts">
  import { app } from "../lib/context";
  import { bytes, num, relative } from "../lib/format";
  import { href } from "../lib/router.svelte";
  import type { Copies, CopyKind, FolderSet, SetFolder, TileFile } from "../lib/types";
  import Loading from "./Loading.svelte";

  /** Tile maps of a folder and every folder that shares files with it.
   *  Always drawn on the dark "neon" surface, in light mode too. */
  let { id }: { id: number } = $props();
  const { source, overview } = app();
  const PAGE = 20;

  let set = $state<FolderSet | null>(null);
  let folders = $state<SetFolder[]>([]);
  let missing = $state(false);
  let busy = $state(false);
  let error = $state<unknown>(null);
  let selKey = $state<string | null>(null);
  let copies = $state<Copies | null>(null);
  let copiesFor = $state<TileFile | null>(null);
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
    set = null; folders = []; missing = false; selKey = null; copies = null; copiesFor = null;
    load(true);
  });

  // more folders as the stack is scrolled down
  let sentinel = $state<HTMLElement>();
  let scroller = $state<HTMLElement>();
  $effect(() => {
    if (!sentinel || !scroller) return;
    const io = new IntersectionObserver((es) => {
      if (es.some((e) => e.isIntersecting) && !busy && set && folders.length - 1 < set.partners) load(false);
    }, { root: scroller, rootMargin: "600px" });
    io.observe(sentinel);
    return () => io.disconnect();
  });

  async function pick(t: TileFile) {
    if (selKey === t.key) { selKey = null; copies = null; copiesFor = null; return; }
    selKey = t.key; copiesFor = t; copies = null;
    const c = await source.copies(t.id);
    if (copiesFor === t) copies = c;
  }

  const rel = (p: string) => relative(p, overview.roots);

  function look(t: TileFile) {
    const on = selKey === t.key;
    let bg = "#0b3440", border = "#5ee7ff", style = "solid", ink = "#e6eef8";
    if (t.copies >= 10) { bg = "#2bb8d8"; border = "#bdf6ff"; ink = "#03141a"; }
    else if (t.copies >= 3) bg = "#10607a";
    if (t.copies === 1 && !t.trunc_pct && !t.complete && !t.other_version) { bg = "transparent"; border = "#8ea0b8"; style = "dashed"; }
    if (t.trunc_pct !== null) { bg = "#1a0f06"; border = "#ff8a3d"; ink = "#e6eef8"; }
    else if (t.complete && t.copies === 1) { bg = "#0a2a22"; border = "#3dffb5"; }
    else if (t.other_version && t.copies === 1) { bg = "#221d05"; border = "#f2c200"; }
    return {
      style: `border: 1.5px ${style} ${on ? "#ffffff" : border}; background: ${bg}; color: ${ink};`
        + (on ? " box-shadow: 0 0 0 2px #5ee7ff, 0 0 16px rgba(94,231,255,.85);" : "")
        + (selKey && !on ? " opacity: .4;" : ""),
      fill: t.trunc_pct ?? 0,
      badge: t.copies >= 3 ? String(t.copies) : "",
    };
  }

  function label(t: TileFile): string {
    const what = t.trunc_pct !== null ? `truncated copy (${t.trunc_pct} %)`
      : t.complete ? "complete version" : t.other_version ? "different version" : t.copies === 1 ? "only copy" : "";
    return `${t.name}: ${t.copies} ${t.copies === 1 ? "copy" : "copies"}${what ? `, ${what}` : ""}`;
  }

  const KIND: Record<CopyKind, { text: string; ink: string }> = {
    this: { text: "selected", ink: "#ffffff" },
    identical: { text: "identical", ink: "#7fe9ff" },
    complete: { text: "complete version", ink: "#3dffb5" },
    truncated: { text: "truncated copy", ink: "#ffb37f" },
    other: { text: "other version", ink: "#f2c200" },
  };
  const freed = $derived(copies && copies.copies > 1 ? (copies.copies - 1) * copies.file.size : 0);
</script>

<section class="space-y-3">
  <a class="text-sm text-blue-700 hover:underline dark:text-blue-400" href={href("/sets")}>← All folder sets</a>
  {#if missing}
    <p data-testid="not-found" class="text-zinc-600">This folder shares no files with other folders.</p>
  {:else if !set}
    <Loading {error} />
  {:else}
    <div class="neon rounded-2xl p-5 text-[#d6e2f0]" style="background:#05070c; font-family: 'Space Grotesk', ui-sans-serif, system-ui, sans-serif">
      <div class="flex flex-wrap items-end gap-3">
        <div>
          <div class="font-mono text-xs text-[#7d8ea6]">folders / sets / tiles</div>
          <h1 class="mt-1 text-2xl font-bold text-[#f2f7ff]">
            {num(set.partners)} {set.partners === 1 ? "folder shares" : "folders share"} files with
            <span class="font-mono text-[#5ee7ff]">{rel(set.root.path)}</span>
          </h1>
        </div>
      </div>
      <div class="mt-3 flex flex-wrap items-center gap-x-5 gap-y-2 text-xs" data-testid="legend">
        <span class="inline-flex items-center gap-2"><span class="size-3.5 rounded-[3px] border-[1.5px]" style="background:#0b3440;border-color:#5ee7ff"></span>in 2 places</span>
        <span class="inline-flex items-center gap-2"><span class="size-3.5 rounded-[3px] border-[1.5px]" style="background:#10607a;border-color:#5ee7ff"></span>in 3–9</span>
        <span class="inline-flex items-center gap-2"><span class="size-3.5 rounded-[3px] border-[1.5px]" style="background:#2bb8d8;border-color:#bdf6ff"></span>in 10 or more (number = copies)</span>
        <span class="inline-flex items-center gap-2"><span class="size-3.5 rounded-[3px] border-[1.5px]" style="background:linear-gradient(0deg,#ff8a3d 50%,#1a0f06 50%);border-color:#ff8a3d"></span>truncated copy</span>
        <span class="inline-flex items-center gap-2"><span class="size-3.5 rounded-[3px] border-[1.5px]" style="background:#0a2a22;border-color:#3dffb5"></span>complete version</span>
        <span class="inline-flex items-center gap-2"><span class="size-3.5 rounded-[3px] border-[1.5px]" style="background:#221d05;border-color:#f2c200"></span>different version</span>
        <span class="inline-flex items-center gap-2"><span class="size-3.5 rounded-[3px] border-[1.5px] border-dashed" style="border-color:#8ea0b8"></span>only copy</span>
        <span class="text-[#7d8ea6]">Scroll the folders; select a tile to light up every copy.</span>
      </div>

      <div class="mt-4 flex flex-wrap gap-4">
        <!-- scrollable regions must take keyboard focus so they can be scrolled with the keys -->
        <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
        <div bind:this={scroller} class="neon-scroll flex min-w-0 flex-[999_1_560px] flex-col gap-3 overflow-y-auto pr-1.5"
          style="height: max(480px, calc(100vh - 300px))" tabindex="0" role="region" aria-label="Folders of the set, scrollable" data-testid="set-scroll">
          {#each folders as f (f.folder.id)}
            {@const isRoot = f.pair_id === null}
            {@const hit = selKey !== null && f.files.some((t) => t.key === selKey)}
            <section class="flex flex-none flex-col gap-2.5 rounded-xl border p-4" style="background:#08101c; border-color:{hit ? '#2d5574' : isRoot ? '#1d3a56' : '#16263a'}" data-testid="set-folder">
              <div class="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
                <div class="min-w-0 font-mono text-sm text-[#f2f7ff]">
                  {#if isRoot}<span class="mr-2 rounded px-1.5 py-0.5 text-[11px] font-semibold" style="background:#5ee7ff;color:#05070c">ROOT</span>{/if}
                  {rel(f.folder.path)}
                </div>
                <div class="flex flex-wrap items-center gap-3 text-xs text-[#9fb0c6]">
                  <span>{`${num(f.folder.file_count)} files · ${bytes(f.folder.total_bytes)} · ${num(f.shared)} ${isRoot ? "with copies" : "shared with root"}${f.partial ? ` · ${num(f.partial)} in other versions` : ""}`}</span>
                  {#if f.pair_id !== null}
                    <a class="text-[#5ee7ff] hover:underline" href={href(`/folders/${f.pair_id}`)}>compare with root</a>
                    <a class="text-[#5ee7ff] hover:underline" href={href(`/sets/${f.folder.id}`)}>make root</a>
                  {/if}
                </div>
              </div>
              <div class="flex h-1.5 overflow-hidden rounded-full" style="background:#132033" aria-hidden="true">
                <div style="width:{Math.min(100, (f.shared / Math.max(f.folder.file_count, 1)) * 100)}%; background:#5ee7ff"></div>
                <div style="width:{Math.min(100, (f.partial / Math.max(f.folder.file_count, 1)) * 100)}%; background:#ff8a3d"></div>
              </div>
              <div class="grid gap-1.5" style="grid-template-columns: repeat(auto-fill, minmax(34px, 1fr))">
                {#each f.files as t (t.id)}
                  {@const l = look(t)}
                  <button class="relative aspect-square min-h-[34px] overflow-hidden rounded-[5px] p-0 font-mono text-[11px] font-semibold" style={l.style}
                    onclick={() => pick(t)} aria-pressed={selKey === t.key} aria-label={label(t)} title={label(t)} data-key={t.key}>
                    {#if l.fill}<span class="absolute inset-x-0 bottom-0" style="height:{l.fill}%; background:#ff8a3d"></span>{/if}
                    {#if l.badge}<span class="relative rounded-[3px] px-[3px]" style={l.fill ? "background:#05070c" : ""}>{l.badge}</span>{/if}
                  </button>
                {/each}
              </div>
              {#if f.files.length < f.folder.file_count}
                <p class="text-xs text-[#7d8ea6]">Showing the first {num(f.files.length)} of {num(f.folder.file_count)} files.</p>
              {/if}
            </section>
          {/each}
          <div bind:this={sentinel} class="h-px flex-none"></div>
          {#if busy}<p class="py-4 text-center text-sm text-[#7d8ea6]">Loading folders…</p>{/if}
          {#if error}<Loading {error} />{/if}
        </div>

        <aside class="flex min-h-0 flex-[1_1_320px] flex-col gap-3" style="max-width: 420px; height: max(480px, calc(100vh - 300px))" data-testid="copies">
          <div class="rounded-xl border p-4" style="background:#091424;border-color:#23405c">
            <div class="text-xs tracking-wider text-[#6f8199]">SELECTED FILE</div>
            {#if copiesFor}
              <div class="mt-1.5 break-all font-mono text-[15px] text-[#f2f7ff]">{copiesFor.name}</div>
              <div class="mt-2 flex items-baseline gap-2.5">
                <span class="font-mono text-4xl font-semibold text-[#5ee7ff]" style="text-shadow:0 0 16px rgba(94,231,255,.55)" data-testid="copy-count">×{copies?.copies ?? copiesFor.copies}</span>
                <span class="text-sm text-[#9fb0c6]">{copiesFor.copies === 1 ? "only copy" : "identical copies in the scan"}</span>
              </div>
              {#if freed}<div class="mt-1 text-xs text-[#9fb0c6]">{bytes(freed)} would be freed by keeping one copy.</div>{/if}
            {:else}
              <p class="mt-1.5 text-sm text-[#9fb0c6]">Select a tile to see every place this file occurs.</p>
            {/if}
          </div>
          {#if copiesFor}
            <div class="flex min-h-0 flex-1 flex-col rounded-xl border" style="background:#08101c;border-color:#16263a">
              <div class="px-4 pt-3 pb-2 text-xs tracking-wider text-[#6f8199]">
                {copies ? `${num(copies.total)} ${copies.total === 1 ? "LOCATION" : "LOCATIONS"}` : "LOCATIONS"}
              </div>
              <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
              <div class="neon-scroll min-h-0 flex-1 overflow-y-auto px-2 pb-2" tabindex="0" role="region" aria-label="All locations of the selected file">
                {#if !copies}<p class="px-2 text-sm text-[#7d8ea6]">Loading…</p>{/if}
                {#each copies?.items ?? [] as c (c.file_id)}
                  <div class="flex justify-between gap-2.5 rounded-md px-2 py-1.5 font-mono text-xs hover:bg-[#0f1a2b]" data-testid="location" data-kind={c.kind}>
                    <span class="truncate text-[#eef4fb]" title={c.path}>{rel(c.path)}</span>
                    <span class="flex-none" style="color:{KIND[c.kind].ink}">{KIND[c.kind].text}</span>
                  </div>
                {/each}
                {#if copies && copies.total > copies.items.length}<p class="px-2 py-1 text-xs text-[#7d8ea6]">and {num(copies.total - copies.items.length)} more</p>{/if}
              </div>
            </div>
          {/if}
        </aside>
      </div>
    </div>
  {/if}
</section>
