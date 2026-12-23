<script lang="ts">
  import type { Snippet } from "svelte";
  import { app } from "../lib/context";
  import { bytes, num, relative } from "../lib/format";
  import type { Copies, CopyKind, SetFolder, TileFile } from "../lib/types";
  import Loading from "./Loading.svelte";

  /** A scrollable stack of folders as tile maps (one tile per file) with the
   *  locations of the selected file beside it. Used by folder sets and by the
   *  duplicate groups. */
  let {
    folders, more = false, busy = false, error = null, onmore = () => {},
    header, mark = null, initial = null, label = "Folders, scrollable",
  }: {
    folders: SetFolder[];
    /** More folders can be loaded (when the end of the stack is in view). */
    more?: boolean;
    busy?: boolean;
    error?: unknown;
    onmore?: () => void;
    /** Extra content in a folder's header line. */
    header?: Snippet<[SetFolder]>;
    /** Tiles to light up without a selection (e.g. all versions of a group). */
    mark?: ((t: TileFile) => boolean) | null;
    /** Tile selected at the start. */
    initial?: TileFile | null;
    label?: string;
  } = $props();
  const { source, overview } = app();

  let selKey = $state<string | null>(null);
  let copies = $state<Copies | null>(null);
  let copiesFor = $state<TileFile | null>(null);
  let picked = false;
  $effect(() => {
    if (initial && !picked) { picked = true; pick(initial); }
  });

  async function pick(t: TileFile) {
    if (selKey === t.key) { selKey = null; copies = null; copiesFor = null; return; }
    selKey = t.key; copiesFor = t; copies = null;
    const c = await source.copies(t.id);
    if (copiesFor === t) copies = c;
  }

  let sentinel = $state<HTMLElement>();
  let scroller = $state<HTMLElement>();
  $effect(() => {
    if (!sentinel || !scroller) return;
    const io = new IntersectionObserver((es) => {
      if (es.some((e) => e.isIntersecting) && !busy && more) onmore();
    }, { root: scroller, rootMargin: "600px" });
    io.observe(sentinel);
    return () => io.disconnect();
  });

  const rel = (p: string) => relative(p, overview.roots);
  const lit = (t: TileFile) => (selKey !== null ? selKey === t.key : !!mark?.(t));
  const anyLit = $derived(selKey !== null || !!mark);

  function look(t: TileFile) {
    const on = lit(t);
    let bg = "var(--t-2)", border = "var(--t-line)", style = "solid", ink = "var(--t-ink)";
    if (t.copies >= 10) { bg = "var(--t-10)"; border = "var(--t-10-line)"; ink = "var(--t-10-ink)"; }
    else if (t.copies >= 3) bg = "var(--t-3)";
    if (t.copies === 1 && !t.trunc_pct && !t.complete && !t.other_version) { bg = "transparent"; border = "var(--t-only)"; style = "dashed"; }
    if (t.trunc_pct !== null) { bg = "var(--t-trunc-bg)"; border = "var(--t-trunc-line)"; ink = "var(--t-ink)"; }
    else if (t.complete && t.copies === 1) { bg = "var(--t-full-bg)"; border = "var(--t-full-line)"; }
    else if (t.other_version && t.copies === 1) { bg = "var(--t-other-bg)"; border = "var(--t-other-line)"; }
    return {
      style: `border: 1.5px ${style} ${on ? "var(--t-on)" : border}; background: ${bg}; color: ${ink};`
        + (on ? " box-shadow: 0 0 0 2px var(--n-accent), 0 0 16px var(--t-glow);" : "")
        + (anyLit && !on ? " opacity: .4;" : ""),
      fill: t.trunc_pct ?? 0,
      badge: t.copies >= 3 ? String(t.copies) : "",
    };
  }

  function tileLabel(t: TileFile): string {
    const what = t.trunc_pct !== null ? `truncated copy (${t.trunc_pct} %)`
      : t.complete ? "complete version" : t.other_version ? "different version" : t.copies === 1 ? "only copy" : "";
    return `${t.name}: ${t.copies} ${t.copies === 1 ? "copy" : "copies"}${what ? `, ${what}` : ""}`;
  }

  const KIND: Record<CopyKind, { text: string; ink: string }> = {
    this: { text: "selected", ink: "var(--n-strong)" },
    identical: { text: "identical", ink: "var(--k-identical)" },
    complete: { text: "complete version", ink: "var(--k-complete)" },
    truncated: { text: "truncated copy", ink: "var(--k-truncated)" },
    other: { text: "other version", ink: "var(--k-other)" },
  };
  const freed = $derived(copies && copies.copies > 1 ? (copies.copies - 1) * copies.file.size : 0);
  const legend = [
    { label: "in 2 places", css: "background:var(--t-2);border-color:var(--t-line)" },
    { label: "in 3–9", css: "background:var(--t-3);border-color:var(--t-line)" },
    { label: "in 10 or more (number = copies)", css: "background:var(--t-10);border-color:var(--t-10-line)" },
    { label: "truncated copy", css: "background:linear-gradient(0deg,var(--t-trunc) 50%,var(--t-trunc-bg) 50%);border-color:var(--t-trunc-line)" },
    { label: "complete version", css: "background:var(--t-full-bg);border-color:var(--t-full-line)" },
    { label: "different version", css: "background:var(--t-other-bg);border-color:var(--t-other-line)" },
    { label: "only copy", css: "border-color:var(--t-only);border-style:dashed" },
  ];
</script>

<div class="neon text-[var(--n-text)]">
  <div class="flex flex-wrap items-center gap-x-5 gap-y-2 text-xs" data-testid="legend">
    {#each legend as l (l.label)}
      <span class="inline-flex items-center gap-2"><span class="size-3.5 rounded-[3px] border-[1.5px]" style={l.css}></span>{l.label}</span>
    {/each}
    <span class="text-[var(--n-dim)]">Select a tile to light up every copy.</span>
  </div>

  <div class="mt-4 flex flex-wrap gap-4">
    <!-- scrollable regions must take keyboard focus so they can be scrolled with the keys -->
    <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
    <div bind:this={scroller} class="neon-scroll flex min-w-0 flex-[999_1_560px] flex-col gap-3 overflow-y-auto pr-1.5"
      style="height: max(480px, calc(100vh - 300px))" tabindex="0" role="region" aria-label={label} data-testid="set-scroll">
      {#each folders as f (f.folder.id)}
        {const hit = $derived(f.files.some((t) => lit(t)))}
        <section class="flex flex-none flex-col gap-2.5 rounded-xl border p-4" style="background:var(--n-panel); border-color:{hit ? 'var(--n-line2)' : 'var(--n-line)'}" data-testid="set-folder">
          <div class="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
            <div class="min-w-0 font-mono text-sm text-[var(--n-strong)]">{rel(f.folder.path)}</div>
            <div class="text-xs text-[var(--n-muted)]">{num(f.folder.file_count)} files · {bytes(f.folder.total_bytes)}</div>
          </div>
          {@render header?.(f)}
          <div class="grid gap-1.5" style="grid-template-columns: repeat(auto-fill, minmax(34px, 1fr))">
            {#each f.files as t (t.id)}
              {const l = $derived(look(t))}
              <button class="relative aspect-square min-h-[34px] overflow-hidden rounded-[5px] p-0 font-mono text-[11px] font-semibold" style={l.style}
                onclick={() => pick(t)} aria-pressed={selKey === t.key} aria-label={tileLabel(t)} title={tileLabel(t)} data-key={t.key}>
                {#if l.fill}<span class="absolute inset-x-0 bottom-0" style="height:{l.fill}%; background:var(--t-trunc)"></span>{/if}
                {#if l.badge}<span class="relative rounded-[3px] px-[3px]" style={l.fill ? "background:var(--t-pill)" : ""}>{l.badge}</span>{/if}
              </button>
            {/each}
          </div>
          {#if f.files.length < f.folder.file_count}
            <p class="text-xs text-[var(--n-dim)]">Showing {num(f.files.length)} of {num(f.folder.file_count)} files.</p>
          {/if}
        </section>
      {/each}
      <div bind:this={sentinel} class="h-px flex-none"></div>
      {#if busy}<p class="py-4 text-center text-sm text-[var(--n-dim)]">Loading folders…</p>{/if}
      {#if error}<Loading {error} />{/if}
    </div>

    <aside class="flex min-h-0 flex-[1_1_320px] flex-col gap-3" style="max-width: 420px; height: max(480px, calc(100vh - 300px))" data-testid="copies">
      <div class="rounded-xl border p-4" style="background:var(--n-panel2);border-color:var(--n-line2)">
        <div class="text-xs tracking-wider text-[var(--n-dim)]">SELECTED FILE</div>
        {#if copiesFor}
          <div class="mt-1.5 break-all font-mono text-[15px] text-[var(--n-strong)]">{copiesFor.name}</div>
          <div class="mt-2 flex items-baseline gap-2.5">
            <span class="font-mono text-4xl font-semibold text-[var(--n-accent)]" style="text-shadow:0 0 16px var(--t-glow)" data-testid="copy-count">×{copies?.copies ?? copiesFor.copies}</span>
            <span class="text-sm text-[var(--n-muted)]">{copiesFor.copies === 1 ? "only copy" : "identical copies in the scan"}</span>
          </div>
          {#if freed}<div class="mt-1 text-xs text-[var(--n-muted)]">{bytes(freed)} would be freed by keeping one copy.</div>{/if}
        {:else}
          <p class="mt-1.5 text-sm text-[var(--n-muted)]">Select a tile to see every place this file occurs.</p>
        {/if}
      </div>
      {#if copiesFor}
        <div class="flex min-h-0 flex-1 flex-col rounded-xl border" style="background:var(--n-panel);border-color:var(--n-line)">
          <div class="px-4 pt-3 pb-2 text-xs tracking-wider text-[var(--n-dim)]">
            {copies ? `${num(copies.total)} ${copies.total === 1 ? "LOCATION" : "LOCATIONS"}` : "LOCATIONS"}
          </div>
          <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
          <div class="neon-scroll min-h-0 flex-1 overflow-y-auto px-2 pb-2" tabindex="0" role="region" aria-label="All locations of the selected file">
            {#if !copies}<p class="px-2 text-sm text-[var(--n-dim)]">Loading…</p>{/if}
            {#each copies?.items ?? [] as c (c.file_id)}
              <div class="flex justify-between gap-2.5 rounded-md px-2 py-1.5 font-mono text-xs hover:bg-[var(--n-hover)]" data-testid="location" data-kind={c.kind}>
                <span class="truncate text-[var(--n-text)]" title={c.path}>{rel(c.path)}</span>
                <span class="flex-none" style="color:{KIND[c.kind].ink}">{KIND[c.kind].text}</span>
              </div>
            {/each}
            {#if copies && copies.total > copies.items.length}<p class="px-2 py-1 text-xs text-[var(--n-dim)]">and {num(copies.total - copies.items.length)} more</p>{/if}
          </div>
        </div>
      {/if}
    </aside>
  </div>
</div>
