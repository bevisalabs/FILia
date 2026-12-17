<script lang="ts">
  import { app } from "../lib/context";
  import { bytes, num, relative } from "../lib/format";
  import type { BlockDiff, FileRow, GroupDetail, HexDiff } from "../lib/types";
  import Loading from "./Loading.svelte";

  /** Where the versions of a partial match differ: block tiles per version,
   *  compared with the longest version, and the folded hex dump of a block. */
  let { detail }: { detail: GroupDetail } = $props();
  const { source, overview } = app();
  const rel = (p: string) => relative(p, overview.roots);

  const byId = $derived(new Map(detail.members.map((m) => [m.id, m])));
  const versions = $derived(detail.variants.map((v) => ({ v, file: byId.get(v.files[0] ?? -1) as FileRow | undefined }))
    .filter((x): x is { v: typeof x.v; file: FileRow } => !!x.file));
  // the reference: a complete version (others are truncated copies of it), else the longest
  const isComplete = (idx: number) => detail.variants.some((o) => o.prefix_of.includes(idx));
  const ref = $derived([...versions].sort((a, b) =>
    Number(isComplete(b.v.idx)) - Number(isComplete(a.v.idx)) || b.v.size - a.v.size || a.v.idx - b.v.idx)[0]);
  const others = $derived(versions.filter((x) => x !== ref));
  // about 400 tiles for the longest version, at least 64 KiB per tile
  const block = $derived(ref ? Math.max(65536, 2 ** Math.ceil(Math.log2(Math.max(1, ref.v.size / 400)))) : 65536);
  const blocks = $derived(ref ? Math.max(1, Math.ceil(ref.v.size / block)) : 0);

  let maps = $state<Record<number, BlockDiff | null>>({});
  let mapError = $state<unknown>(null);
  let fold = $state(true);
  $effect(() => {
    if (source.mode !== "server" || !ref) return;
    const want = { ref: ref.file.id, block };
    maps = {}; mapError = null;
    for (const o of others) {
      source.blockdiff({ a: want.ref, b: o.file.id, block: want.block }).then(
        (d) => { if (ref?.file.id === want.ref) maps = { ...maps, [o.v.idx]: d }; },
        (e) => (mapError = e),
      );
    }
  });

  type Kind = "same" | "diff" | "end" | "missing";
  function kindOf(size: number, map: BlockDiff | null | undefined, i: number): Kind {
    const start = i * block;
    if (start >= size) return "missing";
    if (map?.diff_blocks.includes(i)) return "diff";
    if (size < start + block && size < ref!.v.size) return "end";
    return "same";
  }

  type Tile = { kind: Kind | "fold" | "gone"; i: number; n: number; fill: number };
  function tiles(size: number, map: BlockDiff | null | undefined): Tile[] {
    const out: Tile[] = [];
    let run: number[] = [];
    const flush = () => {
      if (fold && run.length > 3) out.push({ kind: "fold", i: run[0]!, n: run.length, fill: 0 });
      else for (const i of run) out.push({ kind: "same", i, n: 1, fill: 0 });
      run = [];
    };
    for (let i = 0; i < blocks; i++) {
      const k = kindOf(size, map, i);
      if (k === "same") { run.push(i); continue; }
      flush();
      // everything after the end of a shorter file is missing: one tile
      if (k === "missing" && fold && blocks - i > 3) { out.push({ kind: "gone", i, n: blocks - i, fill: 0 }); return out; }
      out.push({ kind: k, i, n: 1, fill: k === "end" ? ((size - i * block) / block) * 100 : 0 });
    }
    flush();
    return out;
  }

  const TILE: Record<Kind | "fold" | "gone", string> = {
    gone: "background:transparent;border:1.5px dashed var(--t-only)",
    same: "background:var(--t-2);border:1.5px solid var(--t-line)",
    diff: "background:var(--t-other-bg);border:1.5px solid var(--t-other-line)",
    end: "background:var(--t-trunc-bg);border:1.5px solid var(--t-trunc-line)",
    missing: "background:transparent;border:1.5px dashed var(--t-only)",
    fold: "background:var(--n-panel);border:1px solid var(--n-line2)",
  };
  const WORD: Record<Kind, string> = { same: "identical", diff: "bytes differ", end: "file ends in this block", missing: "missing, the file is shorter" };

  // the selected block and its hex dump
  let sel = $state<{ idx: number; file: FileRow; from: number } | null>(null);
  let hex = $state<HexDiff | null>(null);
  let hexError = $state<unknown>(null);
  let history = $state<number[]>([]);
  async function open(o: { v: { idx: number }; file: FileRow }, from: number, keep = false) {
    if (!keep) history = [];
    sel = { idx: o.v.idx, file: o.file, from };
    hex = null; hexError = null;
    try { hex = await source.hexdiff({ a: ref!.file.id, b: o.file.id, from, len: 512 }); } catch (e) { hexError = e; }
  }
  function next() {
    if (!sel || !hex) return;
    const last = rows.filter((r) => r.kind === "row" && r.diff).map((r) => r.off + 15).pop() ?? hex.start + hex.len - 1;
    history = [...history, sel.from];
    const o = others.find((x) => x.v.idx === sel!.idx)!;
    open(o, Math.max(last + 1, (hex.diff ?? sel.from) + 1), true);
  }
  function back() {
    const from = history.at(-1);
    if (from === undefined || !sel) return;
    history = history.slice(0, -1);
    open(others.find((x) => x.v.idx === sel!.idx)!, from, true);
  }

  type Row = { kind: "row"; off: number; a: (string | null)[]; b: (string | null)[]; d: boolean[]; diff: boolean } | { kind: "fold"; off: number; n: number };
  const rows = $derived.by((): Row[] => {
    if (!hex) return [];
    const pairs = (h: string) => Array.from({ length: Math.ceil(h.length / 2) }, (_, i) => h.slice(i * 2, i * 2 + 2));
    const a = pairs(hex.a_hex), b = pairs(hex.b_hex);
    const n = Math.max(a.length, b.length);
    const all: Row[] = [];
    for (let r = 0; r * 16 < n; r++) {
      const aa: (string | null)[] = [], bb: (string | null)[] = [], d: boolean[] = [];
      for (let k = 0; k < 16; k++) {
        const x = a[r * 16 + k] ?? null, y = b[r * 16 + k] ?? null;
        aa.push(x); bb.push(y); d.push(x !== y && (x !== null || y !== null));
      }
      all.push({ kind: "row", off: hex.start + r * 16, a: aa, b: bb, d, diff: d.some(Boolean) });
    }
    // fold runs of more than 2 identical rows, keeping one row of context
    const out: Row[] = [];
    let i = 0;
    while (i < all.length) {
      let j = i;
      while (j < all.length && all[j]!.kind === "row" && !(all[j] as { diff: boolean }).diff) j++;
      const run = j - i;
      if (run > 3) {
        const keepHead = i === 0 ? 0 : 1, keepTail = j === all.length ? 0 : 1;
        for (let k = i; k < i + keepHead; k++) out.push(all[k]!);
        out.push({ kind: "fold", off: all[i + keepHead]!.off, n: run - keepHead - keepTail });
        for (let k = j - keepTail; k < j; k++) out.push(all[k]!);
      } else for (let k = i; k < j; k++) out.push(all[k]!);
      if (j < all.length) out.push(all[j]!);
      i = j + 1;
    }
    return out;
  });
  const hx = (n: number) => `0x${n.toString(16)}`;
  /** The byte as a hex editor prints it: printable ASCII as itself, anything else as a dot. */
  const ascii = (byte: string | null) => {
    if (byte === null) return { ch: " ", printable: false };
    const c = parseInt(byte, 16);
    return c >= 0x20 && c <= 0x7e ? { ch: String.fromCharCode(c), printable: true } : { ch: ".", printable: false };
  };
  // offset, then hex and text of A, then hex and text of B
  const COLS = "grid-template-columns: 76px 368px 124px 392px 124px";
  const before = $derived(hex && sel && hex.diff !== null ? hex.diff - sel.from : 0);
</script>

<section class="neon space-y-3 text-[var(--n-text)]" data-testid="version-diff">
  <div class="flex flex-wrap items-end gap-3">
    <div>
      <h2 class="text-lg font-bold text-zinc-900 dark:text-zinc-50">Where the versions differ</h2>
      <p class="text-sm text-[var(--n-muted)]">One tile per {bytes(block)}, compared with the longest version ({ref ? `version ${ref.v.idx + 1}` : "–"}). Select a tile to see its bytes.</p>
    </div>
    <label class="ml-auto flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={fold} /> Fold identical runs</label>
  </div>

  {#if source.mode !== "server"}
    <p class="rounded-xl border p-4 text-sm" style="background:var(--n-panel);border-color:var(--n-line)" data-testid="no-bytes">
      The byte comparison reads the files, so it works in <code class="font-mono">filia serve</code> and <code class="font-mono">filia manager</code>, not in an exported page.
    </p>
  {:else if ref}
    <div class="flex flex-wrap gap-x-5 gap-y-2 text-xs">
      {#each [["same", "same as the longest version"], ["diff", "bytes differ"], ["end", "file ends inside the block"], ["missing", "missing (file is shorter)"]] as [k, l] (k)}
        <span class="inline-flex items-center gap-2"><span class="size-3.5 rounded-[3px]" style={TILE[k as Kind]}></span>{l}</span>
      {/each}
    </div>
    {#if mapError}<Loading error={mapError} />{/if}
    <div class="space-y-2.5">
      {#each [ref, ...others] as o (o.v.idx)}
        {@const isRef = o === ref}
        {@const map = maps[o.v.idx]}
        <div class="rounded-xl border p-3.5" style="background:var(--n-panel);border-color:{sel?.idx === o.v.idx ? 'var(--n-line2)' : 'var(--n-line)'}" data-testid="version-row">
          <div class="flex flex-wrap justify-between gap-2 text-sm">
            <span class="font-mono text-[var(--n-strong)]"><span class="text-[var(--n-dim)]">Version {o.v.idx + 1} · </span>{rel(o.file.path)}</span>
            <span class="text-xs text-[var(--n-muted)]">{bytes(o.v.size)}{isRef ? " · longest version" : map ? ` · ${num(map.diff_blocks.length)}${map.more ? "+" : ""} blocks differ` : " · comparing…"}</span>
          </div>
          {#if isRef || map}
            <div class="mt-2 flex flex-wrap gap-1">
              {#each tiles(o.v.size, isRef ? null : map) as t (t.i)}
                {#if t.kind === "fold"}
                  <span class="flex h-8 items-center rounded-[5px] px-2.5 font-mono text-[11px] text-[var(--n-muted)]" style={TILE.fold}
                    title="{t.n} identical blocks ({bytes(t.n * block)})">≡ {num(t.n)} blocks · {bytes(t.n * block)}</span>
                {:else if t.kind === "gone"}
                  <span class="flex h-8 items-center rounded-[5px] px-2.5 font-mono text-[11px] text-[var(--n-dim)]" style={TILE.gone}
                    title="the file ends earlier: {t.n} blocks missing" data-testid="missing">— {num(t.n)} blocks missing</span>
                {:else if isRef}
                  <span class="h-8 w-8 rounded-[5px]" style={TILE[t.kind]}></span>
                {:else}
                  {@const on = sel?.idx === o.v.idx && Math.floor((hex?.diff ?? sel.from) / block) === t.i}
                  <button class="relative h-8 w-8 overflow-hidden rounded-[5px] p-0 font-mono text-[10px]"
                    style="{TILE[t.kind]};{on ? 'box-shadow:0 0 0 2px var(--n-accent),0 0 14px var(--t-glow)' : ''}"
                    onclick={() => open(o, t.i * block)} aria-label="Version {o.v.idx + 1}, block {t.i} at {hx(t.i * block)}: {WORD[t.kind as Kind]}"
                    title="block {t.i} · {hx(t.i * block)} · {WORD[t.kind as Kind]}" data-kind={t.kind}>
                    {#if t.fill}<span class="absolute inset-y-0 left-0" style="width:{t.fill}%;background:var(--t-trunc)"></span>{/if}
                  </button>
                {/if}
              {/each}
            </div>
          {/if}
        </div>
      {/each}
    </div>

    {#if sel}
      <div class="rounded-xl border p-4" style="background:var(--n-panel2);border-color:var(--n-line2)" data-testid="hex">
        <div class="flex flex-wrap items-center gap-3">
          <span class="text-sm text-[var(--n-strong)]">Version {ref.v.idx + 1} (A) and version {sel.idx + 1} (B) from {hx(sel.from)}</span>
          <div class="ml-auto flex gap-2">
            <button class="min-h-9 rounded-md border px-3 text-sm disabled:opacity-40" style="border-color:var(--n-line2)" onclick={back} disabled={!history.length}>‹ Back</button>
            <button class="min-h-9 rounded-md border px-3 text-sm disabled:opacity-40" style="border-color:var(--n-accent)" onclick={next} disabled={!hex || hex.diff === null}>Next difference ›</button>
          </div>
        </div>
        {#if hexError}<Loading error={hexError} />{:else if !hex}<p class="mt-2 text-sm text-[var(--n-dim)]">Reading…</p>{:else}
          {#if hex.a.changed || hex.b.changed}<p class="mt-2 text-sm" role="alert"><span style="color:var(--warning)">⚠</span> A file changed since the scan; the bytes are as they are now.</p>{/if}
          <p class="mt-2 text-sm text-[var(--n-muted)]" data-testid="hex-summary">
            {#if hex.identical_to_end}No difference from {hx(sel.from)} to the end: identical.
            {:else if hex.diff === null}No difference up to {hx(hex.searched_to)} (search limit); “Next difference” goes on from there.
            {:else if hex.at_end_of_shorter}Identical up to {hx(hex.diff)}, where version {hex.a.size > hex.b.size ? sel.idx + 1 : ref.v.idx + 1} ends ({num(hex.diff)} bytes).
            {:else}First difference at {hx(hex.diff)} ({num(hex.diff)}).{/if}
          </p>
          <div class="mt-2 overflow-x-auto font-mono text-[12.5px]">
            <div class="grid min-w-[1180px] gap-x-4 px-2 py-1 text-[11px] tracking-wider text-[var(--n-dim)]" style={COLS}>
              <span>OFFSET</span><span>A · VERSION {ref.v.idx + 1}</span><span>TEXT</span><span class="pl-6">B · VERSION {sel.idx + 1}</span><span>TEXT</span>
            </div>
            {#if before > 0}
              <div class="my-1 min-w-[1180px] rounded-md border border-dashed px-3 py-1.5 text-center text-xs text-[var(--n-muted)]" style="border-color:var(--n-line2)">
                <span style="color:var(--n-accent)">⋯</span> {num(before)} identical bytes · {hx(sel.from)}–{hx(hex.diff ?? sel.from)}
              </div>
            {/if}
            {#each rows as r (r.kind + r.off)}
              {#if r.kind === "fold"}
                <div class="my-1 min-w-[1180px] rounded-md border border-dashed px-3 py-1.5 text-center text-xs text-[var(--n-muted)]" style="border-color:var(--n-line2)" data-testid="hex-fold">
                  <span style="color:var(--n-accent)">⋯</span> {r.n} identical rows · {num(r.n * 16)} bytes
                </div>
              {:else}
                <div class="grid min-w-[1180px] gap-x-4 rounded px-2 py-0.5" style="{COLS};{r.diff ? 'background:var(--t-other-bg)' : ''}" data-testid="hex-row">
                  <span class="text-[var(--n-dim)]">{r.off.toString(16).padStart(8, "0")}</span>
                  {#each [r.a, r.b] as side, s (s)}
                    <span class="flex gap-x-1.5" class:pl-6={s === 1}>
                      {#each side as byte, k (k)}
                        <span class="rounded-sm px-px" style={r.d[k] ? "background:var(--t-other-line);color:var(--n-bg)" : byte === null ? "opacity:.35" : ""}>{byte ?? "··"}</span>
                      {/each}
                    </span>
                    <span class="whitespace-pre" data-testid="hex-ascii">{#each side as byte, k (k)}{@const t = ascii(byte)}<span style={r.d[k] && byte !== null ? "background:var(--t-other-line);color:var(--n-bg)" : t.printable ? "color:var(--n-strong)" : "color:var(--n-dim)"}>{t.ch}</span>{/each}</span>
                  {/each}
                </div>
              {/if}
            {/each}
          </div>
        {/if}
      </div>
    {/if}
  {/if}
</section>
