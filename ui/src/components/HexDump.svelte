<script lang="ts">
  /** Bytes as a hex editor shows them: offset, 16 bytes in hex, the same as text.
   *  Bytes in `mark` (absolute offsets, end exclusive) are highlighted. */
  let { hex, start, mark = null, relative = false, testid = "hex-dump" }: {
    hex: string;
    /** Offset of the first byte. */
    start: number;
    mark?: [number, number] | null;
    /** Offsets are positions in the bytes, not in the file. */
    relative?: boolean;
    testid?: string;
  } = $props();

  const bytes = $derived(Array.from({ length: Math.floor(hex.length / 2) }, (_, i) => parseInt(hex.slice(i * 2, i * 2 + 2), 16)));
  // rows aligned to 16 in the file, so offsets read like a hex editor's
  const first = $derived(start - (start % 16));
  const rows = $derived.by(() => {
    const out: { off: number; cells: (number | null)[] }[] = [];
    for (let off = first; off < start + bytes.length; off += 16) {
      out.push({ off, cells: Array.from({ length: 16 }, (_, k) => { const i = off + k - start; return i >= 0 && i < bytes.length ? bytes[i]! : null; }) });
    }
    return out;
  });
  const on = (o: number) => mark !== null && o >= mark[0] && o < mark[1];
  const ch = (b: number) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".");
  const label = (o: number) => (relative ? `+${o.toString(16).padStart(6, "0")}` : o.toString(16).padStart(8, "0"));
  const MARK = "background:var(--t-other-line);color:var(--n-bg)";
  let box = $state<HTMLDivElement>();
  // bring the first marked row into view
  $effect(() => {
    void hex; void mark;
    const el = box?.querySelector<HTMLElement>("[data-marked]");
    if (box && el) box.scrollTop = Math.max(0, el.offsetTop - box.offsetTop - 48);
  });
</script>

<div bind:this={box} class="max-h-80 overflow-auto rounded-lg border font-mono text-[12.5px]" style="background:var(--n-bg);border-color:var(--n-line)" data-testid={testid}>
  <div class="min-w-[620px] py-1">
    {#each rows as r (r.off)}
      {const hit = $derived(r.cells.some((b, k) => b !== null && on(r.off + k)))}
      <div class="grid gap-x-4 px-2 py-px" style="grid-template-columns: 76px 368px 132px;{hit ? 'background:var(--t-other-bg)' : ''}" data-marked={hit || undefined} data-testid="hex-row">
        <span class="text-[var(--n-dim)]">{label(r.off)}</span>
        <span class="flex gap-x-1.5">
          {#each r.cells as b, k (k)}
            <span class="rounded-sm px-px" style={b !== null && on(r.off + k) ? MARK : b === null ? "opacity:0" : ""}>{b === null ? "··" : b.toString(16).padStart(2, "0")}</span>
          {/each}
        </span>
        <span class="whitespace-pre" data-testid="hex-ascii">{#each r.cells as b, k (k)}<span style={b !== null && on(r.off + k) ? MARK : b !== null && b >= 0x20 && b <= 0x7e ? "color:var(--n-strong)" : "color:var(--n-dim)"}>{b === null ? " " : ch(b)}</span>{/each}</span>
      </div>
    {/each}
  </div>
</div>
