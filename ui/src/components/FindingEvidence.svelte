<script lang="ts">
  import { app } from "../lib/context";
  import { bytes as fmtBytes, num } from "../lib/format";
  import type { FindingEvidence, FindingRow } from "../lib/types";
  import HexDump from "./HexDump.svelte";
  import Loading from "./Loading.svelte";
  import Segmented from "./Segmented.svelte";

  /** The bytes that led to a finding: the text (e.g. a script) as the rule saw
   *  it, its hex, and the file around it as it is on disk now. */
  let { finding }: { finding: FindingRow } = $props();
  const { source } = app();
  const WINDOW = 512;

  let data = $state<FindingEvidence | null>(null);
  let error = $state<unknown>(null);
  let busy = $state(true);
  let view = $state<"scan" | "file">("scan");
  let gen = 0;

  async function load(at?: number) {
    const my = ++gen;
    busy = true;
    try {
      const d = await source.findingEvidence(finding.id, at === undefined ? {} : { at, len: WINDOW });
      if (my !== gen) return;
      data = d;
      error = null;
      if (at === undefined && !d?.evidence) view = "file";
    } catch (e) { if (my === gen) error = e; } finally { if (my === gen) busy = false; }
  }
  $effect(() => { void finding.id; load(); });

  const ev = $derived(data?.evidence ?? null);
  const evBytes = $derived(ev ? Uint8Array.from({ length: ev.hex.length / 2 }, (_, i) => parseInt(ev.hex.slice(i * 2, i * 2 + 2), 16)) : new Uint8Array());
  /** Characters a reader would not see as they are (controls, direction overrides, invisible ones) written as <U+XXXX>. */
  const visible = (s: string) =>
    s.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2028\u2029\u2060-\u2064\u2066-\u206f\ufeff\ufff9-\ufffb]/g,
      (c) => `<U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}>`).replace(/\uFFFD/g, "·");
  const dec = (b: Uint8Array) => visible(new TextDecoder("utf-8").decode(b));
  const text = $derived(ev ? {
    before: dec(evBytes.subarray(0, ev.start)),
    match: dec(evBytes.subarray(ev.start, ev.start + ev.len)),
    after: dec(evBytes.subarray(ev.start + ev.len)),
  } : null);
  // in the stored bytes: absolute offsets when they are a copy of the file
  const evStart = $derived(ev?.offset ?? 0);
  const evMark = $derived<[number, number] | null>(ev ? [evStart + ev.start, evStart + ev.start + ev.len] : null);
  const fileMark = $derived<[number, number] | null>(data?.mark ? [data.mark[0], data.mark[0] + data.mark[1]] : null);
  const hx = (n: number) => `0x${n.toString(16)}`;
  const win = $derived(data?.window ?? null);
  const size = $derived(data?.file?.size ?? finding.size);
</script>

<div class="space-y-3 rounded-xl border p-4 text-sm" style="background:var(--n-panel);border-color:var(--n-line)" data-testid="evidence">
  {#if source.mode !== "server"}
    <p data-testid="no-evidence-export">The bytes behind a finding are read from the result and the file, so they show in <code class="font-mono">filia serve</code> and <code class="font-mono">filia manager</code>, not in an exported page.</p>
  {:else if error}
    <Loading {error} />
  {:else if !data && busy}
    <Loading />
  {:else if data && (data.finding.rule !== finding.rule || data.finding.path !== finding.path)}
    <p data-testid="evidence-stale">The result was replaced by a newer scan since this list was loaded. Reload the page to see this finding's bytes.</p>
  {:else if data}
    {#if ev && text}
      <div>
        <div class="mb-1 flex flex-wrap items-baseline gap-x-3 text-xs text-[var(--n-muted)]">
          <span class="font-semibold uppercase tracking-wide text-[var(--n-strong)]">What the rule saw</span>
          <span class="font-mono" data-testid="evidence-location">{visible(ev.location)}</span>
          <span>{ev.offset !== null ? `at ${hx(ev.offset)} in the file` : "not a copy of the file's bytes (file name or decoded text)"}</span>
          <span>{num(evBytes.length)} bytes kept, {num(ev.len)} matched</span>
        </div>
        <pre class="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-lg border p-3 font-mono text-[12.5px] text-[var(--n-text)]" style="background:var(--n-bg);border-color:var(--n-line)" data-testid="evidence-text">{text.before}<mark class="rounded-sm px-px" style="background:var(--t-other-line);color:var(--n-bg)" data-testid="evidence-match">{text.match}</mark>{text.after}</pre>
      </div>
    {:else}
      <p class="text-[var(--n-muted)]" data-testid="no-stored-evidence">
        No bytes were kept with this finding: it comes from a check of the file's structure, or from a result written by an older FILia.
        {data.mark ? `Below is the file at ${hx(data.mark[0])}, where the check reported it.` : ""}
      </p>
    {/if}

    <div class="flex flex-wrap items-center gap-3">
      <Segmented label="Bytes" value={view} onchange={(v) => (view = v as "scan" | "file")}
        options={[...(ev ? [{ value: "scan", label: "As scanned" }] : []), { value: "file", label: "File now" }]} />
      {#if view === "file"}
        {#if data.file?.changed}<span class="text-xs" style="color:var(--serious)" data-testid="file-changed">The file changed since the scan: the bytes may have moved.</span>{/if}
        {#if data.file_error}<span class="text-xs" style="color:var(--critical)">{data.file_error}</span>{/if}
        {#if win}
          <span class="ml-auto flex items-center gap-2 font-mono text-xs text-[var(--n-muted)]">
            {hx(win.start)}–{hx(win.start + win.len)} of {fmtBytes(size)}
            <button class="rounded border px-2 py-0.5 disabled:opacity-40" style="border-color:var(--n-line2)" disabled={busy || win.start === 0} onclick={() => load(Math.max(0, win.start - WINDOW))}>◀ Earlier</button>
            <button class="rounded border px-2 py-0.5 disabled:opacity-40" style="border-color:var(--n-line2)" disabled={busy || win.start + win.len >= size} onclick={() => load(win.start + win.len)}>Later ▶</button>
            {#if fileMark}<button class="rounded border px-2 py-0.5" style="border-color:var(--n-line2)" disabled={busy} onclick={() => load()}>To the match</button>{/if}
          </span>
        {/if}
      {/if}
    </div>

    {#if view === "scan" && ev}
      <HexDump hex={ev.hex} start={evStart} mark={evMark} relative={ev.offset === null} testid="evidence-hex" />
    {:else if win}
      <HexDump hex={win.hex} start={win.start} mark={fileMark} testid="file-hex" />
    {:else if !data.file_error}
      <p class="text-[var(--n-muted)]" data-testid="no-place">This finding has no place in the file's content (it is about the file name).</p>
    {/if}
  {/if}
</div>
