<script lang="ts">
  import { app } from "../lib/context";
  import { bytes } from "../lib/format";
  import type { PictureView } from "../lib/types";

  /** One spectrogram of the audio analysis: time left to right, 0 Hz at the bottom up to the
   *  Nyquist frequency (half the sample rate) at the top, level as colour (black: quiet, white:
   *  loud). The near-ultrasonic band 17.5–22 kHz, where tracking beacons sit (FM-118), is marked. */
  let { picture: p }: { picture: PictureView } = $props();
  const { source } = app();

  const BAND = [17_500, 22_000] as const;
  const url = $derived(source.pictureUrl(p));
  const nyquist = $derived(p.rate / 2);
  const seconds = $derived(p.ms / 1000);
  /** The beacon band as a share of the height, from the top (only the part below Nyquist). */
  const band = $derived.by(() => {
    if (nyquist <= BAND[0]) return null;
    const top = 1 - Math.min(BAND[1], nyquist) / nyquist;
    const bottom = 1 - BAND[0] / nyquist;
    return { top, height: bottom - top };
  });
  function khz(hz: number): string {
    return `${Number((hz / 1000).toFixed(2))} kHz`;
  }
  function secs(s: number): string {
    if (s >= 60) return `${Math.floor(s / 60)}:${String(Math.round(s % 60)).padStart(2, "0")}`;
    return `${s < 10 ? s.toFixed(1) : Math.round(s)} s`;
  }
  /** Frequency ticks every 5 kHz (10 kHz above 60 kHz), as a share of the height from the top. */
  const yTicks = $derived.by(() => {
    if (!nyquist) return [];
    const step = nyquist > 60_000 ? 10_000 : 5_000;
    const out: { at: number; label: string }[] = [];
    for (let f = 0; f <= nyquist; f += step) out.push({ at: 1 - f / nyquist, label: khz(f) });
    return out;
  });
  const xTicks = $derived(seconds ? [0, 0.25, 0.5, 0.75, 1].map((t) => ({ at: t, label: secs(t * seconds) })) : []);
  const alt = $derived(
    `Spectrogram of ${p.label || p.name}` +
      (nyquist ? `: 0 to ${khz(nyquist)} from bottom to top` : "") +
      (seconds ? `, ${secs(seconds)} left to right` : ""),
  );
</script>

<figure class="space-y-1" data-testid="spectrogram" data-name={p.name}>
  <figcaption class="flex flex-wrap items-baseline justify-between gap-2 text-xs">
    <span class="font-medium text-zinc-700 dark:text-zinc-200" data-testid="spectrogram-label">{p.label || `audio stream #${p.index}`}</span>
    <span class="font-mono text-zinc-500">
      {#if p.rate}{p.rate.toLocaleString()} Hz · 0–{khz(nyquist)}{:else}sample rate not recorded{/if}{#if seconds} · {secs(seconds)}{/if}{#if p.size} · {bytes(p.size)}{/if}
    </span>
  </figcaption>
  {#if url}
    <div class="grid grid-cols-[auto_1fr] gap-x-1">
      <div class="relative h-56 w-14 font-mono text-[10px] text-zinc-500" aria-hidden="true">
        {#each yTicks as t (t.label)}
          <span class="absolute right-0 -translate-y-1/2 whitespace-nowrap" style:top="{t.at * 100}%">{t.label}</span>
        {/each}
      </div>
      <div class="relative h-56 overflow-hidden rounded border border-zinc-300 bg-black dark:border-zinc-700">
        <img src={url} {alt} class="block h-full w-full" data-testid="spectrogram-img" />
        {#if band}
          <div class="pointer-events-none absolute inset-x-0 border-y border-dashed border-cyan-300/90 bg-cyan-300/10"
            style:top="{band.top * 100}%" style:height="{band.height * 100}%" data-testid="beacon-band"
            title="17.5–22 kHz: near-ultrasonic beacons (FM-118)">
            <span class="absolute right-1 top-0 font-mono text-[10px] text-cyan-200">beacon band 17.5–{khz(Math.min(BAND[1], nyquist))}</span>
          </div>
        {/if}
      </div>
      <div></div>
      <div class="relative h-4 font-mono text-[10px] text-zinc-500" aria-hidden="true">
        {#each xTicks as t, i (i)}
          <span class="absolute whitespace-nowrap {i === 0 ? '' : i === xTicks.length - 1 ? '-translate-x-full' : '-translate-x-1/2'}" style:left="{t.at * 100}%">{t.label}</span>
        {/each}
      </div>
    </div>
    <p class="text-[11px] text-zinc-500">
      Time → (left to right) · frequency ↑ (0 Hz at the bottom{#if nyquist}, {khz(nyquist)} Nyquist at the top{/if}) · colour: level, black quiet to white loud (100 dB range).
      {#if nyquist && !band}The beacon band (17.5–22 kHz) lies above this stream's Nyquist frequency.{/if}
    </p>
  {:else}
    <p class="text-xs" style:color="var(--warning)" data-testid="spectrogram-missing">
      {#if p.note}{p.note}{:else if p.path}Kept next to the result file by an older FILia: {p.path}{:else}Not in this result.{/if}
    </p>
  {/if}
</figure>
