<script lang="ts">
  import { bytes, visible } from "../lib/format";
  import { navigate } from "../lib/router.svelte";
  import { uploadCheck } from "../lib/source";
  import type { CheckInfo } from "../lib/types";

  /** The start of a single-file check: one file, dropped or picked, and the engines to use. */
  let { info }: { info: CheckInfo } = $props();

  // svelte-ignore state_referenced_locally
  const host = info.host;
  const sandboxReady = host?.sandbox.state === "clean";
  let sandbox = $state(sandboxReady);
  let picked = $state<File | null>(null);
  let busy = $state(false);
  let error = $state<string | null>(null);
  let over = $state(false);

  function take(files: FileList | null | undefined) {
    error = null;
    if (!files || files.length === 0) return;
    if (files.length > 1) { error = "One file at a time: drop or choose a single file."; return; }
    picked = files[0] ?? null;
  }

  async function start() {
    if (!picked || !info.token) return;
    busy = true;
    error = null;
    try {
      // a sandbox that cannot run here is asked for anyway: its row then says why it did not run
      const r = await uploadCheck(picked, info.token, sandboxReady ? sandbox : true);
      navigate(`/check/${r.id}`);
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    } finally {
      busy = false;
    }
  }
</script>

<section class="space-y-5" data-testid="check-start">
  <div>
    <div class="font-mono text-xs text-zinc-500">check / single file</div>
    <h1 class="mt-1 text-2xl font-bold text-zinc-900 dark:text-zinc-50">Check one file with every engine</h1>
    <p class="mt-1 max-w-3xl text-sm text-zinc-600 dark:text-zinc-400">
      Name checks, structure, bitstream, YARA and models read the bytes. The sandbox then opens the file with every program
      that would open it, offline, in a throw-away container. The file stays on this machine.
    </p>
  </div>

  {#if !info.upload}
    <div class="rounded-lg border border-zinc-300 p-4 text-sm dark:border-zinc-700" role="alert" data-testid="check-no-upload">
      Uploads are accepted on a loopback address only (open the page through 127.0.0.1, ::1 or localhost).
      Without a browser: <code class="font-mono">filia check FILE</code>.
    </div>
  {:else}
    <div
      class="flex flex-col items-center gap-3 rounded-2xl border-2 border-dashed px-6 py-9 text-center transition {over ? 'border-[var(--n-accent)]' : 'border-zinc-300 dark:border-zinc-700'} bg-white dark:bg-zinc-900"
      role="region"
      aria-label="Upload"
      data-testid="check-drop"
      ondragover={(e) => { e.preventDefault(); over = true; }}
      ondragleave={() => (over = false)}
      ondrop={(e) => { e.preventDefault(); over = false; take(e.dataTransfer?.files); }}
    >
      <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="var(--n-accent)" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"></path><path d="M14 3v5h5"></path><path d="M12 17v-6M9.5 13.5 12 11l2.5 2.5"></path></svg>
      {#if picked}
        <div class="max-w-full break-all font-mono text-lg text-zinc-900 dark:text-zinc-50" data-testid="check-picked">{visible(picked.name)}</div>
        <div class="text-sm text-zinc-600 dark:text-zinc-400">{bytes(picked.size)}</div>
      {:else}
        <div class="text-lg font-semibold text-zinc-900 dark:text-zinc-50">Drop a file here</div>
        <div class="text-sm text-zinc-500">or</div>
      {/if}
      <div class="flex flex-wrap items-center justify-center gap-3">
        <label class="inline-flex min-h-11 cursor-pointer items-center rounded-lg border border-zinc-300 px-5 text-sm font-semibold dark:border-zinc-700">
          {picked ? "Choose another…" : "Choose a file…"}
          <input class="sr-only" type="file" data-testid="check-file" onchange={(e) => take((e.currentTarget as HTMLInputElement).files)} />
        </label>
        {#if picked}
          <button type="button" class="inline-flex min-h-11 items-center rounded-lg px-5 text-sm font-semibold disabled:opacity-50" style="background:var(--n-accent-bg);color:var(--n-accent-ink)"
            disabled={busy} onclick={start} data-testid="check-go">{busy ? "Uploading…" : "Check this file"}</button>
        {/if}
      </div>
      <div class="max-w-2xl text-xs text-zinc-500">
        one file · streamed into FILia's own work folder · no size limit (low temporary space is reported as a finding)
        · {info.keep ? "kept after the check (serve.check_keep)" : "deleted after the check; the result can be saved"}
      </div>
      {#if error}<p class="text-sm" style="color:var(--critical)" role="alert" data-testid="check-error">{error}</p>{/if}
    </div>
  {/if}

  <div class="grid gap-3 md:grid-cols-2">
    <fieldset class="rounded-xl border border-zinc-200 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900">
      <legend class="px-1 text-xs font-semibold uppercase tracking-wide text-zinc-500">Engines</legend>
      <label class="flex min-h-7 items-center gap-2.5 text-sm"><input type="checkbox" checked disabled /> Static checks <span class="text-zinc-500">(always)</span></label>
      <label class="flex min-h-7 items-center gap-2.5 text-sm {sandboxReady ? '' : 'text-zinc-500'}">
        <input type="checkbox" bind:checked={sandbox} disabled={!sandboxReady} data-testid="check-sandbox" /> Sandbox · container
        {#if !sandboxReady}<span>(not available)</span>{/if}
      </label>
      <label class="flex min-h-7 items-center gap-2.5 text-sm text-zinc-500"><input type="checkbox" disabled /> Sandbox · Linux VM <span>(not available yet)</span></label>
      <label class="flex min-h-7 items-center gap-2.5 text-sm text-zinc-500"><input type="checkbox" disabled /> Sandbox · Android <span>(planned)</span></label>
    </fieldset>
    <div class="space-y-1.5 rounded-xl border border-zinc-200 bg-white p-4 text-sm dark:border-zinc-800 dark:bg-zinc-900" data-testid="check-host">
      <div class="text-xs font-semibold uppercase tracking-wide text-zinc-500">This analysis host</div>
      {#if host}
        <div class="flex justify-between gap-4"><span class="text-zinc-500">Sandbox</span><span class="min-w-0 text-right font-mono text-xs" data-testid="host-sandbox">{host.sandbox.state === "clean" ? host.sandbox.note : `not available: ${host.sandbox.note}`}</span></div>
        <div class="flex justify-between gap-4"><span class="text-zinc-500">YARA</span><span class="font-mono text-xs">{host.yara.note}</span></div>
        <div class="flex justify-between gap-4"><span class="text-zinc-500">Rule sets</span><span class="text-right font-mono text-xs">{host.rulesets.join(", ")}</span></div>
      {/if}
      <div class="flex justify-between gap-4"><span class="text-zinc-500">Work folder</span><span class="min-w-0 break-all text-right font-mono text-xs">{info.dir}</span></div>
      <div class="flex justify-between gap-4"><span class="text-zinc-500">Free space kept</span><span class="font-mono text-xs">{bytes(info.reserve)}</span></div>
    </div>
  </div>

  <div class="rounded-xl border border-zinc-200 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900">
    <div class="text-sm font-semibold text-zinc-900 dark:text-zinc-50">Or from the command line</div>
    <div class="mt-2 rounded-lg border border-zinc-200 px-3 py-2 font-mono text-sm dark:border-zinc-800">$ filia check FILE [--serve] [--json] [-o result.filia]</div>
    <p class="mt-2 text-sm text-zinc-600 dark:text-zinc-400">Runs the same investigation tree on a file where it lies; with <code class="font-mono">--serve</code> it opens this view in the browser.</p>
  </div>
</section>
