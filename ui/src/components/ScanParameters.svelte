<script lang="ts">
  import { app } from "../lib/context";
  import { bytes, dateNs, duration, num, seconds } from "../lib/format";

  /** What the scan was told to do (the configuration stored with the result)
   *  and when it ran. Results of FILia 0.1 did not store their configuration. */
  const { overview: o } = app();
  const c = o.config;
  const v = c?.values ?? null;
  const scan = v?.scan ?? {};
  const ins = v?.inspect ?? {};
  const perf = v?.performance ?? {};
  const sb = v?.sandbox ?? {};
  const took = o.started_ns !== null && o.finished_ns !== null ? o.finished_ns - o.started_ns : null;
  const rulesets = (o.inspection?.rulesets ?? []).filter((r) => !r.startsWith("setting:"));
  const source = !c ? "" : c.source.kind === "file" ? `file ${c.source.path ?? ""}`
    : c.source.kind === "result" ? `stored in ${c.source.path ?? "the previous result"} (rescan)`
    : c.source.kind === "defaults" ? "built-in defaults (no configuration file)" : c.source.kind;
  const list = (xs: string[] | undefined) => (xs && xs.length ? xs : null);
  const rows: [string, string, string | string[] | null][] = !v ? [] : [
    ["paths", "Folders", list(scan.paths) ?? "–"],
    ["exclude", "Exclude patterns", list(scan.exclude) ?? "none"],
    ["exclude-from", "Exclude files", list(scan.exclude_from) ?? "none"],
    ["ignore-files", ".filiaignore files", scan.ignore_files === false ? "not applied" : "applied"],
    ["symlinks", "Symbolic links", scan.follow_symlinks ? "followed" : "not followed"],
    ["min-size", "Smallest file", scan.min_size ? bytes(scan.min_size) : "every size"],
    ["prefix-size", "Prefix compared", bytes(scan.prefix_size ?? o.prefix_size)],
    ["inspection", "Inspection", ins.enabled ? `on · ${ins.scope === "all" ? "every file by content" : "photos, videos, PDFs and archives by content, others by name"}` : "off"],
    ...(ins.enabled ? [
      ["time-limit", "Time limit per file", seconds(ins.time_limit ?? 0)],
      ["open-archives", "Archives and PDF attachments", ins.open_archives ? "opened and checked inside" : "not opened"],
      ...(ins.open_archives ? [["temp-limit", "Temporary space per file", ins.temp_limit ? bytes(ins.temp_limit) : "no limit"]] : []),
      ["yara", "YARA rule sets", ins.yara?.enabled === false ? "off" : list(ins.yara?.rulesets) ?? "every installed set"],
      ["rules", "Extra rules", list(ins.rules) ?? "none (bundled rules only)"],
      ["rulesets", "Rulesets", list(rulesets) ?? "–"],
    ] as [string, string, string | string[]][] : []),
    ["sandbox", "Sandbox (phase 5)", sb.enabled ? `on · ${o.sandbox?.selection ?? sb.select ?? ""}` : "off"],
    ["threads", "Threads", perf.threads ? num(perf.threads) : "number of CPUs"],
  ];
</script>

<div class="rounded-xl border border-zinc-200 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900" data-testid="scan-parameters">
  <h2 class="text-sm font-semibold uppercase tracking-wide text-zinc-500">Scan parameters</h2>
  <dl class="mt-3 grid grid-cols-1 gap-x-6 gap-y-1.5 text-sm sm:grid-cols-[12rem_1fr]">
    <dt class="text-zinc-500">Started</dt>
    <dd data-testid="param-started">{o.started_ns !== null ? dateNs(o.started_ns) : "not recorded"}</dd>
    <dt class="text-zinc-500">Finished</dt>
    <dd data-testid="param-finished">{o.finished_ns !== null ? dateNs(o.finished_ns) : "not recorded"}{#if took !== null}<span class="text-zinc-500"> · took {duration(took)}</span>{/if}</dd>
    {#if !c}
      <dt class="text-zinc-500">Configuration</dt>
      <dd data-testid="param-config">not recorded <span class="text-zinc-500">(this result was written by FILia {o.tool_version}, before scan configurations were stored)</span></dd>
    {:else}
      <dt class="text-zinc-500">Configuration</dt>
      <dd data-testid="param-config" class="break-all">{source}</dd>
      {#if c.source.overrides?.length}
        <dt class="text-zinc-500">Overrides</dt>
        <dd data-testid="param-overrides">{#each c.source.overrides as s, i (i)}<code class="font-mono">--set {s}</code>{i < c.source.overrides.length - 1 ? " " : ""}{/each}</dd>
      {/if}
      {#each rows as [key, label, value] (key)}
        <dt class="text-zinc-500">{label}</dt>
        <dd data-testid="param-{key}" class="min-w-0 break-all">
          {#if Array.isArray(value)}{#each value as x, i (i)}<code class="font-mono text-zinc-800 dark:text-zinc-200">{x}</code>{i < value.length - 1 ? ", " : ""}{/each}{:else}{value}{/if}
        </dd>
      {/each}
      <dt class="text-zinc-500">Settings hash</dt>
      <dd class="font-mono text-xs text-zinc-500" title="SHA-256 of the settings that change results" data-testid="param-sha256">{c.sha256.slice(0, 16)}…</dd>
    {/if}
  </dl>
  {#if c}
    <details class="mt-3 text-sm">
      <summary class="cursor-pointer text-blue-700 hover:underline dark:text-blue-400">Full configuration (TOML)</summary>
      <p class="mt-2 text-xs text-zinc-500">Repeat this scan: <code class="font-mono">filia config show --from RESULT.filia &gt; again.toml</code>, then <code class="font-mono">filia scan -c again.toml</code>.</p>
      <pre class="mt-2 max-h-96 overflow-auto rounded-lg bg-zinc-50 p-3 font-mono text-xs text-zinc-800 dark:bg-zinc-950 dark:text-zinc-200" data-testid="config-toml">{c.toml}</pre>
    </details>
  {/if}
</div>
