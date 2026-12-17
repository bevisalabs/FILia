<script lang="ts">
  import { app } from "../lib/context";
  import { bytes, date, dateNs, num } from "../lib/format";
  import { href } from "../lib/router.svelte";
  import StatTile from "./StatTile.svelte";
  import KindBadge from "./KindBadge.svelte";
  import PathText from "./PathText.svelte";
  import Meter from "./Meter.svelte";
  import ScanParameters from "./ScanParameters.svelte";
  import SandboxPhase from "./SandboxPhase.svelte";

  const { overview: o, source } = app();
  const s = o.stats;
  const readShare = s.bytes_total ? s.bytes_hashed / s.bytes_total : 0;
  const c = o.changes;
</script>

<section class="space-y-8">
  <div>
    <h1 class="text-2xl font-semibold text-zinc-900 dark:text-zinc-50">Scan overview</h1>
    <p class="mt-1 text-sm text-zinc-600 dark:text-zinc-400">
      {o.roots.length === 1 ? "Root" : "Roots"}:
      {#each o.roots as r, i (r)}<code class="font-mono text-zinc-800 dark:text-zinc-200">{r}</code>{i < o.roots.length - 1 ? ", " : ""}{/each}
      · scanned {date(o.created_unix)} · {o.hasher.toUpperCase()} of first {bytes(o.prefix_size)}, full comparison on match
      {#if source.mode === "export"}· read-only export{/if}
    </p>
    {#if o.exclude.length || o.ignore_files.length}
      <p class="mt-1 text-sm text-zinc-600 dark:text-zinc-400" data-testid="excluded">
        {`Excluded ${num(s.excluded)} ${s.excluded === 1 ? "file or folder" : "files and folders"} by `}
        {#each o.exclude as p, i (i)}<code class="font-mono text-zinc-800 dark:text-zinc-200">{p}</code>{i < o.exclude.length - 1 ? ", " : ""}{/each}
        {#if o.ignore_files.length}{o.exclude.length ? " and " : ""}{o.ignore_files.length === 1 ? "a .filiaignore file" : `${o.ignore_files.length} .filiaignore files`}{/if}
      </p>
    {/if}
  </div>

  {#if c}
    <div class="rounded-xl border border-zinc-200 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900" data-testid="changes-summary">
      <div class="flex flex-wrap items-baseline justify-between gap-2">
        <h2 class="text-sm font-semibold uppercase tracking-wide text-zinc-500">Changes since the previous scan ({dateNs(c.previous_started_ns)})</h2>
        <a class="text-sm text-blue-700 hover:underline dark:text-blue-400" href={href("/changes")}>All changes →</a>
      </div>
      <div class="mt-3 flex flex-wrap gap-x-8 gap-y-2 text-sm">
        {#each [["new", "New", c.new], ["modified", "Modified", c.modified], ["moved", "Moved", c.moved], ["removed", "Removed", c.removed]] as [k, label, n] (k)}
          <a class="hover:underline" href={href("/changes", { kind: k })}><span class="text-lg font-semibold tabular-nums text-zinc-900 dark:text-zinc-50">{num(Number(n))}</span> <span class="text-zinc-600 dark:text-zinc-400">{label}</span></a>
        {/each}
        <span><span class="text-lg font-semibold tabular-nums text-zinc-900 dark:text-zinc-50">{num(c.unchanged)}</span> <span class="text-zinc-600 dark:text-zinc-400">Unchanged</span></span>
      </div>
      <p class="mt-2 text-xs text-zinc-500">
        {#if c.fallback}Results were not reused ({c.fallback}); every file was read again.
        {:else}Results of {num(s.reused_files)} files were reused without reading them.{/if}
      </p>
    </div>
  {/if}

  <div class="grid grid-cols-2 gap-3 md:grid-cols-4">
    <StatTile label="Reclaimable" value={bytes(s.reclaimable_bytes)} hint="by removing identical copies" href={href("/groups", { kind: "full" })} />
    <StatTile label="Identical groups" value={num(s.full_groups)} href={href("/groups", { kind: "full" })} />
    <StatTile label="Partial groups" value={num(s.partial_groups)} hint="{num(s.truncated_files)} truncated copies" href={href("/groups", { kind: "partial" })} />
    <StatTile label="Folder pairs" value={num(s.folder_pairs)} hint="folders that share files" href={href("/sets")} />
    <StatTile label="Files" value={num(s.files)} hint="in {num(s.folders)} folders" />
    <StatTile label="Data" value={bytes(s.bytes_total)} hint="{bytes(s.bytes_hashed)} read ({Math.round(readShare * 100)} %)" />
    <StatTile label="Hardlinks" value={num(s.hardlink_groups)} hint="groups, stored once" href={href("/groups", { kind: "hardlink" })} />
    {#if o.inspection}
      <StatTile label="Anomalies" value={num(o.inspection.by_severity.high + o.inspection.by_severity.medium)} hint="high and medium, in {num(o.inspection.inspected)} files checked" href={href("/findings", { severity: "atleast-medium" })} />
    {/if}
    <StatTile label="Issues" value={num(s.errors + s.empty_files)} hint="{num(s.errors)} errors · {num(s.empty_files)} empty" href={href("/issues")} />
  </div>

  <div class="grid gap-6 lg:grid-cols-2">
    <div>
      <div class="mb-2 flex items-baseline justify-between">
        <h2 class="text-sm font-semibold uppercase tracking-wide text-zinc-500">Largest identical groups</h2>
        <a class="text-sm text-blue-700 hover:underline dark:text-blue-400" href={href("/groups", { kind: "full" })}>All →</a>
      </div>
      <ul class="divide-y divide-zinc-200 rounded-xl border border-zinc-200 bg-white dark:divide-zinc-800 dark:border-zinc-800 dark:bg-zinc-900">
        {#each o.top_groups as g (g.id)}
          <li>
            <a class="flex items-center gap-3 px-4 py-2.5 hover:bg-zinc-50 dark:hover:bg-zinc-800/60" href={href(`/groups/${g.id}`)}>
              <KindBadge kind={g.kind} />
              <span class="min-w-0 flex-1 truncate"><PathText path={g.first_path} /></span>
              <span class="whitespace-nowrap text-sm tabular-nums text-zinc-600 dark:text-zinc-300">{g.member_count}× · {bytes(g.reclaimable_bytes)}</span>
            </a>
          </li>
        {:else}
          <li class="px-4 py-6 text-sm text-zinc-500">No identical files found.</li>
        {/each}
      </ul>
    </div>
    <div>
      <div class="mb-2 flex items-baseline justify-between">
        <h2 class="text-sm font-semibold uppercase tracking-wide text-zinc-500">Most overlapping folders</h2>
        <a class="text-sm text-blue-700 hover:underline dark:text-blue-400" href={href("/sets")}>All →</a>
      </div>
      <ul class="divide-y divide-zinc-200 rounded-xl border border-zinc-200 bg-white dark:divide-zinc-800 dark:border-zinc-800 dark:bg-zinc-900">
        {#each o.top_pairs as p (p.id)}
          <li>
            <a class="block px-4 py-2.5 hover:bg-zinc-50 dark:hover:bg-zinc-800/60" href={href(`/sets/${p.keep_folder}`)}>
              <div class="flex items-center justify-between gap-3">
                <span class="min-w-0 truncate text-sm"><PathText path={p.a.path} /> ↔ <PathText path={p.b.path} /></span>
                <Meter value={p.jaccard} />
              </div>
              <div class="mt-0.5 text-xs text-zinc-500">
                {num(p.common)} {p.common === 1 ? "file" : "files"} in common{#if p.partial_only_a + p.partial_only_b > 0}
                  · {num(Math.max(p.partial_only_a, p.partial_only_b))} in different versions{/if}
              </div>
            </a>
          </li>
        {:else}
          <li class="px-4 py-6 text-sm text-zinc-500">No folders share files.</li>
        {/each}
      </ul>
    </div>
  </div>

  {#if o.sandbox}<SandboxPhase />{/if}

  <ScanParameters />
</section>
