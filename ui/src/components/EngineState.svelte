<script lang="ts">
  import type { EngineState, Severity } from "../lib/types";

  /** What one engine said: clean, its worst finding, or why it did not run (never "clean"). */
  let { state, worst = null }: { state: EngineState; worst?: Severity | null } = $props();

  const SEV: Record<Severity, { label: string; color: string; icon: string }> = {
    high: { label: "High", color: "var(--critical)", icon: "▲" },
    medium: { label: "Medium", color: "var(--serious)", icon: "◆" },
    low: { label: "Low", color: "var(--warning)", icon: "●" },
    info: { label: "Info", color: "var(--n-dim)", icon: "○" },
  };
  const QUIET: Record<string, string> = {
    "not-installed": "Not installed",
    "not-available": "Not available",
    off: "Off",
    "not-applicable": "Not for this type",
  };
</script>

<span class="whitespace-nowrap" data-testid="engine-state" data-state={state}>
  {#if state === "clean"}
    <span aria-hidden="true" style:color="var(--cat-3)">✓</span> Clean
  {:else if state === "findings" && worst}
    <span aria-hidden="true" style:color={SEV[worst].color}>{SEV[worst].icon}</span> <strong>{SEV[worst].label}</strong>
  {:else if state === "findings"}
    <span aria-hidden="true" style:color="var(--serious)">◆</span> Findings
  {:else if state === "not-checked"}
    <span aria-hidden="true" style:color="var(--serious)">◆</span> <strong>Not checked</strong>
  {:else if state === "planned"}
    <span class="rounded-full border border-dashed border-zinc-400 px-2 py-px text-xs text-zinc-500 dark:border-zinc-600">planned</span>
  {:else}
    <span class="text-zinc-500"><span aria-hidden="true">–</span> {QUIET[state] ?? state}</span>
  {/if}
</span>
