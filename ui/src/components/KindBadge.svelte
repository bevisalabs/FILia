<script lang="ts">
  import Badge from "./Badge.svelte";
  import type { Kind } from "../lib/types";
  let { kind }: { kind: Kind } = $props();
  const map = {
    full: { label: "Identical", color: "var(--cat-1)", title: "Whole content is identical" },
    partial: { label: "Partial", color: "var(--cat-4)", title: "First bytes identical, content differs" },
    hardlink: { label: "Hardlink", color: null, title: "Same file stored once under several names" },
  } as const;
</script>

<Badge label={map[kind].label} color={map[kind].color} title={map[kind].title} />
