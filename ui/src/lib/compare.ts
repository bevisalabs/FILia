import type { FileRow, VariantView } from "./types";

/** How a file in one folder of a pair relates to the other folder. */
export type FileStatus =
  | "identical"  // identical content exists in the other folder
  | "truncated"  // this file is a truncated copy of a version in the other folder
  | "complete"   // the other folder only has a truncated copy of this file
  | "diverged"   // the other folder has a version sharing the first bytes, but it differs later
  | "only"       // nothing comparable in the other folder
  | "empty";     // 0 bytes

export const STATUS_ORDER: FileStatus[] = ["only", "complete", "truncated", "diverged", "identical", "empty"];

export function classify(
  files: FileRow[],
  other: FileRow[],
  variants: Record<string, VariantView[]>,
): Map<number, FileStatus> {
  const otherFull = new Set<number>();
  const otherVariants = new Map<number, Set<number>>();
  for (const f of other) {
    if (f.full_group !== null) otherFull.add(f.full_group);
    if (f.partial_group !== null && f.variant !== null) {
      let s = otherVariants.get(f.partial_group);
      if (!s) otherVariants.set(f.partial_group, (s = new Set()));
      s.add(f.variant);
    }
  }
  const out = new Map<number, FileStatus>();
  for (const f of files) {
    let st: FileStatus = "only";
    if (f.size === 0) st = "empty";
    else if (f.full_group !== null && otherFull.has(f.full_group)) st = "identical";
    else if (f.partial_group !== null && f.variant !== null && otherVariants.has(f.partial_group)) {
      const vs = variants[f.partial_group] ?? [];
      const mine = vs[f.variant];
      const theirs = otherVariants.get(f.partial_group)!;
      if (theirs.has(f.variant)) st = "identical";
      else if (mine && mine.prefix_of.some((l) => theirs.has(l))) st = "truncated";
      else if ([...theirs].some((t) => vs[t]?.prefix_of.includes(f.variant!))) st = "complete";
      else st = "diverged";
    }
    out.set(f.id, st);
  }
  return out;
}

export const STATUS_LABEL: Record<FileStatus, string> = {
  identical: "Identical in other",
  truncated: "Truncated copy",
  complete: "Complete version",
  diverged: "Diverged version",
  only: "Only here",
  empty: "Empty",
};

/** CSS color variable for the identity dot; null = neutral. */
export const STATUS_COLOR: Record<FileStatus, string | null> = {
  identical: "var(--cat-1)",
  truncated: "var(--cat-2)",
  complete: "var(--cat-3)",
  diverged: "var(--cat-4)",
  only: null,
  empty: null,
};
