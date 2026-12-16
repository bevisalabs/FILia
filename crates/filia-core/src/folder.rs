//! Stage 4: compare folders that contain duplicates and suggest which one to keep.

use crate::model::{
    DupGroup, FileEntry, FileId, Folder, FolderId, FolderPair, FolderRelation, GroupId, MatchKind,
    Side,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

/// Content comparison of two folders A and B (direct files only).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PairMetrics {
    pub common: u64,
    pub only_a: u64,
    pub only_b: u64,
    pub only_a_bytes: u64,
    pub only_b_bytes: u64,
    pub partial_only_a: u64,
    pub partial_only_b: u64,
    pub a_more_complete: u64,
    pub b_more_complete: u64,
}

impl PairMetrics {
    /// Files of A that have neither an identical nor a partial counterpart in B.
    pub fn strict_only_a(&self) -> u64 {
        self.only_a - self.partial_only_a
    }
    pub fn strict_only_b(&self) -> u64 {
        self.only_b - self.partial_only_b
    }
    pub fn relation(&self) -> FolderRelation {
        match (self.only_a, self.only_b) {
            (0, 0) => FolderRelation::Identical,
            (_, 0) => FolderRelation::AContainsB,
            (0, _) => FolderRelation::BContainsA,
            _ => FolderRelation::Overlap,
        }
    }
    pub fn jaccard(&self) -> f64 {
        let union = self.common + self.only_a + self.only_b;
        if union == 0 {
            0.0
        } else {
            self.common as f64 / union as f64
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suggestion {
    pub keep: Side,
    /// Human readable explanation shown to the user.
    pub reason: String,
}

/// Strategy deciding which folder of a pair is the better one to keep.
pub trait FolderScorer: Sync {
    fn suggest(&self, a: &Folder, b: &Folder, m: &PairMetrics) -> Suggestion;
}

/// Default strategy (first criterion that separates the folders wins):
/// completeness → fewer truncated versions → more unique files → more unique
/// bytes → no "backup/copy/old" naming → newer files → shorter path.
#[derive(Debug, Clone)]
pub struct DefaultScorer {
    /// Lower-case path tokens that mark a folder as the less preferable copy.
    pub penalty_tokens: Vec<String>,
}

impl Default for DefaultScorer {
    fn default() -> Self {
        let t = [
            "backup",
            "bak",
            "copy",
            "kopie",
            "old",
            "alt",
            "tmp",
            "temp",
            "duplicate",
            "dup",
            "trash",
        ];
        Self {
            penalty_tokens: t.iter().map(|s| s.to_string()).collect(),
        }
    }
}

impl DefaultScorer {
    /// Number of path components that look like a backup/copy location.
    pub fn path_penalty(&self, path: &Path) -> usize {
        path.components()
            .filter(|c| {
                let s = c.as_os_str().to_string_lossy().to_lowercase();
                let numbered = is_numbered_copy(&s);
                numbered
                    || s.split(|ch: char| !ch.is_alphanumeric())
                        .any(|tok| self.penalty_tokens.iter().any(|p| p == tok))
            })
            .count()
    }
}

/// "photos (1)", "photos (2)" …
fn is_numbered_copy(s: &str) -> bool {
    let Some(rest) = s.strip_suffix(')') else {
        return false;
    };
    let Some(open) = rest.rfind('(') else {
        return false;
    };
    let inner = &rest[open + 1..];
    !inner.is_empty() && inner.chars().all(|c| c.is_ascii_digit())
}

fn name(f: &Folder) -> String {
    f.path.to_string_lossy().into_owned()
}

fn plural(n: u64, word: &str) -> String {
    if n == 1 {
        format!("1 {word}")
    } else {
        format!("{n} {word}s")
    }
}

impl FolderScorer for DefaultScorer {
    fn suggest(&self, a: &Folder, b: &Folder, m: &PairMetrics) -> Suggestion {
        let pick = |side: Side, reason: String| Suggestion { keep: side, reason };
        let (sa, sb) = (m.strict_only_a(), m.strict_only_b());
        let truncated_note = |loser: Side| -> String {
            let n = match loser {
                Side::A => m.b_more_complete,
                Side::B => m.a_more_complete,
            };
            if n == 0 {
                String::new()
            } else {
                let verb = if n == 1 {
                    "is an incomplete version"
                } else {
                    "are incomplete versions"
                };
                format!("; {} in the other folder {verb}", plural(n, "file"))
            }
        };

        // 1. completeness: one side has everything of the other (modulo partial versions)
        if sb == 0 && (sa > 0 || m.a_more_complete > m.b_more_complete) {
            let mut r = if sa > 0 {
                format!(
                    "Keep {} – contains all {} of {} plus {} more",
                    name(a),
                    plural(m.common + m.partial_only_b, "file"),
                    name(b),
                    sa
                )
            } else {
                format!("Keep {} – same files as {}", name(a), name(b))
            };
            r.push_str(&truncated_note(Side::B));
            return pick(Side::A, r);
        }
        if sa == 0 && (sb > 0 || m.b_more_complete > m.a_more_complete) {
            let mut r = if sb > 0 {
                format!(
                    "Keep {} – contains all {} of {} plus {} more",
                    name(b),
                    plural(m.common + m.partial_only_a, "file"),
                    name(a),
                    sb
                )
            } else {
                format!("Keep {} – same files as {}", name(b), name(a))
            };
            r.push_str(&truncated_note(Side::A));
            return pick(Side::B, r);
        }

        // 2. overlap: more unique files, then more unique bytes
        if sa != sb {
            let (side, w, l, nw, nl) = if sa > sb {
                (Side::A, a, b, sa, sb)
            } else {
                (Side::B, b, a, sb, sa)
            };
            return pick(
                side,
                format!(
                    "Keep {} – partial overlap ({} in common), but it has {} not found in {} (vs. {} the other way)",
                    name(w),
                    plural(m.common, "file"),
                    plural(nw, "unique file"),
                    name(l),
                    nl
                ),
            );
        }
        if sa > 0 && m.only_a_bytes != m.only_b_bytes {
            let side = if m.only_a_bytes > m.only_b_bytes {
                Side::A
            } else {
                Side::B
            };
            let (w, l) = if side == Side::A { (a, b) } else { (b, a) };
            return pick(
                side,
                format!(
                    "Keep {} – both folders have {} unique, but its unique files are larger than those in {}",
                    name(w),
                    plural(sa, "file"),
                    name(l)
                ),
            );
        }

        // 3. tie-breakers for equivalent folders
        let identical = m.only_a == 0 && m.only_b == 0;
        let prefix = if identical {
            "Folders are identical; "
        } else {
            "Folders are equivalent; "
        };
        if m.a_more_complete != m.b_more_complete {
            let side = if m.a_more_complete > m.b_more_complete {
                Side::A
            } else {
                Side::B
            };
            let w = if side == Side::A { a } else { b };
            return pick(
                side,
                format!(
                    "{prefix}keep {} – holds more complete versions of partially matching files",
                    name(w)
                ),
            );
        }
        let (pa, pb) = (self.path_penalty(&a.path), self.path_penalty(&b.path));
        if pa != pb {
            let side = if pa < pb { Side::A } else { Side::B };
            let (w, l) = if side == Side::A { (a, b) } else { (b, a) };
            return pick(
                side,
                format!(
                    "{prefix}keep {} – {} looks like a backup/copy location",
                    name(w),
                    name(l)
                ),
            );
        }
        if a.newest_mtime != b.newest_mtime {
            let side = if a.newest_mtime > b.newest_mtime {
                Side::A
            } else {
                Side::B
            };
            let w = if side == Side::A { a } else { b };
            return pick(
                side,
                format!(
                    "{prefix}keep {} – contains the more recently modified files",
                    name(w)
                ),
            );
        }
        let (la, lb) = (a.path.as_os_str().len(), b.path.as_os_str().len());
        let side = if lb < la { Side::B } else { Side::A };
        let w = if side == Side::A { a } else { b };
        pick(side, format!("{prefix}keep {} – shorter path", name(w)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Full(GroupId),
    Unique(FileId),
}

#[derive(Default)]
struct FolderContent {
    /// content key → (count, size)
    keys: BTreeMap<Key, (u64, u64)>,
    /// partial group → variants of it present in this folder
    partial: BTreeMap<GroupId, BTreeSet<usize>>,
}

/// Builds folder pairs for all folders sharing at least one full or partial match.
pub(crate) fn analyze(
    files: &[FileEntry],
    folders: &[Folder],
    groups: &[DupGroup],
    scorer: &(impl FolderScorer + ?Sized),
) -> Vec<FolderPair> {
    let mut full_of: HashMap<FileId, GroupId> = HashMap::new();
    // file → (partial group, variant index)
    let mut variant_of: HashMap<FileId, (GroupId, usize)> = HashMap::new();
    let mut candidates: BTreeSet<(FolderId, FolderId)> = BTreeSet::new();
    let mut interesting: BTreeSet<FolderId> = BTreeSet::new();

    for g in groups {
        match g.kind {
            MatchKind::Full => full_of.extend(g.members.iter().map(|&m| (m, g.id))),
            MatchKind::Partial => {
                for (vi, v) in g.variants.iter().enumerate() {
                    variant_of.extend(v.files.iter().map(|&m| (m, (g.id, vi))));
                }
            }
            MatchKind::Hardlink => continue,
        }
        let mut fs: Vec<FolderId> = g.members.iter().map(|&m| files[m].folder).collect();
        fs.sort_unstable();
        fs.dedup();
        interesting.extend(&fs);
        for (i, &x) in fs.iter().enumerate() {
            for &y in &fs[i + 1..] {
                candidates.insert((x, y));
            }
        }
    }

    let mut content: HashMap<FolderId, FolderContent> = HashMap::new();
    for f in files
        .iter()
        .filter(|f| f.size > 0 && interesting.contains(&f.folder))
    {
        let rep = f.hardlink_of.unwrap_or(f.id);
        let key = full_of
            .get(&f.id)
            .map_or(Key::Unique(rep), |&g| Key::Full(g));
        let c = content.entry(f.folder).or_default();
        c.keys.entry(key).or_insert((0, f.size)).0 += 1;
        if let Some(&(pg, vi)) = variant_of.get(&f.id) {
            c.partial.entry(pg).or_default().insert(vi);
        }
    }

    let partial_group_of_key = |k: &Key| -> Option<GroupId> {
        let file = match *k {
            Key::Full(g) => *groups[g].members.first()?,
            Key::Unique(id) => id,
        };
        variant_of.get(&file).map(|&(pg, _)| pg)
    };
    // `x` holds a truncated copy of a version present in `y`, and that version is missing in `x`
    let has_shorter_of = |pg: GroupId, x: &BTreeSet<usize>, y: &BTreeSet<usize>| -> bool {
        let variants = &groups[pg].variants;
        x.iter().any(|&v| {
            !y.contains(&v)
                && variants[v]
                    .prefix_of
                    .iter()
                    .any(|l| y.contains(l) && !x.contains(l))
        })
    };

    let empty = FolderContent::default();
    let mut pairs = Vec::with_capacity(candidates.len());
    for (a, b) in candidates {
        let ca = content.get(&a).unwrap_or(&empty);
        let cb = content.get(&b).unwrap_or(&empty);
        let mut m = PairMetrics::default();
        let mut touched_partials: BTreeSet<GroupId> = BTreeSet::new();
        let all_keys: BTreeSet<&Key> = ca.keys.keys().chain(cb.keys.keys()).collect();
        for k in all_keys {
            let (na, size_a) = ca.keys.get(k).copied().unwrap_or((0, 0));
            let (nb, size_b) = cb.keys.get(k).copied().unwrap_or((0, 0));
            let size = size_a.max(size_b);
            let common = na.min(nb);
            m.common += common;
            let (sa, sb) = (na - common, nb - common);
            let pg = partial_group_of_key(k);
            if sa > 0 {
                m.only_a += sa;
                m.only_a_bytes += sa * size;
                if let Some(g) = pg.filter(|g| cb.partial.contains_key(g)) {
                    m.partial_only_a += sa;
                    touched_partials.insert(g);
                }
            }
            if sb > 0 {
                m.only_b += sb;
                m.only_b_bytes += sb * size;
                if let Some(g) = pg.filter(|g| ca.partial.contains_key(g)) {
                    m.partial_only_b += sb;
                    touched_partials.insert(g);
                }
            }
        }
        for g in touched_partials {
            let (va, vb) = (&ca.partial[&g], &cb.partial[&g]);
            match (has_shorter_of(g, vb, va), has_shorter_of(g, va, vb)) {
                (true, false) => m.a_more_complete += 1,
                (false, true) => m.b_more_complete += 1,
                _ => {} // diverged versions (edited files) or both directions
            }
        }
        let s = scorer.suggest(&folders[a], &folders[b], &m);
        pairs.push(FolderPair {
            a,
            b,
            relation: m.relation(),
            common: m.common,
            only_a: m.only_a,
            only_b: m.only_b,
            partial_only_a: m.partial_only_a,
            partial_only_b: m.partial_only_b,
            a_more_complete: m.a_more_complete,
            b_more_complete: m.b_more_complete,
            jaccard: m.jaccard(),
            keep: s.keep,
            keep_folder: if s.keep == Side::A { a } else { b },
            reason: s.reason,
        });
    }
    pairs
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn folder(id: usize, p: &str, mtime: i64) -> Folder {
        Folder {
            id,
            path: PathBuf::from(p),
            file_count: 0,
            total_bytes: 0,
            newest_mtime: Some(mtime),
        }
    }

    #[test]
    fn path_penalty_detects_backup_names() {
        let s = DefaultScorer::default();
        assert_eq!(s.path_penalty(Path::new("/home/u/Photos")), 0);
        assert_eq!(
            s.path_penalty(Path::new("/home/u/Golden Photos")),
            0,
            "'old' inside a word is no penalty"
        );
        assert_eq!(s.path_penalty(Path::new("/home/u/Photos - Copy")), 1);
        assert_eq!(s.path_penalty(Path::new("/home/u/Photos (2)")), 1);
        assert_eq!(s.path_penalty(Path::new("/mnt/backup/old_photos")), 2);
        assert_eq!(s.path_penalty(Path::new("/x/Kopie von Musik")), 1);
    }

    #[test]
    fn superset_wins_over_everything() {
        let s = DefaultScorer::default();
        let a = folder(0, "/backup/old/Photos", 1);
        let b = folder(1, "/Photos", 99);
        let m = PairMetrics {
            common: 10,
            only_a: 2,
            only_a_bytes: 20,
            ..Default::default()
        };
        let sug = s.suggest(&a, &b, &m);
        assert_eq!(sug.keep, Side::A);
        assert!(sug.reason.contains("plus 2 more"), "{}", sug.reason);
    }

    #[test]
    fn truncated_copies_decide_otherwise_equal_folders() {
        let s = DefaultScorer::default();
        let a = folder(0, "/a", 1);
        let b = folder(1, "/b", 1);
        let m = PairMetrics {
            common: 5,
            only_a: 1,
            only_b: 1,
            partial_only_a: 1,
            partial_only_b: 1,
            b_more_complete: 1,
            ..Default::default()
        };
        assert_eq!(s.suggest(&a, &b, &m).keep, Side::B);
        assert_eq!(m.relation(), FolderRelation::Overlap);
    }

    #[test]
    fn identical_folders_use_tie_breakers() {
        let s = DefaultScorer::default();
        let m = PairMetrics {
            common: 3,
            ..Default::default()
        };
        let a = folder(0, "/Music copy", 5);
        let b = folder(1, "/Music", 1);
        assert_eq!(s.suggest(&a, &b, &m).keep, Side::B, "naming penalty");
        let a = folder(0, "/x/Music", 5);
        let b = folder(1, "/y/Music", 1);
        assert_eq!(s.suggest(&a, &b, &m).keep, Side::A, "newer files");
        let a = folder(0, "/long/Music", 1);
        let b = folder(1, "/Music", 1);
        assert_eq!(s.suggest(&a, &b, &m).keep, Side::B, "shorter path");
    }

    #[test]
    fn jaccard_and_relation() {
        let m = PairMetrics {
            common: 6,
            only_a: 2,
            only_b: 2,
            ..Default::default()
        };
        assert!((m.jaccard() - 0.6).abs() < 1e-9);
        assert_eq!(m.relation(), FolderRelation::Overlap);
        assert_eq!(
            PairMetrics {
                common: 1,
                only_b: 1,
                ..Default::default()
            }
            .relation(),
            FolderRelation::BContainsA
        );
    }
}
