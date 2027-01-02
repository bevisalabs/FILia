use crate::error::{Error, Result};
use crate::paths::from_bytes;
use crate::schema::{MIN_READ_VERSION, SCHEMA_VERSION};
use crate::view::*;
use base64::Engine as _;
use filia_core::{
    Change, Changes, Coverage, CoverageCounts, CoverageLevel, Digest, DupGroup, Evidence,
    FileCoverage, FileEntry, Finding, Folder, FolderPair, FolderRelation, Inspection, MatchKind,
    Move, MoveKind, Removed, RuleInfo, ScanIssue, ScanReport, Severity, Side, Stats, Variant,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, params};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const MAX_LIMIT: u64 = 500;
/// Files listed per side in a folder comparison.
const MAX_PAIR_FILES: u64 = 10_000;

/// A result file opened read-only.
pub struct Store {
    conn: Connection,
    version: u32,
    /// The private copy `conn` reads, for [`Store::open_snapshot`]. Declared
    /// after `conn` so the connection is closed before the copy is deleted.
    _snapshot: Option<tempfile::TempPath>,
}

const FILE_COLS: &str = "f.id, f.display, f.folder_id, f.size, f.mtime, f.full_md5, f.full_dup,
    f.partial_dup, f.full_group, f.partial_group, f.variant, f.truncated_of, t.display, f.hardlink_of";
const FILE_FROM: &str = "files f LEFT JOIN files t ON t.id = f.truncated_of";

const GROUP_COLS: &str = "g.id, g.kind,
    COALESCE(g.size, (SELECT MAX(v.size) FROM variants v WHERE v.group_id = g.id), 0),
    g.member_count, g.reclaimable_bytes, g.truncated_count, g.first_path";

const TILE_SELECT: &str = "SELECT f.id, f.display, f.size, f.full_group, f.partial_group, f.variant,
        f.truncated_of, t.size, g.member_count,
        CASE WHEN f.partial_group IS NULL THEN NULL ELSE
          (SELECT COUNT(*) FROM files x WHERE x.partial_group = f.partial_group AND x.variant = f.variant) END,
        CASE WHEN f.partial_group IS NULL THEN 0 ELSE
          EXISTS(SELECT 1 FROM variant_prefix_of p WHERE p.group_id = f.partial_group AND p.longer = f.variant) END
     FROM files f LEFT JOIN files t ON t.id = f.truncated_of LEFT JOIN groups g ON g.id = f.full_group";

/// A tile and its display path (for sorting).
fn tile_row(r: &Row<'_>) -> rusqlite::Result<(String, TileFile)> {
    let (id, display, size) = (u(r, 0)?, r.get::<_, String>(1)?, u(r, 2)?);
    let (full, partial, variant) = (ou(r, 3)?, ou(r, 4)?, ou(r, 5)?);
    let (trunc_of, longest) = (ou(r, 6)?, ou(r, 7)?);
    let members = ou(r, 8)?;
    let in_variant = ou(r, 9)?;
    let is_longer: bool = r.get(10)?;
    let key = match (partial, variant, full) {
        (Some(p), Some(v), _) => format!("p{p}.{v}"),
        (_, _, Some(g)) => format!("g{g}"),
        _ => format!("u{id}"),
    };
    let trunc_pct = trunc_of
        .and(longest)
        .filter(|&l| l > 0)
        .map(|l| (size * 100 / l).max(1));
    let complete = is_longer && trunc_pct.is_none();
    let tile = TileFile {
        id,
        name: file_name(&display).to_string(),
        size,
        key,
        copies: in_variant.or(members).unwrap_or(1).max(1),
        trunc_pct,
        complete,
        other_version: partial.is_some() && trunc_pct.is_none() && !complete,
    };
    Ok((display, tile))
}

const PAIR_COLS: &str = "p.id,
    fa.id, fa.display, fa.file_count, fa.total_bytes, fa.newest_mtime,
    fb.id, fb.display, fb.file_count, fb.total_bytes, fb.newest_mtime,
    p.relation, p.common, p.only_a, p.only_b, p.partial_only_a, p.partial_only_b,
    p.a_more_complete, p.b_more_complete, p.jaccard, p.keep, p.keep_folder, p.reason";
const PAIR_FROM: &str =
    "folder_pairs p JOIN folders fa ON fa.id = p.a JOIN folders fb ON fb.id = p.b";

fn u(row: &Row<'_>, i: usize) -> rusqlite::Result<u64> {
    row.get::<_, i64>(i).map(|v| v as u64)
}
fn ou(row: &Row<'_>, i: usize) -> rusqlite::Result<Option<u64>> {
    row.get::<_, Option<i64>>(i).map(|v| v.map(|x| x as u64))
}

fn file_row(r: &Row<'_>) -> rusqlite::Result<FileRow> {
    Ok(FileRow {
        id: u(r, 0)?,
        path: r.get(1)?,
        folder_id: u(r, 2)?,
        size: u(r, 3)?,
        mtime: r.get(4)?,
        full_md5: r.get(5)?,
        full_dup: r.get(6)?,
        partial_dup: r.get(7)?,
        full_group: ou(r, 8)?,
        partial_group: ou(r, 9)?,
        variant: ou(r, 10)?,
        truncated_of: ou(r, 11)?,
        truncated_of_path: r.get(12)?,
        hardlink_of: ou(r, 13)?,
    })
}

fn group_row(r: &Row<'_>) -> rusqlite::Result<GroupRow> {
    Ok(GroupRow {
        id: u(r, 0)?,
        kind: r.get(1)?,
        size: u(r, 2)?,
        member_count: u(r, 3)?,
        reclaimable_bytes: u(r, 4)?,
        truncated_count: u(r, 5)?,
        first_path: r.get(6)?,
    })
}

fn pair_row(r: &Row<'_>) -> rusqlite::Result<PairRow> {
    let folder = |o: usize| -> rusqlite::Result<FolderRef> {
        Ok(FolderRef {
            id: u(r, o)?,
            path: r.get(o + 1)?,
            file_count: u(r, o + 2)?,
            total_bytes: u(r, o + 3)?,
            newest_mtime: r.get(o + 4)?,
        })
    };
    Ok(PairRow {
        id: u(r, 0)?,
        a: folder(1)?,
        b: folder(6)?,
        relation: r.get(11)?,
        common: u(r, 12)?,
        only_a: u(r, 13)?,
        only_b: u(r, 14)?,
        partial_only_a: u(r, 15)?,
        partial_only_b: u(r, 16)?,
        a_more_complete: u(r, 17)?,
        b_more_complete: u(r, 18)?,
        jaccard: r.get(19)?,
        keep: r.get(20)?,
        keep_folder: u(r, 21)?,
        reason: r.get(22)?,
    })
}

/// `LIKE` pattern for a user-supplied substring, with wildcards escaped.
fn like_pattern(q: &Option<String>) -> Option<String> {
    let q = q.as_deref()?.trim();
    if q.is_empty() {
        return None;
    }
    let mut p = String::with_capacity(q.len() + 2);
    p.push('%');
    for c in q.chars() {
        if matches!(c, '%' | '_' | '\\') {
            p.push('\\');
        }
        p.push(c);
    }
    p.push('%');
    Some(p)
}

fn clamp_limit(l: u64) -> i64 {
    l.clamp(1, MAX_LIMIT) as i64
}

impl Store {
    /// Opens a result file read-only and checks its schema version.
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.execute_batch("PRAGMA query_only = 1;")?;
        // the background Android phase updates a result in place: wait out its short writes
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        let found: Option<String> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);
        let version = found
            .as_deref()
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|v| (MIN_READ_VERSION..=SCHEMA_VERSION).contains(v));
        let Some(version) = version else {
            return Err(Error::Schema {
                found,
                expected: SCHEMA_VERSION,
            });
        };
        Ok(Self {
            conn,
            version,
            _snapshot: None,
        })
    }

    /// Opens a private copy of `path`, deleted when the store is dropped.
    /// The file at `path` is not kept open, so it can be replaced while the
    /// copy is read: Windows refuses to rename a file over one that is open.
    pub fn open_snapshot(path: &Path) -> Result<Self> {
        let tmp = tempfile::Builder::new().prefix("filia-view-").tempfile()?;
        let tmp = tmp.into_temp_path();
        std::fs::copy(path, &tmp)?;
        let mut store = Self::open(&tmp)?;
        store._snapshot = Some(tmp);
        Ok(store)
    }

    /// How `filia serve` opens a result file that a rescan may replace: on
    /// Windows a private copy ([`Store::open_snapshot`]), elsewhere the file.
    pub fn open_replaceable(path: &Path) -> Result<Self> {
        if cfg!(windows) {
            Self::open_snapshot(path)
        } else {
            Self::open(path)
        }
    }

    /// Layout version of the opened file.
    pub fn version(&self) -> u32 {
        self.version
    }

    fn meta_opt(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    fn json_meta<T: serde::de::DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        self.meta_opt(key)?
            .map(|v| serde_json::from_str(&v).map_err(|e| Error::Corrupt(format!("{key}: {e}"))))
            .transpose()
    }

    fn display_list(&self, table: &str) -> Result<Vec<String>> {
        if self.version < 2 && table != "roots" {
            return Ok(Vec::new());
        }
        let mut st = self
            .conn
            .prepare(&format!("SELECT display FROM {table} ORDER BY id"))?;
        let v = st
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(v)
    }

    fn path_list(&self, table: &str) -> Result<Vec<std::path::PathBuf>> {
        if self.version < 2 && table != "roots" {
            return Ok(Vec::new());
        }
        let mut st = self
            .conn
            .prepare(&format!("SELECT path FROM {table} ORDER BY id"))?;
        let v = st
            .query_map([], |r| r.get::<_, Vec<u8>>(0))?
            .map(|b| b.map(|b| from_bytes(&b)))
            .collect::<rusqlite::Result<_>>()?;
        Ok(v)
    }

    /// The configuration stored with the result; `None` for results of FILia
    /// 0.1, which did not record it.
    pub fn config_record(&self) -> Result<Option<filia_core::ConfigRecord>> {
        let Some(toml) = self.meta_opt("config.toml")? else {
            return Ok(None);
        };
        Ok(Some(filia_core::ConfigRecord {
            toml,
            sha256: self.meta_opt("config.sha256")?.unwrap_or_default(),
            inspect_sha256: self.meta_opt("config.inspect_sha256")?.unwrap_or_default(),
            source: self
                .json_meta("config.source")?
                .unwrap_or(filia_core::ConfigSource {
                    kind: "unknown".into(),
                    path: None,
                    sha256: None,
                    overrides: Vec::new(),
                }),
        }))
    }

    /// The stored configuration for display, with its values as JSON.
    pub fn config_view(&self) -> Result<Option<ConfigView>> {
        let Some(c) = self.config_record()? else {
            return Ok(None);
        };
        let values = toml::from_str::<toml::Table>(&c.toml)
            .ok()
            .and_then(|t| serde_json::to_value(t).ok())
            .unwrap_or(serde_json::Value::Null);
        Ok(Some(ConfigView {
            toml: c.toml,
            values,
            sha256: c.sha256,
            inspect_sha256: c.inspect_sha256,
            source: c.source,
        }))
    }

    /// Counts of the inspection add-on, if it ran.
    pub fn inspection_summary(&self) -> Result<Option<InspectionSummary>> {
        #[derive(serde::Deserialize)]
        struct M {
            rulesets: Vec<String>,
            inspected: u64,
            reused: u64,
            #[serde(default)]
            covered: Option<CoverageCounts>,
        }
        let Some(m) = self.json_meta::<M>("inspection")? else {
            return Ok(None);
        };
        let mut by_severity: BTreeMap<String, u64> = ["high", "medium", "low", "info"]
            .iter()
            .map(|s| (s.to_string(), 0))
            .collect();
        let mut st = self
            .conn
            .prepare("SELECT severity, COUNT(*) FROM findings GROUP BY severity")?;
        for r in st.query_map([], |r| Ok((r.get::<_, String>(0)?, u(r, 1)?)))? {
            let (k, n) = r?;
            by_severity.insert(k, n);
        }
        let total = by_severity.values().sum();
        let files: u64 =
            self.conn
                .query_row("SELECT COUNT(DISTINCT file_id) FROM findings", [], |r| {
                    u(r, 0)
                })?;
        let counts: BTreeMap<String, u64> = {
            let mut st = self
                .conn
                .prepare("SELECT rule, COUNT(*) FROM findings GROUP BY rule")?;
            st.query_map([], |r| Ok((r.get::<_, String>(0)?, u(r, 1)?)))?
                .collect::<rusqlite::Result<_>>()?
        };
        let rules = self
            .inspection_rules()?
            .into_iter()
            .map(|rule| RuleCount {
                count: counts.get(&rule.id).copied().unwrap_or(0),
                rule,
            })
            .collect();
        Ok(Some(InspectionSummary {
            rulesets: m.rulesets,
            inspected: m.inspected,
            reused: m.reused,
            covered: m.covered,
            total,
            files,
            by_severity,
            rules,
        }))
    }

    fn inspection_rules(&self) -> Result<Vec<RuleInfo>> {
        if self.version < 3 {
            return Ok(Vec::new());
        }
        let mut st = self.conn.prepare(
            "SELECT id, severity, title, description, refs, ruleset FROM inspection_rules
             ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 WHEN 'low' THEN 2 ELSE 3 END, id",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, sev, title, description, refs, ruleset) = row?;
            out.push(RuleInfo {
                id,
                severity: Severity::parse(&sev).ok_or_else(|| Error::Corrupt("severity".into()))?,
                title,
                description,
                references: serde_json::from_str(&refs)
                    .map_err(|e| Error::Corrupt(e.to_string()))?,
                ruleset,
            });
        }
        Ok(out)
    }

    /// Findings of the inspection add-on, highest severity first.
    pub fn findings(&self, q: &FindingQuery) -> Result<Page<FindingRow>> {
        if self.version < 3 {
            return Ok(Page {
                total: 0,
                offset: q.offset,
                items: vec![],
            });
        }
        let sev = q.severity.as_deref().filter(|s| !s.is_empty());
        let (exact, at_least) = match sev {
            None => (None, None),
            Some(s) => match s.strip_prefix("atleast-") {
                Some(min) => (None, Some(min)),
                None => (Some(s), None),
            },
        };
        let rank = |s: &str| -> Result<i64> {
            Severity::parse(s)
                .map(|x| 3 - x as i64)
                .ok_or_else(|| Error::InvalidQuery(format!("unknown severity {s:?}")))
        };
        if let Some(s) = exact {
            rank(s)?;
        }
        let max_rank = at_least.map(rank).transpose()?;
        let like = like_pattern(&q.q);
        let rule = q.rule.as_deref().filter(|r| !r.is_empty());
        let from = "findings x JOIN files f ON f.id = x.file_id LEFT JOIN inspection_rules r ON r.id = x.rule
             WHERE (?1 IS NULL OR x.severity = ?1) AND (?2 IS NULL OR x.sev_rank <= ?2)
               AND (?3 IS NULL OR x.rule = ?3)
               AND (?4 IS NULL OR f.display LIKE ?4 ESCAPE '\\' OR x.detail LIKE ?4 ESCAPE '\\')";
        let total: u64 = self.conn.query_row(
            &format!("SELECT COUNT(*) FROM {from}"),
            params![exact, max_rank, rule, like],
            |r| u(r, 0),
        )?;
        let mut st = self.conn.prepare(&format!(
            "SELECT {FINDING_COLS}, {}
             FROM {from} ORDER BY x.sev_rank, x.rule, f.display LIMIT ?5 OFFSET ?6",
            self.has_evidence_col()
        ))?;
        let items = st
            .query_map(
                params![
                    exact,
                    max_rank,
                    rule,
                    like,
                    clamp_limit(q.limit),
                    q.offset as i64
                ],
                finding_row,
            )?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Page {
            total,
            offset: q.offset,
            items,
        })
    }

    /// `x.ev_bytes IS NOT NULL`, for layouts that have the column.
    fn has_evidence_col(&self) -> &'static str {
        if self.version >= 4 {
            "x.ev_bytes IS NOT NULL"
        } else {
            "0"
        }
    }

    /// One finding by its id, with the bytes behind it (schema 4 and later).
    pub fn finding(&self, id: u64) -> Result<Option<(FindingRow, Option<Evidence>)>> {
        if self.version < 3 {
            return Ok(None);
        }
        let ev = if self.version >= 4 {
            "x.ev_location, x.ev_offset, x.ev_bytes, x.ev_start, x.ev_len"
        } else {
            "NULL, NULL, NULL, NULL, NULL"
        };
        Ok(self
            .conn
            .query_row(
                &format!(
                    "SELECT {FINDING_COLS}, {}, {ev}
                     FROM findings x JOIN files f ON f.id = x.file_id LEFT JOIN inspection_rules r ON r.id = x.rule
                     WHERE x.id = ?1",
                    self.has_evidence_col()
                ),
                [id as i64],
                |r| Ok((finding_row(r)?, evidence_at(r, 10)?)),
            )
            .optional()?)
    }

    fn all_findings(&self) -> Result<Vec<FindingRow>> {
        let mut out = Vec::new();
        let mut q = FindingQuery {
            limit: MAX_LIMIT,
            ..Default::default()
        };
        loop {
            let page = self.findings(&q)?;
            let n = page.items.len() as u64;
            out.extend(page.items);
            q.offset += n;
            if n == 0 || q.offset >= page.total {
                return Ok(out);
            }
        }
    }

    fn load_inspection(&self) -> Result<Option<Inspection>> {
        #[derive(serde::Deserialize)]
        struct M {
            rulesets: Vec<String>,
            inspected: u64,
            reused: u64,
        }
        let Some(m) = self.json_meta::<M>("inspection")? else {
            return Ok(None);
        };
        let ev = if self.version >= 4 {
            "ev_location, ev_offset, ev_bytes, ev_start, ev_len"
        } else {
            "NULL, NULL, NULL, NULL, NULL"
        };
        let mut st = self.conn.prepare(&format!(
            "SELECT file_id, rule, severity, detail, offset, {ev} FROM findings ORDER BY id"
        ))?;
        let findings = st
            .query_map([], |r| {
                Ok((
                    u(r, 0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    ou(r, 4)?,
                    evidence_at(r, 5)?,
                ))
            })?
            .map(|row| {
                let (file, rule, sev, detail, offset, evidence) = row?;
                Ok(Finding {
                    file: file as usize,
                    rule,
                    severity: Severity::parse(&sev)
                        .ok_or_else(|| Error::Corrupt("severity".into()))?,
                    detail,
                    offset,
                    evidence,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let coverage = self.coverage()?;
        Ok(Some(Inspection {
            rulesets: m.rulesets,
            inspected: m.inspected,
            reused: m.reused,
            findings,
            rules: self.inspection_rules()?,
            covered: CoverageCounts::of(&coverage),
            coverage,
        }))
    }

    /// How far every inspected file was looked at, by file id (empty for
    /// results written before schema 5).
    pub fn coverage(&self) -> Result<Vec<FileCoverage>> {
        if self.version < 5 {
            return Ok(Vec::new());
        }
        let mut st = self.conn.prepare(
            "SELECT file_id, level, stages, content, inside, reasons FROM coverage ORDER BY file_id",
        )?;
        st.query_map([], |r| {
            Ok((
                u(r, 0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
                u(r, 4)?,
                r.get::<_, String>(5)?,
            ))
        })?
        .map(|row| {
            let (file, level, stages, content, inside, reasons) = row?;
            Ok(FileCoverage {
                file: file as usize,
                coverage: Coverage {
                    level: CoverageLevel::parse(&level)
                        .ok_or_else(|| Error::Corrupt("coverage level".into()))?,
                    stages: stages
                        .split(',')
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect(),
                    content,
                    inside,
                    reasons: serde_json::from_str(&reasons)
                        .map_err(|_| Error::Corrupt("coverage reasons".into()))?,
                },
            })
        })
        .collect()
    }

    /// Change counts of a rescan.
    pub fn change_summary(&self) -> Result<Option<ChangeSummary>> {
        self.json_meta("changes")
    }

    /// New, modified, moved and removed files of a rescan, sorted by path.
    pub fn changes(&self, q: &ChangeQuery) -> Result<Page<ChangeRow>> {
        let kind = q.kind.as_deref().filter(|k| !k.is_empty());
        if let Some(k) = kind
            && !["new", "modified", "moved", "removed"].contains(&k)
        {
            return Err(Error::InvalidQuery(format!("unknown change kind {k:?}")));
        }
        if self.version < 2 {
            return Ok(Page {
                total: 0,
                offset: q.offset,
                items: vec![],
            });
        }
        let like = like_pattern(&q.q);
        let from = "(SELECT f.change AS kind, f.display AS path, m.from_display AS from_path,
                    m.how AS how, f.size AS size, f.id AS file_id
                FROM files f LEFT JOIN moves m ON m.file_id = f.id
                WHERE f.change IN ('new', 'modified', 'moved')
             UNION ALL
             SELECT 'removed', display, NULL, NULL, size, NULL FROM removed)
             WHERE (?1 IS NULL OR kind = ?1)
               AND (?2 IS NULL OR path LIKE ?2 ESCAPE '\\' OR from_path LIKE ?2 ESCAPE '\\')";
        let total: u64 = self.conn.query_row(
            &format!("SELECT COUNT(*) FROM {from}"),
            params![kind, like],
            |r| u(r, 0),
        )?;
        let limit = q.limit.min(MAX_LIMIT);
        let mut st = self.conn.prepare(&format!(
            "SELECT kind, path, from_path, how, size, file_id FROM {from}
             ORDER BY path, kind LIMIT ?3 OFFSET ?4"
        ))?;
        let items = st
            .query_map(
                params![kind, like, limit as i64, q.offset as i64],
                change_row,
            )?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Page {
            total,
            offset: q.offset,
            items,
        })
    }

    fn all_changes(&self) -> Result<Vec<ChangeRow>> {
        let mut out = Vec::new();
        let mut q = ChangeQuery {
            limit: MAX_LIMIT,
            ..Default::default()
        };
        loop {
            let page = self.changes(&q)?;
            let n = page.items.len() as u64;
            out.extend(page.items);
            q.offset += n;
            if n == 0 || q.offset >= page.total {
                return Ok(out);
            }
        }
    }

    fn meta(&self, key: &str) -> Result<String> {
        self.conn
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?
            .ok_or_else(|| Error::Corrupt(format!("meta key {key} missing")))
    }

    fn meta_u64(&self, key: &str) -> Result<u64> {
        self.meta(key)?
            .parse()
            .map_err(|_| Error::Corrupt(format!("meta key {key} invalid")))
    }

    pub fn stats(&self) -> Result<Stats> {
        serde_json::from_str(&self.meta("stats")?).map_err(|e| Error::Corrupt(e.to_string()))
    }

    fn roots_display(&self) -> Result<Vec<String>> {
        let mut st = self.conn.prepare("SELECT display FROM roots ORDER BY id")?;
        let v = st
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(v)
    }

    pub fn overview(&self) -> Result<Overview> {
        let top_groups = self
            .groups(&GroupQuery {
                kind: Some("full".into()),
                limit: 10,
                ..Default::default()
            })?
            .items;
        let top_pairs = self
            .pairs(&PairQuery {
                limit: 10,
                ..Default::default()
            })?
            .items;
        Ok(Overview {
            tool_version: self.meta("tool_version")?,
            hasher: self.meta("hasher")?,
            prefix_size: self.meta_u64("prefix_size")?,
            created_unix: self.meta_u64("created_unix")?,
            started_ns: self.meta_opt("started_ns")?.and_then(|v| v.parse().ok()),
            finished_ns: self.meta_opt("finished_ns")?.and_then(|v| v.parse().ok()),
            config: self.config_view()?,
            roots: self.roots_display()?,
            exclude: self.json_meta("exclude")?.unwrap_or_default(),
            ignore_files: self.display_list("ignore_files")?,
            stats: self.stats()?,
            changes: self.change_summary()?,
            inspection: self.inspection_summary()?,
            top_groups,
            top_pairs,
            sandbox: self.sandbox_view()?,
            check: self.json_meta("check")?,
        })
    }

    /// Phase 5 as stored, with the paths of its files.
    pub fn sandbox_view(&self) -> Result<Option<crate::view::SandboxView>> {
        let Some(p) = self.json_meta::<filia_core::SandboxPhase>("sandbox")? else {
            return Ok(None);
        };
        let mut files = Vec::new();
        for f in p.files.iter().take(crate::view::SandboxView::MAX_FILES) {
            let path = self
                .file_location(f.file as u64)?
                .map(|l| l.display)
                .unwrap_or_default();
            files.push(crate::view::SandboxFileRow {
                file_id: f.file as u64,
                path,
                reason: f.reason.clone(),
                outcome: f.outcome.clone(),
                android: f.android.clone(),
            });
        }
        let mut pictures = Vec::new();
        for f in p.files.iter().filter(|f| !f.artifacts.is_empty()) {
            let path = self
                .file_location(f.file as u64)?
                .map(|l| l.display)
                .unwrap_or_default();
            let items = f
                .artifacts
                .iter()
                .map(|a| {
                    let (analysis, index) = a.analysis_and_index();
                    crate::view::PictureView {
                        // only an id this file really holds
                        id: a.id.filter(|&id| self.has_artifact(id, f.file as u64)),
                        name: a.name.clone(),
                        analysis,
                        index,
                        label: a.label.clone(),
                        rate: a.rate,
                        ms: a.ms,
                        size: a.size,
                        note: a.note.clone(),
                        path: a.path.clone(),
                        data: None,
                    }
                })
                .collect();
            pictures.push(crate::view::FilePictures {
                file_id: f.file as u64,
                path,
                items,
            });
        }
        Ok(Some(crate::view::SandboxView {
            select: p.select,
            selection: p.selection,
            status: p.status,
            message: p.message,
            matched: p.matched,
            total: p.files.len() as u64,
            files,
            pictures,
            android: p.android,
        }))
    }

    fn has_artifact(&self, id: u64, file: u64) -> bool {
        self.version >= 6
            && self
                .conn
                .query_row(
                    "SELECT 1 FROM artifacts WHERE id = ?1 AND file_id = ?2",
                    params![id as i64, file as i64],
                    |_| Ok(()),
                )
                .optional()
                .ok()
                .flatten()
                .is_some()
    }

    /// One picture of phase 5 by its id (`/api/artifacts/ID`): its media type and bytes. Only
    /// PNG is ever stored; anything else (a damaged or foreign file) is `None`, as is an
    /// unknown id or a result older than layout 6.
    pub fn artifact(&self, id: u64) -> Result<Option<crate::view::Artifact>> {
        if self.version < 6 {
            return Ok(None);
        }
        let row: Option<(i64, String, String, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT file_id, name, mime, bytes FROM artifacts WHERE id = ?1",
                [i64::try_from(id).unwrap_or(-1)],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        Ok(row.and_then(|(file, name, mime, bytes)| {
            (mime == "image/png"
                && bytes.starts_with(crate::write::PNG_MAGIC)
                && bytes.len() <= filia_core::SandboxArtifact::MAX_BYTES)
                .then_some(crate::view::Artifact {
                    file_id: file as u64,
                    name,
                    mime,
                    bytes,
                })
        }))
    }

    /// The phase 5 record with the pictures' bytes back in it (so a result written again, e.g.
    /// by a rescan, keeps them).
    fn load_sandbox(&self) -> Result<Option<filia_core::SandboxPhase>> {
        let Some(mut p) = self.json_meta::<filia_core::SandboxPhase>("sandbox")? else {
            return Ok(None);
        };
        for f in &mut p.files {
            for a in &mut f.artifacts {
                if let Some(id) = a.id
                    && let Some(x) = self.artifact(id)?
                    && x.file_id == f.file as u64
                {
                    a.bytes = x.bytes;
                } else {
                    a.id = None;
                }
            }
        }
        Ok(Some(p))
    }

    pub fn groups(&self, q: &GroupQuery) -> Result<Page<GroupRow>> {
        let (kind, truncated_only) = match q.kind.as_deref().filter(|k| !k.is_empty()) {
            None => (None, false),
            Some("truncated") => (Some("partial"), true),
            Some(k) => match MatchKind::parse(k) {
                Some(k) => (Some(k.as_str()), false),
                None => return Err(Error::InvalidQuery(format!("unknown kind {k:?}"))),
            },
        };
        let order = match q.sort.as_deref().unwrap_or("reclaimable") {
            "reclaimable" => "g.reclaimable_bytes DESC, 3 DESC",
            "size" => "3 DESC",
            "members" => "g.member_count DESC, 3 DESC",
            "path" => "g.first_path ASC",
            s => return Err(Error::InvalidQuery(format!("unknown sort {s:?}"))),
        };
        let filter = "(?1 IS NULL OR g.kind = ?1)
            AND (?2 = 0 OR g.truncated_count > 0)
            AND (?3 IS NULL OR EXISTS (SELECT 1 FROM group_members m JOIN files f ON f.id = m.file_id
                 WHERE m.group_id = g.id AND f.display LIKE ?3 ESCAPE '\\'))";
        let pattern = like_pattern(&q.q);
        let total: i64 = self.conn.query_row(
            &format!("SELECT COUNT(*) FROM groups g WHERE {filter}"),
            params![kind, truncated_only, pattern],
            |r| r.get(0),
        )?;
        let mut st = self.conn.prepare(&format!(
            "SELECT {GROUP_COLS} FROM groups g WHERE {filter} ORDER BY {order}, g.id LIMIT ?4 OFFSET ?5"
        ))?;
        let items = st
            .query_map(
                params![
                    kind,
                    truncated_only,
                    pattern,
                    clamp_limit(q.limit),
                    q.offset as i64
                ],
                group_row,
            )?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Page {
            total: total as u64,
            offset: q.offset,
            items,
        })
    }

    fn variants(&self, group: u64) -> Result<Vec<VariantView>> {
        let mut st = self
            .conn
            .prepare("SELECT idx, size, full_md5 FROM variants WHERE group_id = ?1 ORDER BY idx")?;
        let mut vs: Vec<VariantView> = st
            .query_map([group as i64], |r| {
                Ok(VariantView {
                    idx: u(r, 0)?,
                    size: u(r, 1)?,
                    full_md5: r.get(2)?,
                    files: vec![],
                    prefix_of: vec![],
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        let mut st = self
            .conn
            .prepare("SELECT variant, id FROM files WHERE partial_group = ?1 ORDER BY id")?;
        for row in st.query_map([group as i64], |r| Ok((u(r, 0)?, u(r, 1)?)))? {
            let (v, f) = row?;
            if let Some(vv) = vs.get_mut(v as usize) {
                vv.files.push(f);
            }
        }
        let mut st = self
            .conn
            .prepare("SELECT shorter, longer FROM variant_prefix_of WHERE group_id = ?1 ORDER BY shorter, longer")?;
        for row in st.query_map([group as i64], |r| Ok((u(r, 0)?, u(r, 1)?)))? {
            let (s, l) = row?;
            if let Some(vv) = vs.get_mut(s as usize) {
                vv.prefix_of.push(l);
            }
        }
        Ok(vs)
    }

    pub fn group(&self, id: u64) -> Result<Option<GroupDetail>> {
        let Some(group) = self
            .conn
            .query_row(
                &format!("SELECT {GROUP_COLS} FROM groups g WHERE g.id = ?1"),
                [id as i64],
                group_row,
            )
            .optional()?
        else {
            return Ok(None);
        };
        let mut st = self.conn.prepare(&format!(
            "SELECT {FILE_COLS} FROM {FILE_FROM}
             WHERE f.id IN (SELECT file_id FROM group_members WHERE group_id = ?1) ORDER BY f.display"
        ))?;
        let members = st
            .query_map([id as i64], file_row)?
            .collect::<rusqlite::Result<_>>()?;
        let variants = if group.kind == "partial" {
            self.variants(id)?
        } else {
            vec![]
        };
        Ok(Some(GroupDetail {
            group,
            members,
            variants,
        }))
    }

    pub fn pairs(&self, q: &PairQuery) -> Result<Page<PairRow>> {
        let relations: Vec<&str> = match q.relation.as_deref().filter(|r| !r.is_empty()) {
            None => vec![],
            Some("contains") => vec!["a_contains_b", "b_contains_a"],
            Some(r) => match FolderRelation::parse(r) {
                Some(r) => vec![r.as_str()],
                None => return Err(Error::InvalidQuery(format!("unknown relation {r:?}"))),
            },
        };
        let order = match q.sort.as_deref().unwrap_or("common") {
            "common" => "p.common DESC, p.jaccard DESC",
            "similarity" => "p.jaccard DESC, p.common DESC",
            "unique" => "(p.only_a + p.only_b) DESC",
            "path" => "fa.display ASC, fb.display ASC",
            s => return Err(Error::InvalidQuery(format!("unknown sort {s:?}"))),
        };
        let filter = "(?1 = 0 OR p.relation IN (?2, ?3))
            AND (?4 IS NULL OR fa.display LIKE ?4 ESCAPE '\\' OR fb.display LIKE ?4 ESCAPE '\\')";
        let r1 = relations.first().copied().unwrap_or("");
        let r2 = relations.get(1).copied().unwrap_or(r1);
        let pattern = like_pattern(&q.q);
        let has_rel = !relations.is_empty();
        let total: i64 = self.conn.query_row(
            &format!("SELECT COUNT(*) FROM {PAIR_FROM} WHERE {filter}"),
            params![has_rel, r1, r2, pattern],
            |r| r.get(0),
        )?;
        let mut st = self.conn.prepare(&format!(
            "SELECT {PAIR_COLS} FROM {PAIR_FROM} WHERE {filter} ORDER BY {order}, p.id LIMIT ?5 OFFSET ?6"
        ))?;
        let items = st
            .query_map(
                params![
                    has_rel,
                    r1,
                    r2,
                    pattern,
                    clamp_limit(q.limit),
                    q.offset as i64
                ],
                pair_row,
            )?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Page {
            total: total as u64,
            offset: q.offset,
            items,
        })
    }

    fn folder_files(&self, folder: u64, limit: u64) -> Result<Vec<FileRow>> {
        let mut st = self.conn.prepare(&format!(
            "SELECT {FILE_COLS} FROM {FILE_FROM} WHERE f.folder_id = ?1 ORDER BY f.display LIMIT ?2"
        ))?;
        let v = st
            .query_map(params![folder as i64, limit as i64], file_row)?
            .collect::<rusqlite::Result<_>>()?;
        Ok(v)
    }

    fn variants_for(&self, files: &[&FileRow]) -> Result<BTreeMap<u64, Vec<VariantView>>> {
        let groups: BTreeSet<u64> = files.iter().filter_map(|f| f.partial_group).collect();
        groups
            .into_iter()
            .map(|g| Ok((g, self.variants(g)?)))
            .collect()
    }

    pub fn pair(&self, id: u64) -> Result<Option<PairDetail>> {
        let Some(pair) = self
            .conn
            .query_row(
                &format!("SELECT {PAIR_COLS} FROM {PAIR_FROM} WHERE p.id = ?1"),
                [id as i64],
                pair_row,
            )
            .optional()?
        else {
            return Ok(None);
        };
        let a_files = self.folder_files(pair.a.id, MAX_PAIR_FILES)?;
        let b_files = self.folder_files(pair.b.id, MAX_PAIR_FILES)?;
        let variants = self.variants_for(&a_files.iter().chain(&b_files).collect::<Vec<_>>())?;
        Ok(Some(PairDetail {
            a_total: pair.a.file_count,
            b_total: pair.b.file_count,
            pair,
            a_files,
            b_files,
            variants,
        }))
    }

    fn folder_ref(&self, id: u64) -> Result<Option<FolderRef>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, display, file_count, total_bytes, newest_mtime FROM folders WHERE id = ?1",
                [id as i64],
                |r| {
                    Ok(FolderRef {
                        id: u(r, 0)?,
                        path: r.get(1)?,
                        file_count: u(r, 2)?,
                        total_bytes: u(r, 3)?,
                        newest_mtime: r.get(4)?,
                    })
                },
            )
            .optional()?)
    }

    /// Folders that share files with others, most partners first: the entry
    /// points of folder sets.
    pub fn set_roots(&self, q: &SetRootQuery) -> Result<Page<SetRoot>> {
        let like = like_pattern(&q.q);
        let from = "(SELECT f, COUNT(*) AS partners, SUM(common) AS shared FROM
                (SELECT a AS f, common FROM folder_pairs UNION ALL SELECT b, common FROM folder_pairs)
             GROUP BY f) x JOIN folders fo ON fo.id = x.f
             WHERE (?1 IS NULL OR fo.display LIKE ?1 ESCAPE '\\')";
        let total: u64 = self.conn.query_row(
            &format!("SELECT COUNT(*) FROM {from}"),
            params![like],
            |r| u(r, 0),
        )?;
        let mut st = self.conn.prepare(&format!(
            "SELECT fo.id, fo.display, fo.file_count, fo.total_bytes, fo.newest_mtime, x.partners, x.shared
             FROM {from} ORDER BY x.partners DESC, x.shared DESC, fo.display LIMIT ?2 OFFSET ?3"
        ))?;
        let items = st
            .query_map(params![like, clamp_limit(q.limit), q.offset as i64], |r| {
                Ok(SetRoot {
                    folder: FolderRef {
                        id: u(r, 0)?,
                        path: r.get(1)?,
                        file_count: u(r, 2)?,
                        total_bytes: u(r, 3)?,
                        newest_mtime: r.get(4)?,
                    },
                    partners: u(r, 5)?,
                    shared: u(r, 6)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Page {
            total,
            offset: q.offset,
            items,
        })
    }

    /// The tiles of one folder, in name order: the first `limit` files, plus
    /// the files in `must` (e.g. a group's members) wherever they are.
    fn tiles(&self, folder: u64, limit: u64, must: &[u64]) -> Result<Vec<TileFile>> {
        let mut st = self.conn.prepare(&format!(
            "{TILE_SELECT} WHERE f.folder_id = ?1 ORDER BY f.display LIMIT ?2"
        ))?;
        let mut v: Vec<(String, TileFile)> = st
            .query_map(params![folder as i64, limit as i64], tile_row)?
            .collect::<rusqlite::Result<_>>()?;
        let have: BTreeSet<u64> = v.iter().map(|(_, t)| t.id).collect();
        let missing: Vec<u64> = must
            .iter()
            .copied()
            .filter(|id| !have.contains(id))
            .collect();
        if !missing.is_empty() {
            let mut st = self.conn.prepare(&format!(
                "{TILE_SELECT} WHERE f.id = ?1 AND f.folder_id = ?2"
            ))?;
            for id in missing {
                if let Some(t) = st
                    .query_row(params![id as i64, folder as i64], tile_row)
                    .optional()?
                {
                    v.push(t);
                }
            }
            v.sort_by(|a, b| a.0.cmp(&b.0));
        }
        Ok(v.into_iter().map(|(_, t)| t).collect())
    }

    /// A folder and the folders that share files with it, each with its tiles.
    pub fn folder_set(&self, root: u64, q: &SetQuery) -> Result<Option<FolderSet>> {
        let Some(root_ref) = self.folder_ref(root)? else {
            return Ok(None);
        };
        let files = q.files.clamp(1, 5000);
        let partners: u64 = self.conn.query_row(
            "SELECT COUNT(*) FROM folder_pairs WHERE a = ?1 OR b = ?1",
            [root as i64],
            |r| u(r, 0),
        )?;
        let mut folders = Vec::new();
        if q.offset == 0 {
            let tiles = self.tiles(root, files, &[])?;
            folders.push(SetFolder {
                shared: tiles.iter().filter(|t| t.copies > 1).count() as u64,
                partial: tiles
                    .iter()
                    .filter(|t| t.trunc_pct.is_some() || t.complete || t.other_version)
                    .count() as u64,
                folder: root_ref.clone(),
                pair_id: None,
                relation: None,
                keep_this: None,
                reason: None,
                files: tiles,
            });
        }
        let mut st = self.conn.prepare(
            "SELECT p.id, CASE WHEN p.a = ?1 THEN p.b ELSE p.a END AS other, p.common,
                    CASE WHEN p.a = ?1 THEN p.partial_only_b ELSE p.partial_only_a END,
                    CASE WHEN p.relation IN ('identical', 'overlap') THEN p.relation
                         WHEN (p.relation = 'a_contains_b') = (p.a = ?1) THEN 'root_contains'
                         ELSE 'contains_root' END,
                    p.keep_folder, p.reason
             FROM folder_pairs p JOIN folders fo ON fo.id = (CASE WHEN p.a = ?1 THEN p.b ELSE p.a END)
             WHERE p.a = ?1 OR p.b = ?1
             ORDER BY p.common + p.partial_only_a + p.partial_only_b DESC, p.jaccard DESC, fo.display
             LIMIT ?2 OFFSET ?3",
        )?;
        type Row6 = (u64, u64, u64, u64, String, u64, String);
        let rows: Vec<Row6> = st
            .query_map(
                params![root as i64, q.limit.clamp(1, 100) as i64, q.offset as i64],
                |r| {
                    Ok((
                        u(r, 0)?,
                        u(r, 1)?,
                        u(r, 2)?,
                        u(r, 3)?,
                        r.get(4)?,
                        u(r, 5)?,
                        r.get(6)?,
                    ))
                },
            )?
            .collect::<rusqlite::Result<_>>()?;
        for (pair, other, common, partial, relation, keep, reason) in rows {
            let Some(folder) = self.folder_ref(other)? else {
                continue;
            };
            folders.push(SetFolder {
                folder,
                pair_id: Some(pair),
                shared: common,
                partial,
                relation: Some(relation),
                keep_this: Some(keep == other),
                reason: Some(reason),
                files: self.tiles(other, files, &[])?,
            });
        }
        Ok(Some(FolderSet {
            root: root_ref,
            partners,
            offset: q.offset,
            folders,
        }))
    }

    /// The folders holding a group's files, each with its tiles (the members
    /// always included), sorted by path.
    pub fn group_set(&self, id: u64, q: &SetQuery) -> Result<Option<GroupSet>> {
        let Some(detail) = self.group(id)? else {
            return Ok(None);
        };
        let files = q.files.clamp(1, 5000);
        let mut by_folder: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        for m in &detail.members {
            by_folder.entry(m.folder_id).or_default().push(m.id);
        }
        let mut refs: Vec<FolderRef> = Vec::with_capacity(by_folder.len());
        for &f in by_folder.keys() {
            if let Some(r) = self.folder_ref(f)? {
                refs.push(r);
            }
        }
        refs.sort_by(|a, b| a.path.cmp(&b.path));
        let total = refs.len() as u64;
        let mut folders = Vec::new();
        for r in refs
            .into_iter()
            .skip(q.offset as usize)
            .take(q.limit.clamp(1, 100) as usize)
        {
            let members = &by_folder[&r.id];
            folders.push(SetFolder {
                shared: members.len() as u64,
                partial: 0,
                pair_id: None,
                relation: None,
                keep_this: None,
                reason: None,
                files: self.tiles(r.id, files, members)?,
                folder: r,
            });
        }
        Ok(Some(GroupSet {
            detail,
            folders_total: total,
            offset: q.offset,
            folders,
        }))
    }

    /// Where a file of the report is on disk, with its size and mtime at scan time.
    pub fn file_location(&self, id: u64) -> Result<Option<FileLocation>> {
        Ok(self
            .conn
            .query_row(
                "SELECT path, display, size, mtime FROM files WHERE id = ?1",
                [id as i64],
                |r| {
                    Ok(FileLocation {
                        id,
                        path: from_bytes(&r.get::<_, Vec<u8>>(0)?),
                        display: r.get(1)?,
                        size: u(r, 2)?,
                        mtime: r.get(3)?,
                    })
                },
            )
            .optional()?)
    }

    /// Every place where the content of `file` occurs, and its other versions.
    pub fn copies(&self, file: u64) -> Result<Option<Copies>> {
        const MAX: usize = 1000;
        let Some((path, size, full, partial, variant)) = self
            .conn
            .query_row(
                "SELECT display, size, full_group, partial_group, variant FROM files WHERE id = ?1",
                [file as i64],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        u(r, 1)?,
                        ou(r, 2)?,
                        ou(r, 3)?,
                        ou(r, 4)?,
                    ))
                },
            )
            .optional()?
        else {
            return Ok(None);
        };
        let row = |id: u64, path: String, size: u64, kind: &str| CopyRow {
            file_id: id,
            path,
            size,
            kind: kind.to_string(),
        };
        let mut all: Vec<CopyRow> = Vec::new();
        if let (Some(g), Some(mine)) = (partial, variant) {
            let mut st = self
                .conn
                .prepare("SELECT shorter, longer FROM variant_prefix_of WHERE group_id = ?1")?;
            let pre: BTreeSet<(u64, u64)> = st
                .query_map([g as i64], |r| Ok((u(r, 0)?, u(r, 1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            let mut st = self.conn.prepare(
                "SELECT id, display, size, variant FROM files WHERE partial_group = ?1 ORDER BY display",
            )?;
            for r in st.query_map([g as i64], |r| {
                Ok((u(r, 0)?, r.get::<_, String>(1)?, u(r, 2)?, u(r, 3)?))
            })? {
                let (id, p, sz, v) = r?;
                let kind = if id == file {
                    "this"
                } else if v == mine {
                    "identical"
                } else if pre.contains(&(v, mine)) {
                    "truncated"
                } else if pre.contains(&(mine, v)) {
                    "complete"
                } else {
                    "other"
                };
                all.push(row(id, p, sz, kind));
            }
        } else if let Some(g) = full {
            let mut st = self.conn.prepare(
                "SELECT id, display, size FROM files WHERE full_group = ?1 ORDER BY display",
            )?;
            for r in st.query_map([g as i64], |r| {
                Ok((u(r, 0)?, r.get::<_, String>(1)?, u(r, 2)?))
            })? {
                let (id, p, sz) = r?;
                all.push(row(
                    id,
                    p,
                    sz,
                    if id == file { "this" } else { "identical" },
                ));
            }
        } else {
            all.push(row(file, path.clone(), size, "this"));
        }
        // this file first, then identical copies, then other versions
        let rank = |k: &str| match k {
            "this" => 0,
            "identical" => 1,
            "complete" => 2,
            "truncated" => 3,
            _ => 4,
        };
        all.sort_by(|a, b| {
            rank(&a.kind)
                .cmp(&rank(&b.kind))
                .then_with(|| a.path.cmp(&b.path))
        });
        let copies = all
            .iter()
            .filter(|c| c.kind == "this" || c.kind == "identical")
            .count() as u64;
        let total = all.len() as u64;
        all.truncate(MAX);
        Ok(Some(Copies {
            file: row(file, path, size, "this"),
            copies,
            total,
            items: all,
        }))
    }

    pub fn issues(&self, limit: u64) -> Result<Issues> {
        let count = |t: &str| -> Result<u64> {
            Ok(self
                .conn
                .query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| u(r, 0))?)
        };
        let mut st = self
            .conn
            .prepare("SELECT display, message FROM errors ORDER BY display LIMIT ?1")?;
        let errors = st
            .query_map([limit as i64], |r| {
                Ok(IssueRow {
                    path: r.get(0)?,
                    message: r.get(1)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        let mut st = self.conn.prepare(
            "SELECT f.display FROM empty_files e JOIN files f ON f.id = e.file_id ORDER BY f.display LIMIT ?1",
        )?;
        let empty_files = st
            .query_map([limit as i64], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Issues {
            errors_total: count("errors")?,
            errors,
            empty_total: count("empty_files")?,
            empty_files,
        })
    }

    /// All data the UI needs, for the self-contained HTML export: every group
    /// and folder pair, and the files of every folder that is part of a pair.
    pub fn snapshot(&self) -> Result<Snapshot> {
        let ids: Vec<u64> = {
            let mut st = self.conn.prepare("SELECT id FROM groups ORDER BY id")?;
            st.query_map([], |r| u(r, 0))?
                .collect::<rusqlite::Result<_>>()?
        };
        let groups = ids
            .into_iter()
            .filter_map(|id| self.group(id).transpose())
            .collect::<Result<Vec<_>>>()?;
        let mut st = self.conn.prepare(&format!(
            "SELECT {PAIR_COLS} FROM {PAIR_FROM} ORDER BY p.id"
        ))?;
        let pairs: Vec<PairRow> = st
            .query_map([], pair_row)?
            .collect::<rusqlite::Result<_>>()?;
        let mut ids: BTreeSet<u64> = pairs.iter().flat_map(|p| [p.a.id, p.b.id]).collect();
        ids.extend(
            groups
                .iter()
                .flat_map(|g| g.members.iter().map(|m| m.folder_id)),
        );
        let folder_files = ids
            .iter()
            .map(|&f| Ok((f, self.folder_files(f, u64::MAX >> 1)?)))
            .collect::<Result<_>>()?;
        let mut folders = BTreeMap::new();
        for &f in &ids {
            if let Some(r) = self.folder_ref(f)? {
                folders.insert(f, r);
            }
        }
        let mut overview = self.overview()?;
        // the pictures of phase 5 as data: URIs, within the export's budget
        if let Some(sb) = overview.sandbox.as_mut() {
            let mut left = crate::view::PictureView::EXPORT_BUDGET;
            for p in sb.pictures.iter_mut().flat_map(|f| f.items.iter_mut()) {
                let Some(id) = p.id else { continue };
                let Some(a) = self.artifact(id)? else {
                    continue;
                };
                if a.bytes.len() > left {
                    p.note = format!(
                        "not in this export: its pictures exceed {} MiB (filia serve shows it)",
                        crate::view::PictureView::EXPORT_BUDGET >> 20
                    );
                    continue;
                }
                left -= a.bytes.len();
                p.data = Some(format!(
                    "data:image/png;base64,{}",
                    base64::engine::general_purpose::STANDARD.encode(&a.bytes)
                ));
            }
        }
        Ok(Snapshot {
            folders,
            overview,
            groups,
            pairs,
            folder_files,
            issues: self.issues(10_000)?,
            changes: self.all_changes()?,
            findings: self.all_findings()?,
        })
    }

    /// Loads the complete report back (e.g. for JSON export).
    pub fn load_report(&self) -> Result<ScanReport> {
        let corrupt = |what: &str| Error::Corrupt(what.to_string());
        let digest = |s: Option<String>| -> Result<Option<Digest>> {
            s.map(|s| Digest::from_hex(&s).ok_or_else(|| corrupt("digest")))
                .transpose()
        };
        let mut roots = Vec::new();
        let mut st = self.conn.prepare("SELECT path FROM roots ORDER BY id")?;
        for r in st.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
            roots.push(from_bytes(&r?));
        }

        let mut folders = Vec::new();
        let mut st = self.conn.prepare(
            "SELECT id, path, file_count, total_bytes, newest_mtime FROM folders ORDER BY id",
        )?;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            folders.push(Folder {
                id: u(r, 0)? as usize,
                path: from_bytes(&r.get::<_, Vec<u8>>(1)?),
                file_count: u(r, 2)?,
                total_bytes: u(r, 3)?,
                newest_mtime: r.get(4)?,
            });
        }

        let mut checkpoints: BTreeMap<usize, Vec<(u64, Digest)>> = BTreeMap::new();
        if self.version >= 2 {
            let mut st = self.conn.prepare(
                "SELECT file_id, offset, digest FROM checkpoints ORDER BY file_id, offset",
            )?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                let d = digest(r.get(2)?)?.ok_or_else(|| corrupt("checkpoint"))?;
                checkpoints
                    .entry(u(r, 0)? as usize)
                    .or_default()
                    .push((u(r, 1)?, d));
            }
        }
        let ext = if self.version >= 2 {
            "mtime_ns, ctime_ns, dev, ino, change"
        } else {
            "NULL, NULL, NULL, NULL, NULL"
        };
        let mut files = Vec::new();
        let mut st = self.conn.prepare(&format!(
            "SELECT id, path, size, mtime, folder_id, prefix_md5, full_md5, full_dup, partial_dup,
                    truncated_of, hardlink_of, {ext} FROM files ORDER BY id"
        ))?;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            let id = u(r, 0)? as usize;
            let dev: Option<i64> = r.get(13)?;
            let ino: Option<i64> = r.get(14)?;
            let change = r
                .get::<_, Option<String>>(15)?
                .map(|c| Change::parse(&c).ok_or_else(|| corrupt("change")))
                .transpose()?;
            files.push(FileEntry {
                mtime_ns: r.get(11)?,
                ctime_ns: r.get(12)?,
                inode: dev.zip(ino).map(|(d, i)| (d as u64, i as u64)),
                checkpoints: checkpoints.remove(&id).unwrap_or_default(),
                change,
                id: u(r, 0)? as usize,
                path: from_bytes(&r.get::<_, Vec<u8>>(1)?),
                size: u(r, 2)?,
                mtime: r.get(3)?,
                folder: u(r, 4)? as usize,
                prefix_digest: digest(r.get(5)?)?,
                full_digest: digest(r.get(6)?)?,
                full_dup: r.get(7)?,
                partial_dup: r.get(8)?,
                truncated_of: ou(r, 9)?.map(|x| x as usize),
                hardlink_of: ou(r, 10)?.map(|x| x as usize),
            });
        }
        let changes = self.load_changes()?;

        let mut groups = Vec::new();
        let mut st = self.conn.prepare(
            "SELECT id, kind, size, prefix_md5, full_md5, reclaimable_bytes FROM groups ORDER BY id",
        )?;
        let mut m_st = self
            .conn
            .prepare("SELECT file_id FROM group_members WHERE group_id = ?1 ORDER BY file_id")?;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            let id = u(r, 0)?;
            let kind =
                MatchKind::parse(&r.get::<_, String>(1)?).ok_or_else(|| corrupt("group kind"))?;
            let members = m_st
                .query_map([id as i64], |r| u(r, 0).map(|x| x as usize))?
                .collect::<rusqlite::Result<_>>()?;
            let variants = if kind == MatchKind::Partial {
                self.variants(id)?
                    .into_iter()
                    .map(|v| {
                        Ok(Variant {
                            size: v.size,
                            full_digest: Digest::from_hex(&v.full_md5)
                                .ok_or_else(|| corrupt("digest"))?,
                            files: v.files.into_iter().map(|f| f as usize).collect(),
                            prefix_of: v.prefix_of.into_iter().map(|l| l as usize).collect(),
                        })
                    })
                    .collect::<Result<_>>()?
            } else {
                vec![]
            };
            groups.push(DupGroup {
                id: id as usize,
                kind,
                size: ou(r, 2)?,
                prefix_digest: digest(r.get(3)?)?,
                full_digest: digest(r.get(4)?)?,
                members,
                reclaimable_bytes: u(r, 5)?,
                variants,
            });
        }

        let mut folder_pairs = Vec::new();
        let mut st = self.conn.prepare(
            "SELECT a, b, relation, common, only_a, only_b, partial_only_a, partial_only_b,
                    a_more_complete, b_more_complete, jaccard, keep, keep_folder, reason
             FROM folder_pairs ORDER BY id",
        )?;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            folder_pairs.push(FolderPair {
                a: u(r, 0)? as usize,
                b: u(r, 1)? as usize,
                relation: FolderRelation::parse(&r.get::<_, String>(2)?)
                    .ok_or_else(|| corrupt("relation"))?,
                common: u(r, 3)?,
                only_a: u(r, 4)?,
                only_b: u(r, 5)?,
                partial_only_a: u(r, 6)?,
                partial_only_b: u(r, 7)?,
                a_more_complete: u(r, 8)?,
                b_more_complete: u(r, 9)?,
                jaccard: r.get(10)?,
                keep: if r.get::<_, String>(11)? == "A" {
                    Side::A
                } else {
                    Side::B
                },
                keep_folder: u(r, 12)? as usize,
                reason: r.get(13)?,
            });
        }

        let mut st = self
            .conn
            .prepare("SELECT file_id FROM empty_files ORDER BY file_id")?;
        let empty_files = st
            .query_map([], |r| u(r, 0).map(|x| x as usize))?
            .collect::<rusqlite::Result<_>>()?;
        let mut st = self
            .conn
            .prepare("SELECT path, message FROM errors ORDER BY id")?;
        let errors = st
            .query_map([], |r| {
                Ok(ScanIssue {
                    path: from_bytes(&r.get::<_, Vec<u8>>(0)?),
                    message: r.get(1)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;

        Ok(ScanReport {
            schema_version: self
                .meta("report_schema_version")?
                .parse()
                .map_err(|_| corrupt("schema"))?,
            tool_version: self.meta("tool_version")?,
            hasher: self.meta("hasher")?,
            prefix_size: self.meta_u64("prefix_size")?,
            started_ns: self
                .meta_opt("started_ns")?
                .map(|v| v.parse().map_err(|_| corrupt("started_ns")))
                .transpose()?,
            finished_ns: self
                .meta_opt("finished_ns")?
                .map(|v| v.parse().map_err(|_| corrupt("finished_ns")))
                .transpose()?,
            roots,
            exclude: self.json_meta("exclude")?.unwrap_or_default(),
            ignore_files: self.path_list("ignore_files")?,
            files,
            folders,
            groups,
            folder_pairs,
            empty_files,
            errors,
            stats: self.stats()?,
            changes,
            inspection: self.load_inspection()?,
            config: self.config_record()?,
            sandbox: self.load_sandbox()?,
            check: self.json_meta("check")?,
        })
    }

    fn load_changes(&self) -> Result<Option<Changes>> {
        let Some(sum) = self.change_summary()? else {
            return Ok(None);
        };
        let corrupt = |what: &str| Error::Corrupt(what.to_string());
        let mut st = self
            .conn
            .prepare("SELECT file_id, from_path, how FROM moves ORDER BY file_id")?;
        let mut rows = st.query([])?;
        let mut moved = Vec::new();
        while let Some(r) = rows.next()? {
            moved.push(Move {
                file: u(r, 0)? as usize,
                from: from_bytes(&r.get::<_, Vec<u8>>(1)?),
                how: MoveKind::parse(&r.get::<_, String>(2)?).ok_or_else(|| corrupt("move"))?,
            });
        }
        let mut st = self
            .conn
            .prepare("SELECT path, size FROM removed ORDER BY id")?;
        let removed = st
            .query_map([], |r| {
                Ok(Removed {
                    path: from_bytes(&r.get::<_, Vec<u8>>(0)?),
                    size: u(r, 1)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Some(Changes {
            fallback: sum.fallback,
            previous_started_ns: sum.previous_started_ns,
            unchanged: sum.unchanged,
            modified: sum.modified,
            new: sum.new,
            moved,
            removed,
            dropped: sum.dropped,
        }))
    }
}

fn change_row(r: &Row<'_>) -> rusqlite::Result<ChangeRow> {
    Ok(ChangeRow {
        kind: r.get(0)?,
        path: r.get(1)?,
        from: r.get(2)?,
        how: r.get(3)?,
        size: u(r, 4)?,
        file_id: ou(r, 5)?,
    })
}

/// The last component of a display path (`\\` separates too on Windows).
fn file_name(display: &str) -> &str {
    display
        .rsplit(|c| c == '/' || (cfg!(windows) && c == '\\'))
        .next()
        .unwrap_or(display)
}

/// The columns [`finding_row`] reads (then one for whether evidence is stored).
const FINDING_COLS: &str = "x.id, f.id, f.display, f.size, x.rule, x.severity, COALESCE(r.title, x.rule), x.detail, x.offset";

fn finding_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<FindingRow> {
    Ok(FindingRow {
        id: u(r, 0)?,
        file_id: u(r, 1)?,
        path: r.get(2)?,
        size: u(r, 3)?,
        rule: r.get(4)?,
        severity: r.get(5)?,
        title: r.get(6)?,
        detail: r.get(7)?,
        offset: ou(r, 8)?,
        has_evidence: r.get(9)?,
    })
}

/// The evidence stored in columns `i..i + 5` (location, offset, bytes, start, len).
fn evidence_at(r: &rusqlite::Row<'_>, i: usize) -> rusqlite::Result<Option<Evidence>> {
    let Some(mut bytes) = r.get::<_, Option<Vec<u8>>>(i + 2)? else {
        return Ok(None);
    };
    // FILia writes at most `Evidence::MAX` bytes; a result file from elsewhere may not
    bytes.truncate(Evidence::MAX);
    let n = bytes.len() as u32;
    let start = r.get::<_, u32>(i + 3)?.min(n);
    let len = r.get::<_, u32>(i + 4)?.min(n - start);
    Ok(Some(Evidence {
        location: r.get(i)?,
        offset: ou(r, i + 1)?,
        bytes,
        start,
        len,
    }))
}

#[cfg(test)]
mod tests {
    use super::like_pattern;

    #[test]
    fn like_wildcards_are_escaped() {
        assert_eq!(
            like_pattern(&Some("50%_off\\x".into())).unwrap(),
            "%50\\%\\_off\\\\x%"
        );
        assert_eq!(like_pattern(&Some("  ".into())), None);
        assert_eq!(like_pattern(&None), None);
    }
}
