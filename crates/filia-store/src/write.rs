use crate::error::Result;
use crate::paths::{display, to_bytes};
use crate::schema::{DDL, SCHEMA_VERSION};
use crate::view::ChangeSummary;
use filia_core::{
    FileId, Finding, MatchKind, RuleInfo, SandboxArtifact, SandboxPhase, ScanReport, Side,
};
use rusqlite::{Connection, params};
use std::collections::HashMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// The signature every PNG starts with.
pub(crate) const PNG_MAGIC: &[u8] = b"\x89PNG\r\n\x1a\n";

/// One row of the `artifacts` table.
struct Picture<'a> {
    id: u64,
    file: i64,
    analysis: String,
    idx: i64,
    name: String,
    bytes: &'a [u8],
}

/// Writes `report` to `path` as a new result file. The database is built in a
/// temporary file next to `path` and renamed at the end, so a crash never
/// leaves a half-written report behind.
pub fn write_report(report: &ScanReport, path: &Path) -> Result<()> {
    let tmp = path.with_extension("filia-partial");
    if tmp.exists() {
        std::fs::remove_file(&tmp)?;
    }
    {
        let mut conn = Connection::open(&tmp)?;
        // a fresh file that is renamed into place: no journal needed
        conn.execute_batch(
            "PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF; PRAGMA page_size = 8192;",
        )?;
        let tx = conn.transaction()?;
        tx.execute_batch(DDL)?;
        insert(&tx, report)?;
        tx.commit()?;
        conn.execute_batch("ANALYZE; PRAGMA optimize;")?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn insert(tx: &rusqlite::Transaction<'_>, r: &ScanReport) -> Result<()> {
    let created = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let meta = [
        ("schema_version", SCHEMA_VERSION.to_string()),
        ("report_schema_version", r.schema_version.to_string()),
        ("tool_version", r.tool_version.clone()),
        ("hasher", r.hasher.clone()),
        ("prefix_size", r.prefix_size.to_string()),
        ("created_unix", created.to_string()),
        (
            "stats",
            serde_json::to_string(&r.stats).expect("stats serialize"),
        ),
        (
            "exclude",
            serde_json::to_string(&r.exclude).expect("exclude serialize"),
        ),
    ];
    let mut meta = meta.to_vec();
    if let Some(s) = r.started_ns {
        meta.push(("started_ns", s.to_string()));
    }
    if let Some(s) = r.finished_ns {
        meta.push(("finished_ns", s.to_string()));
    }
    if let Some(c) = &r.config {
        meta.push(("config.toml", c.toml.clone()));
        meta.push(("config.sha256", c.sha256.clone()));
        meta.push(("config.inspect_sha256", c.inspect_sha256.clone()));
        meta.push((
            "config.source",
            serde_json::to_string(&c.source).expect("config source serialize"),
        ));
    }
    if let Some(i) = &r.inspection {
        meta.push((
            "inspection",
            serde_json::json!({ "rulesets": i.rulesets, "inspected": i.inspected, "reused": i.reused, "covered": i.covered }).to_string(),
        ));
    }
    // the pictures of phase 5 go into their own table; the sandbox record names them by id
    let mut pictures: Vec<Picture<'_>> = Vec::new();
    if let Some(sb) = &r.sandbox {
        let mut sb = sb.clone();
        let originals = r.sandbox.as_ref().map(|s| &s.files);
        for (fi, f) in sb.files.iter_mut().enumerate() {
            for (ai, a) in f.artifacts.iter_mut().enumerate() {
                a.id = None;
                let Some(bytes) = originals
                    .and_then(|o| o.get(fi))
                    .and_then(|o| o.artifacts.get(ai))
                    .map(|o| o.bytes.as_slice())
                    .filter(|b| !b.is_empty())
                else {
                    // not drawn in this run (a JSON result's picture keeps its path)
                    continue;
                };
                a.size = bytes.len() as u64;
                if !bytes.starts_with(PNG_MAGIC) {
                    a.note = "not kept: not a PNG".into();
                    continue;
                }
                if bytes.len() > SandboxArtifact::MAX_BYTES {
                    a.note = format!(
                        "not kept: {} KiB, over the {} KiB a result file keeps per picture",
                        bytes.len().div_ceil(1024),
                        SandboxArtifact::MAX_BYTES / 1024
                    );
                    continue;
                }
                let id = pictures.len() as u64 + 1;
                let (analysis, idx) = a.analysis_and_index();
                a.id = Some(id);
                a.path.clear();
                a.note.clear();
                pictures.push(Picture {
                    id,
                    file: f.file as i64,
                    analysis,
                    idx: idx as i64,
                    name: a.name.clone(),
                    bytes,
                });
            }
        }
        meta.push((
            "sandbox",
            serde_json::to_string(&sb).expect("sandbox serialize"),
        ));
    }
    if let Some(c) = &r.check {
        meta.push(("check", serde_json::to_string(c).expect("check serialize")));
    }
    if let Some(c) = &r.changes {
        meta.push((
            "changes",
            serde_json::to_string(&ChangeSummary::of(c)).expect("changes serialize"),
        ));
    }
    {
        let mut st = tx.prepare("INSERT INTO meta (key, value) VALUES (?1, ?2)")?;
        for (k, v) in meta {
            st.execute(params![k, v])?;
        }
        let mut st = tx.prepare("INSERT INTO roots (id, path, display) VALUES (?1, ?2, ?3)")?;
        for (i, root) in r.roots.iter().enumerate() {
            st.execute(params![i as i64, to_bytes(root), display(root)])?;
        }
        let mut st =
            tx.prepare("INSERT INTO ignore_files (id, path, display) VALUES (?1, ?2, ?3)")?;
        for (i, p) in r.ignore_files.iter().enumerate() {
            st.execute(params![i as i64, to_bytes(p), display(p)])?;
        }
        let mut st = tx.prepare(
            "INSERT INTO artifacts (id, file_id, analysis, idx, name, mime, bytes)
             VALUES (?1, ?2, ?3, ?4, ?5, 'image/png', ?6)",
        )?;
        for p in &pictures {
            st.execute(params![
                p.id as i64,
                p.file,
                p.analysis,
                p.idx,
                p.name,
                p.bytes
            ])?;
        }
    }

    // per-file group membership (denormalized)
    let mut full_group: HashMap<usize, usize> = HashMap::new();
    let mut partial: HashMap<usize, (usize, usize)> = HashMap::new();
    for g in &r.groups {
        match g.kind {
            MatchKind::Full => full_group.extend(g.members.iter().map(|&m| (m, g.id))),
            MatchKind::Partial => {
                for (vi, v) in g.variants.iter().enumerate() {
                    partial.extend(v.files.iter().map(|&m| (m, (g.id, vi))));
                }
            }
            MatchKind::Hardlink => {}
        }
    }

    {
        let mut st = tx.prepare(
            "INSERT INTO folders (id, path, display, file_count, total_bytes, newest_mtime)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        for f in &r.folders {
            st.execute(params![
                f.id as i64,
                to_bytes(&f.path),
                display(&f.path),
                f.file_count as i64,
                f.total_bytes as i64,
                f.newest_mtime
            ])?;
        }
    }
    {
        let mut st = tx.prepare(
            "INSERT INTO files (id, folder_id, path, display, size, mtime, prefix_md5, full_md5,
                full_dup, partial_dup, truncated_of, hardlink_of, full_group, partial_group, variant,
                mtime_ns, ctime_ns, dev, ino, change)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                ?16, ?17, ?18, ?19, ?20)",
        )?;
        let mut cp_st =
            tx.prepare("INSERT INTO checkpoints (file_id, offset, digest) VALUES (?1, ?2, ?3)")?;
        for f in &r.files {
            for (o, d) in &f.checkpoints {
                cp_st.execute(params![f.id as i64, *o as i64, d.to_hex()])?;
            }
            let p = partial.get(&f.id);
            st.execute(params![
                f.id as i64,
                f.folder as i64,
                to_bytes(&f.path),
                display(&f.path),
                f.size as i64,
                f.mtime,
                f.prefix_digest.map(|d| d.to_hex()),
                f.full_digest.map(|d| d.to_hex()),
                f.full_dup,
                f.partial_dup,
                f.truncated_of.map(|x| x as i64),
                f.hardlink_of.map(|x| x as i64),
                full_group.get(&f.id).map(|&g| g as i64),
                p.map(|&(g, _)| g as i64),
                p.map(|&(_, v)| v as i64),
                f.mtime_ns,
                f.ctime_ns,
                f.inode.map(|(d, _)| d as i64),
                f.inode.map(|(_, i)| i as i64),
                f.change.map(|c| c.as_str()),
            ])?;
        }
    }
    {
        let mut g_st = tx.prepare(
            "INSERT INTO groups (id, kind, size, prefix_md5, full_md5, reclaimable_bytes, member_count,
                truncated_count, first_path) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )?;
        let mut m_st =
            tx.prepare("INSERT INTO group_members (group_id, file_id) VALUES (?1, ?2)")?;
        let mut v_st = tx.prepare(
            "INSERT INTO variants (group_id, idx, size, full_md5) VALUES (?1, ?2, ?3, ?4)",
        )?;
        let mut p_st = tx.prepare(
            "INSERT INTO variant_prefix_of (group_id, shorter, longer) VALUES (?1, ?2, ?3)",
        )?;
        for g in &r.groups {
            let truncated: usize = g
                .variants
                .iter()
                .filter(|v| v.is_truncated())
                .map(|v| v.files.len())
                .sum();
            let first = g
                .members
                .first()
                .map(|&m| display(&r.files[m].path))
                .unwrap_or_default();
            g_st.execute(params![
                g.id as i64,
                g.kind.as_str(),
                g.size.map(|s| s as i64),
                g.prefix_digest.map(|d| d.to_hex()),
                g.full_digest.map(|d| d.to_hex()),
                g.reclaimable_bytes as i64,
                g.members.len() as i64,
                truncated as i64,
                first
            ])?;
            for &m in &g.members {
                m_st.execute(params![g.id as i64, m as i64])?;
            }
            for (vi, v) in g.variants.iter().enumerate() {
                v_st.execute(params![
                    g.id as i64,
                    vi as i64,
                    v.size as i64,
                    v.full_digest.to_hex()
                ])?;
                for &l in &v.prefix_of {
                    p_st.execute(params![g.id as i64, vi as i64, l as i64])?;
                }
            }
        }
    }
    {
        let mut st = tx.prepare(
            "INSERT INTO folder_pairs (id, a, b, relation, common, only_a, only_b, partial_only_a,
                partial_only_b, a_more_complete, b_more_complete, jaccard, keep, keep_folder, reason)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        )?;
        for (i, p) in r.folder_pairs.iter().enumerate() {
            st.execute(params![
                i as i64,
                p.a as i64,
                p.b as i64,
                p.relation.as_str(),
                p.common as i64,
                p.only_a as i64,
                p.only_b as i64,
                p.partial_only_a as i64,
                p.partial_only_b as i64,
                p.a_more_complete as i64,
                p.b_more_complete as i64,
                p.jaccard,
                if p.keep == Side::A { "A" } else { "B" },
                p.keep_folder as i64,
                p.reason
            ])?;
        }
        let mut st = tx.prepare("INSERT INTO empty_files (file_id) VALUES (?1)")?;
        for &f in &r.empty_files {
            st.execute(params![f as i64])?;
        }
        let mut st =
            tx.prepare("INSERT INTO errors (path, display, message) VALUES (?1, ?2, ?3)")?;
        for e in &r.errors {
            st.execute(params![to_bytes(&e.path), display(&e.path), e.message])?;
        }
        if let Some(i) = &r.inspection {
            insert_findings(tx, &i.findings)?;
            let mut st = tx.prepare(
                "INSERT INTO coverage (file_id, level, stages, content, inside, reasons) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for c in &i.coverage {
                let v = &c.coverage;
                st.execute(params![
                    c.file as i64,
                    v.level.as_str(),
                    v.stages.join(","),
                    v.content,
                    v.inside as i64,
                    serde_json::to_string(&v.reasons).expect("reasons"),
                ])?;
            }
            insert_rules(tx, &i.rules, "INSERT")?;
        }
        if let Some(c) = &r.changes {
            let mut st = tx.prepare(
                "INSERT INTO moves (file_id, from_path, from_display, how) VALUES (?1, ?2, ?3, ?4)",
            )?;
            for m in &c.moved {
                st.execute(params![
                    m.file as i64,
                    to_bytes(&m.from),
                    display(&m.from),
                    m.how.as_str()
                ])?;
            }
            let mut st =
                tx.prepare("INSERT INTO removed (path, display, size) VALUES (?1, ?2, ?3)")?;
            for x in &c.removed {
                st.execute(params![to_bytes(&x.path), display(&x.path), x.size as i64])?;
            }
        }
    }
    Ok(())
}

fn insert_findings(tx: &rusqlite::Transaction<'_>, findings: &[Finding]) -> Result<()> {
    let mut st = tx.prepare(
        "INSERT INTO findings (file_id, rule, severity, sev_rank, detail, offset, ev_location, ev_offset, ev_bytes, ev_start, ev_len)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?;
    for f in findings {
        let ev = f.evidence.as_ref();
        st.execute(params![
            f.file as i64,
            f.rule,
            f.severity.as_str(),
            3 - f.severity as i64,
            f.detail,
            f.offset.map(|o| o as i64),
            ev.map(|e| &e.location),
            ev.and_then(|e| e.offset).map(|o| o as i64),
            ev.map(|e| &e.bytes),
            ev.map(|e| e.start),
            ev.map(|e| e.len),
        ])?;
    }
    Ok(())
}

/// `verb`: `INSERT` into a new file, `INSERT OR REPLACE` into an existing one.
fn insert_rules(tx: &rusqlite::Transaction<'_>, rules: &[RuleInfo], verb: &str) -> Result<()> {
    let mut st = tx.prepare(&format!(
        "{verb} INTO inspection_rules (id, severity, title, description, refs, ruleset) VALUES (?1, ?2, ?3, ?4, ?5, ?6)"
    ))?;
    for x in rules {
        st.execute(params![
            x.id,
            x.severity.as_str(),
            x.title,
            x.description,
            serde_json::to_string(&x.references).expect("refs"),
            x.ruleset
        ])?;
    }
    Ok(())
}

/// What the background Android phase adds to a result file in place ([`update_sandbox`]).
pub struct SandboxUpdate<'a> {
    /// The new phase 5 record (as [`crate::Store::load_report`] gives it: picture ids kept).
    pub phase: &'a SandboxPhase,
    /// The files whose findings `replaced` accepts are removed first (a file the phone opened
    /// again); then `findings` are added.
    pub files: &'a [FileId],
    pub findings: &'a [Finding],
    /// Rule descriptions to add or replace (the sandbox rules of the new findings).
    pub rules: &'a [RuleInfo],
}

/// Updates phase 5 of the result file `path` in place, in one SQLite transaction: readers (the
/// page of `filia serve`) see the file before or after, never in between. The writer must be
/// the only one (the Android phase holds the result's lock, `RESULT.lock`). `replaced(rule,
/// detail)`: whether an existing finding of one of `u.files` is replaced.
pub fn update_sandbox(
    path: &Path,
    u: &SandboxUpdate<'_>,
    replaced: &dyn Fn(&str, &str) -> bool,
) -> Result<()> {
    let mut conn = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(30))?;
    let version: Option<String> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'schema_version'",
            [],
            |r| r.get(0),
        )
        .ok();
    // the findings table exists from layout 3, the sandbox record is meta JSON
    if version
        .as_deref()
        .and_then(|v| v.parse::<u32>().ok())
        .is_none_or(|v| !(3..=SCHEMA_VERSION).contains(&v))
    {
        return Err(crate::Error::Schema {
            found: version,
            expected: SCHEMA_VERSION,
        });
    }
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    {
        let mut sel = tx.prepare("SELECT id, rule, detail FROM findings WHERE file_id = ?1")?;
        let mut del = tx.prepare("DELETE FROM findings WHERE id = ?1")?;
        for &f in u.files {
            let rows: Vec<(i64, String, String)> = sel
                .query_map([f as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<_>>()?;
            for (id, rule, detail) in rows {
                if replaced(&rule, &detail) {
                    del.execute([id])?;
                }
            }
        }
    }
    insert_findings(&tx, u.findings)?;
    insert_rules(&tx, u.rules, "INSERT OR REPLACE")?;
    tx.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES ('sandbox', ?1)",
        [serde_json::to_string(u.phase).expect("sandbox serialize")],
    )?;
    tx.commit()?;
    Ok(())
}
