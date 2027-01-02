/// Version of the SQLite layout written by this FILia.
pub const SCHEMA_VERSION: u32 = 6;
/// Oldest layout this FILia can still read (version 1 lacks the rescan data:
/// it can be browsed, and serves `--update` only to classify changes).
pub const MIN_READ_VERSION: u32 = 1;

pub(crate) const DDL: &str = r#"
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;

CREATE TABLE folders (
    id           INTEGER PRIMARY KEY,
    path         BLOB    NOT NULL,
    display      TEXT    NOT NULL,
    file_count   INTEGER NOT NULL,
    total_bytes  INTEGER NOT NULL,
    newest_mtime INTEGER
);

CREATE TABLE files (
    id            INTEGER PRIMARY KEY,
    folder_id     INTEGER NOT NULL REFERENCES folders(id),
    path          BLOB    NOT NULL,
    display       TEXT    NOT NULL,
    size          INTEGER NOT NULL,
    mtime         INTEGER,
    prefix_md5    TEXT,
    full_md5      TEXT,
    full_dup      INTEGER NOT NULL,
    partial_dup   INTEGER NOT NULL,
    truncated_of  INTEGER,
    hardlink_of   INTEGER,
    -- for rescans (schema 2)
    mtime_ns      INTEGER,
    ctime_ns      INTEGER,
    dev           INTEGER,
    ino           INTEGER,
    change        TEXT,
    -- denormalized for fast UI queries
    full_group    INTEGER,
    partial_group INTEGER,
    variant       INTEGER
);
CREATE INDEX files_folder ON files(folder_id);
CREATE INDEX files_change ON files(change) WHERE change IS NOT NULL;
CREATE INDEX files_full ON files(full_group) WHERE full_group IS NOT NULL;
CREATE INDEX files_partial ON files(partial_group, variant) WHERE partial_group IS NOT NULL;

CREATE TABLE checkpoints (
    file_id INTEGER NOT NULL,
    offset  INTEGER NOT NULL,
    digest  TEXT    NOT NULL,
    PRIMARY KEY (file_id, offset)
) WITHOUT ROWID;

CREATE TABLE moves (
    file_id      INTEGER PRIMARY KEY,
    from_path    BLOB    NOT NULL,
    from_display TEXT    NOT NULL,
    how          TEXT    NOT NULL
);
-- inspection add-on (schema 3)
CREATE TABLE findings (
    id       INTEGER PRIMARY KEY,
    file_id  INTEGER NOT NULL,
    rule     TEXT    NOT NULL,
    severity TEXT    NOT NULL,
    sev_rank INTEGER NOT NULL,
    detail   TEXT    NOT NULL,
    offset   INTEGER,
    -- the bytes behind the finding (schema 4)
    ev_location TEXT,
    ev_offset   INTEGER,
    ev_bytes    BLOB,
    ev_start    INTEGER,
    ev_len      INTEGER
);
CREATE INDEX findings_file ON findings(file_id);
CREATE INDEX findings_rank ON findings(sev_rank, rule);
CREATE TABLE inspection_rules (
    id          TEXT PRIMARY KEY,
    severity    TEXT NOT NULL,
    title       TEXT NOT NULL,
    description TEXT NOT NULL,
    refs        TEXT NOT NULL,
    ruleset     TEXT NOT NULL
) WITHOUT ROWID;
-- how far each inspected file was looked at (schema 5)
CREATE TABLE coverage (
    file_id INTEGER PRIMARY KEY,
    level   TEXT    NOT NULL,
    stages  TEXT    NOT NULL,
    content TEXT,
    inside  INTEGER NOT NULL,
    reasons TEXT    NOT NULL
);
CREATE INDEX coverage_level ON coverage(level);
-- pictures of phase 5, drawn by FILia from the sandbox's raw numbers (schema 6): the audio
-- analysis' spectrograms, PNG, at most SandboxArtifact::MAX_BYTES each; `id` is the one in the
-- file's sandbox record (meta 'sandbox') and in /api/artifacts/ID
CREATE TABLE artifacts (
    id       INTEGER PRIMARY KEY,
    file_id  INTEGER NOT NULL,
    analysis TEXT    NOT NULL,
    idx      INTEGER NOT NULL,
    name     TEXT    NOT NULL,
    mime     TEXT    NOT NULL,
    bytes    BLOB    NOT NULL
);
CREATE INDEX artifacts_file ON artifacts(file_id);
CREATE TABLE removed (id INTEGER PRIMARY KEY, path BLOB NOT NULL, display TEXT NOT NULL, size INTEGER NOT NULL);
CREATE TABLE ignore_files (id INTEGER PRIMARY KEY, path BLOB NOT NULL, display TEXT NOT NULL);

CREATE TABLE groups (
    id                INTEGER PRIMARY KEY,
    kind              TEXT    NOT NULL,
    size              INTEGER,
    prefix_md5        TEXT,
    full_md5          TEXT,
    reclaimable_bytes INTEGER NOT NULL,
    member_count      INTEGER NOT NULL,
    truncated_count   INTEGER NOT NULL,
    first_path        TEXT    NOT NULL
);
CREATE INDEX groups_kind ON groups(kind, reclaimable_bytes);

CREATE TABLE group_members (
    group_id INTEGER NOT NULL,
    file_id  INTEGER NOT NULL,
    PRIMARY KEY (group_id, file_id)
) WITHOUT ROWID;
CREATE INDEX group_members_file ON group_members(file_id);

CREATE TABLE variants (
    group_id INTEGER NOT NULL,
    idx      INTEGER NOT NULL,
    size     INTEGER NOT NULL,
    full_md5 TEXT    NOT NULL,
    PRIMARY KEY (group_id, idx)
) WITHOUT ROWID;

CREATE TABLE variant_prefix_of (
    group_id INTEGER NOT NULL,
    shorter  INTEGER NOT NULL,
    longer   INTEGER NOT NULL,
    PRIMARY KEY (group_id, shorter, longer)
) WITHOUT ROWID;

CREATE TABLE folder_pairs (
    id              INTEGER PRIMARY KEY,
    a               INTEGER NOT NULL,
    b               INTEGER NOT NULL,
    relation        TEXT    NOT NULL,
    common          INTEGER NOT NULL,
    only_a          INTEGER NOT NULL,
    only_b          INTEGER NOT NULL,
    partial_only_a  INTEGER NOT NULL,
    partial_only_b  INTEGER NOT NULL,
    a_more_complete INTEGER NOT NULL,
    b_more_complete INTEGER NOT NULL,
    jaccard         REAL    NOT NULL,
    keep            TEXT    NOT NULL,
    keep_folder     INTEGER NOT NULL,
    reason          TEXT    NOT NULL
);
CREATE INDEX folder_pairs_a ON folder_pairs(a);
CREATE INDEX folder_pairs_b ON folder_pairs(b);

CREATE TABLE empty_files (file_id INTEGER PRIMARY KEY);
CREATE TABLE errors (id INTEGER PRIMARY KEY, path BLOB NOT NULL, display TEXT NOT NULL, message TEXT NOT NULL);
CREATE TABLE roots (id INTEGER PRIMARY KEY, path BLOB NOT NULL, display TEXT NOT NULL);
"#;
