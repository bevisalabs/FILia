//! Stage 2 for archives and compressed files: they are opened and every file
//! inside is checked like a file on disk (its name, its type, its structure,
//! and what is inside it in turn). The archive itself always gets the signal
//! `container:<type>`, so it can be looked at separately.
//!
//! The formats are read with existing pure-Rust libraries: `zip`, `sevenz-rust2`,
//! `tar`, `flate2` (gzip), `bzip2` (libbz2-rs), `lzma-rust2` (xz) and `ruzstd`
//! (zstd). Nothing is written to disk except temporary files for members larger
//! than [`source::SPOOL_MEMORY`], which are deleted right after their check.
//! There is no size limit: a decompression ratio far beyond normal is reported
//! (`unpack:bomb`) and the time limit per file still applies.
//!
//! Opening is **off by default** ([`set_open`]) until it runs in a sandbox:
//! archive formats are favourite exploit targets. The archive's own finding
//! is always there.

use crate::analysis::{Analysis, Ctx, MAX_NESTING};
use std::sync::atomic::{AtomicBool, Ordering};

/// Whether archives, compressed files and PDF attachments are opened. Off by
/// default: unpackers are a favourite target of exploits, so opening should
/// run in a sandbox (stage 5); until it does, the user turns it on
/// (`--open-archives`). Every archive still gets its `container:` signal.
static OPEN: AtomicBool = AtomicBool::new(false);

/// Turns opening archives and PDF attachments on or off (all threads).
pub fn set_open(on: bool) {
    OPEN.store(on, Ordering::Relaxed);
}

/// Whether archives and PDF attachments are opened.
pub fn open() -> bool {
    OPEN.load(Ordering::Relaxed)
}
use crate::source::{self, Bytes, Reader};
use std::io::{self, Read};

/// A member that unpacks to more than this many times its packed size, and to
/// at least [`BOMB_MIN`] bytes, is reported as a decompression bomb.
pub const BOMB_RATIO: u64 = 100;
pub const BOMB_MIN: u64 = 256 << 20;

#[derive(Default)]
struct Tally {
    members: u64,
    unpacked: u64,
    encrypted: Vec<String>,
    failed: Vec<String>,
    bomb: Option<String>,
    unsafe_paths: Vec<String>,
}

fn kind_name(t: &str) -> &'static str {
    match t {
        "zip" => "ZIP archive",
        "7z" => "7z archive",
        "rar" => "RAR archive",
        "tar" => "tar archive",
        "gzip" => "gzip-compressed file",
        "bzip2" => "bzip2-compressed file",
        "xz" => "xz-compressed file",
        "zstd" => "zstd-compressed file",
        _ => "archive",
    }
}

/// `in_stream`: the archive is the content of a compressed stream (`.tar.gz`);
/// it then reports itself through the stream's `container:` signal.
pub fn walk(
    t: &str,
    src: &mut dyn Bytes,
    a: &mut Analysis,
    ctx: &mut Ctx<'_>,
    in_stream: bool,
) -> io::Result<()> {
    let what = kind_name(t);
    if ctx.depth() >= MAX_NESTING {
        a.signal(
            format!("container:{t}"),
            format!("a {what}, not opened"),
            Some(0),
        );
        a.signal(
            "unpack:depth",
            format!("the {what} is not opened: files nested more than {MAX_NESTING} deep"),
            Some(0),
        );
        return Ok(());
    }
    if !open() {
        if !in_stream {
            a.signal(
                format!("container:{t}"),
                format!(
                    "a {what}; the files inside were not checked: opening archives is off until it runs in a sandbox (turn it on with --open-archives)"
                ),
                Some(0),
            );
        }
        return Ok(());
    }
    let mut tally = Tally::default();
    let name = file_name(a);
    // the unpacking libraries read hostile data: a panic in one of them is
    // a damaged archive, not the end of the inspection
    let unpack = |src: &mut dyn Bytes, ctx: &mut Ctx<'_>, tally: &mut Tally| {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match t {
            "zip" => zip(src, ctx, tally),
            "7z" => sevenz(src, ctx, tally),
            "tar" => tar(src, ctx, tally),
            _ => stream(t, src, &name, ctx, tally),
        }));
        r.unwrap_or_else(|_| Err(io::Error::other("the unpacker failed on this data")))
    };
    let res = match t {
        "zip" | "7z" | "tar" | "gzip" | "bzip2" | "xz" | "zstd" => unpack(src, ctx, &mut tally),
        _ => {
            a.signal(
                "unpack:unsupported",
                format!("FILia cannot open {what}s yet: the files inside were not checked"),
                Some(0),
            );
            Ok(())
        }
    };
    a.members = tally.members;
    a.unpacked = tally.unpacked;
    let summary = format!(
        "a {what} with {} file(s), {} bytes unpacked",
        tally.members, tally.unpacked
    );
    if in_stream {
        ctx.child_summary = Some(summary);
    } else {
        let detail = match (t, ctx.child_summary.take()) {
            ("rar", _) => format!("a {what}"),
            (_, Some(inner)) => {
                format!("a {what} holding {inner}; each file inside was checked too")
            }
            _ => format!("{summary}; each file inside was checked too"),
        };
        a.signal(format!("container:{t}"), detail, Some(0));
    }
    if !tally.encrypted.is_empty() {
        a.signal(
            "unpack:encrypted",
            format!(
                "{} file(s) in the {what} are encrypted and could not be checked: {}",
                tally.encrypted.len(),
                list(&tally.encrypted)
            ),
            Some(0),
        );
    }
    if !tally.failed.is_empty() {
        a.signal(
            "unpack:damaged",
            format!(
                "parts of the {what} could not be unpacked: {}",
                list(&tally.failed)
            ),
            Some(0),
        );
    }
    if let Some(b) = tally.bomb {
        a.signal("unpack:bomb", b, Some(0));
    }
    if !tally.unsafe_paths.is_empty() {
        a.signal(
            "unpack:path",
            format!(
                "the {what} holds paths that leave the folder it is unpacked to: {}",
                list(&tally.unsafe_paths)
            ),
            Some(0),
        );
    }
    match res {
        Err(e) if source::guard_reason(&e).is_none() => {
            a.signal(
                "unpack:damaged",
                format!("the {what} cannot be read: {e}"),
                Some(0),
            );
            Ok(())
        }
        other => other,
    }
}

fn list(v: &[String]) -> String {
    let shown: Vec<String> = v.iter().take(5).map(|s| crate::visible(s)).collect();
    if v.len() > 5 {
        format!("{} and {} more", shown.join(", "), v.len() - 5)
    } else {
        shown.join(", ")
    }
}

/// The file name the analysis started with (for the name of a compressed
/// file's content: `photo.jpg.gz` holds `photo.jpg`).
fn file_name(a: &Analysis) -> String {
    a.regions
        .iter()
        .find(|r| r.location == "file name")
        .map(|r| String::from_utf8_lossy(&r.bytes).into_owned())
        .unwrap_or_default()
}

/// Whether a member path would be written outside the target folder.
pub fn unsafe_path(p: &str) -> bool {
    let p = p.trim();
    p.starts_with('/')
        || p.starts_with('\\')
        || p.as_bytes().get(1) == Some(&b':')
        || p.split(['/', '\\']).any(|c| c == "..")
}

/// Unpacks one member and checks it.
fn member(
    ctx: &mut Ctx<'_>,
    t: &mut Tally,
    path: &str,
    packed: u64,
    data: &mut dyn Read,
) -> io::Result<()> {
    if unsafe_path(path) {
        t.unsafe_paths.push(path.to_string());
    }
    let (spool, err) = source::spool(data);
    if let Some(e) = err {
        if source::guard_reason(&e).is_some() {
            return Err(e);
        }
        t.failed.push(format!("{path} ({e})"));
    }
    t.members += 1;
    t.unpacked += spool.len();
    if t.bomb.is_none()
        && spool.len() >= BOMB_MIN
        && spool.len() > packed.saturating_mul(BOMB_RATIO)
    {
        t.bomb = Some(format!(
            "{path} unpacks from {packed} to {} bytes, more than {BOMB_RATIO} times its size: a decompression bomb",
            spool.len()
        ));
    }
    let mut b = spool.finish()?;
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    ctx.member(&mut b, path.to_string(), name, None)
}

fn zip(src: &mut dyn Bytes, ctx: &mut Ctx<'_>, t: &mut Tally) -> io::Result<()> {
    let mut z = zip::ZipArchive::new(Reader::new(src)).map_err(io::Error::other)?;
    for i in 0..z.len() {
        source::check_time()?;
        let (path, encrypted, method, packed, dir, link) = match z.by_index_raw(i) {
            Ok(f) => (
                f.name()
                    .map(|n| n.into_owned())
                    .unwrap_or_else(|_| format!("#{i}")),
                f.encrypted(),
                f.compression(),
                f.compressed_size(),
                f.is_dir(),
                f.is_symlink(),
            ),
            Err(e) => {
                t.failed.push(format!("entry {i} ({e})"));
                continue;
            }
        };
        if dir {
            if unsafe_path(&path) {
                t.unsafe_paths.push(path);
            }
            continue;
        }
        if encrypted {
            t.encrypted.push(path);
            continue;
        }
        if link {
            // a link: its target must not leave the folder either
            if let Ok(mut f) = z.by_index(i) {
                let mut target = Vec::new();
                let _ = f.by_ref().take(4096).read_to_end(&mut target);
                let target = String::from_utf8_lossy(&target).into_owned();
                if unsafe_path(&target) {
                    t.unsafe_paths.push(format!("{path} -> {target}"));
                }
            }
            continue;
        }
        let opened = match z.by_index(i) {
            Ok(mut f) => {
                member(ctx, t, &path, packed, &mut f)?;
                None
            }
            Err(e) => Some(e),
        };
        match opened {
            None => {}
            Some(_) if is_zstd(method) => {
                // zstd members, unpacked with the pure-Rust ruzstd
                let mut raw = z.by_index_raw(i).map_err(io::Error::other)?;
                match ruzstd::decoding::StreamingDecoder::new(&mut raw) {
                    Ok(mut d) => member(ctx, t, &path, packed, &mut d)?,
                    Err(e) => t.failed.push(format!("{path} ({e})")),
                }
            }
            Some(e) => t.failed.push(format!("{path} ({e})")),
        }
    }
    Ok(())
}

/// Zstandard (method 93), which the zip crate is built without (its zstd
/// support is C code); ruzstd unpacks it instead.
fn is_zstd(m: zip::CompressionMethod) -> bool {
    let d = format!("{m:?}").to_ascii_lowercase();
    d.contains("zstd") || d.contains("93")
}

fn sevenz(src: &mut dyn Bytes, ctx: &mut Ctx<'_>, t: &mut Tally) -> io::Result<()> {
    use sevenz_rust2::{ArchiveReader, Error, Password};
    let mut r = match ArchiveReader::new(Reader::new(src), Password::empty()) {
        Ok(r) => r,
        Err(Error::PasswordRequired | Error::MaybeBadPassword(_)) => {
            t.encrypted
                .push("all files (the list of files is encrypted too)".into());
            return Ok(());
        }
        Err(e) => return Err(io::Error::other(e.to_string())),
    };
    let mut stop: Option<io::Error> = None;
    let res = r.for_each_entries(|entry, data| {
        if entry.is_directory {
            if unsafe_path(&entry.name) {
                t.unsafe_paths.push(entry.name.clone());
            }
            return Ok(true);
        }
        let res = if entry.has_stream {
            member(ctx, t, &entry.name, entry.compressed_size, data)
        } else {
            member(ctx, t, &entry.name, 0, &mut io::empty())
        };
        match res {
            Ok(()) => Ok(true),
            Err(e) => {
                stop = Some(e);
                Ok(false)
            }
        }
    });
    if let Some(e) = stop {
        return Err(e);
    }
    match res {
        Ok(()) => Ok(()),
        Err(Error::PasswordRequired | Error::MaybeBadPassword(_)) => {
            t.encrypted.push("files in encrypted blocks".into());
            Ok(())
        }
        Err(e) => {
            t.failed.push(e.to_string());
            Ok(())
        }
    }
}

fn tar(src: &mut dyn Bytes, ctx: &mut Ctx<'_>, t: &mut Tally) -> io::Result<()> {
    use tar::EntryType;
    let mut ar = tar::Archive::new(Reader::new(src));
    for entry in ar.entries()? {
        source::check_time()?;
        let mut e = match entry {
            Ok(e) => e,
            Err(e) => {
                t.failed.push(e.to_string());
                break;
            }
        };
        let path = String::from_utf8_lossy(&e.path_bytes()).into_owned();
        let kind = e.header().entry_type();
        match kind {
            EntryType::Regular | EntryType::Continuous | EntryType::GNUSparse => {
                let packed = e.size();
                member(ctx, t, &path, packed, &mut e)?;
            }
            EntryType::Symlink | EntryType::Link => {
                let target = e
                    .link_name_bytes()
                    .map(|l| String::from_utf8_lossy(&l).into_owned())
                    .unwrap_or_default();
                if unsafe_path(&path) || unsafe_path(&target) {
                    t.unsafe_paths.push(format!("{path} -> {target}"));
                }
            }
            _ => {
                if unsafe_path(&path) {
                    t.unsafe_paths.push(path);
                }
            }
        }
    }
    Ok(())
}

/// A single compressed stream (gzip, bzip2, xz, zstd): its content is one file.
fn stream(
    kind: &str,
    src: &mut dyn Bytes,
    outer: &str,
    ctx: &mut Ctx<'_>,
    t: &mut Tally,
) -> io::Result<()> {
    let packed = src.len();
    let inner = inner_name(outer);
    ctx.stream_child = true;
    ctx.child_summary = None;
    let r = io::BufReader::with_capacity(1 << 20, Reader::new(src));
    match kind {
        "gzip" => {
            let mut d = flate2::bufread::MultiGzDecoder::new(r);
            member(ctx, t, &inner, packed, &mut d)
        }
        "bzip2" => {
            let mut d = bzip2::bufread::MultiBzDecoder::new(r);
            member(ctx, t, &inner, packed, &mut d)
        }
        "xz" => {
            let mut d = lzma_rust2::XzReader::new(r, true);
            member(ctx, t, &inner, packed, &mut d)
        }
        _ => match ruzstd::decoding::StreamingDecoder::new(r) {
            Ok(mut d) => member(ctx, t, &inner, packed, &mut d),
            Err(e) => {
                t.failed.push(e.to_string());
                Ok(())
            }
        },
    }
}

/// `photo.jpg.gz` -> `photo.jpg`, `x.tgz` -> `x.tar`.
fn inner_name(outer: &str) -> String {
    let lower = outer.to_ascii_lowercase();
    for (ext, repl) in [
        (".tgz", ".tar"),
        (".tbz2", ".tar"),
        (".tbz", ".tar"),
        (".txz", ".tar"),
        (".tzst", ".tar"),
        (".gz", ""),
        (".bz2", ""),
        (".xz", ""),
        (".zst", ""),
    ] {
        if lower.ends_with(ext) {
            return format!("{}{repl}", &outer[..outer.len() - ext.len()]);
        }
    }
    if outer.is_empty() {
        "(unpacked content)".into()
    } else {
        format!("{outer} (unpacked)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert!(unsafe_path("../../etc/passwd"));
        assert!(unsafe_path("/etc/cron.d/x"));
        assert!(unsafe_path("..\\..\\Startup\\x.bat"));
        assert!(unsafe_path("C:\\Windows\\x.dll"));
        assert!(!unsafe_path("photos/2024/a..b.jpg"));
        assert!(!unsafe_path("photos/a.jpg"));
    }

    #[test]
    fn inner_names() {
        assert_eq!(inner_name("photo.jpg.gz"), "photo.jpg");
        assert_eq!(inner_name("Photos.TGZ"), "Photos.tar");
        assert_eq!(inner_name(""), "(unpacked content)");
    }
}
