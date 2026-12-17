//! Read-only access to a file's bytes, with no limit on the file size.
//!
//! The checks follow each file's structure through the whole file. Only time,
//! memory and temporary disk space are guarded: a check that runs past the
//! time limit of its file, a single read that would need more than
//! [`MAX_READ`] bytes of memory, or unpacking that would write more than the
//! temporary-space limit of its file stops with a [`guard_error`], which the
//! analysis reports as the signal `limit` (never a silent skip).

use std::cell::Cell;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Most bytes one read may hold in memory. Walks read headers, metadata and
/// windows of data, never whole large files at once.
pub const MAX_READ: usize = 64 << 20;

/// Default time a file may take, including everything inside it (members of
/// archives, embedded files). `None` in [`set_time_limit`] turns it off.
pub const DEFAULT_TIME_LIMIT: Duration = Duration::from_secs(300);

/// Default temporary disk space one file may use for what is unpacked from
/// it (members larger than [`SPOOL_MEMORY`] go to temporary files).
pub const DEFAULT_TEMP_LIMIT: u64 = 64 << 30;

thread_local! {
    static DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
    /// Bytes written to temporary files for the current file.
    static SPOOLED: Cell<u64> = const { Cell::new(0) };
}

/// Temporary disk space per file in bytes; 0: none.
static TEMP_LIMIT: AtomicU64 = AtomicU64::new(DEFAULT_TEMP_LIMIT);

/// The temporary disk space one file may use, for inspections started from
/// now on (all threads); `None`: no limit.
pub fn set_temp_limit(limit: Option<u64>) {
    TEMP_LIMIT.store(limit.map_or(0, |l| l.max(1)), Ordering::Relaxed);
}

/// The temporary disk space per file.
pub fn temp_limit() -> Option<u64> {
    match TEMP_LIMIT.load(Ordering::Relaxed) {
        0 => None,
        b => Some(b),
    }
}

/// Counts `n` more bytes written to temporary files for the current file;
/// fails with a [`guard_error`] past the limit.
fn spend_temp(n: u64) -> io::Result<()> {
    let used = SPOOLED.with(|s| {
        let v = s.get() + n;
        s.set(v);
        v
    });
    match temp_limit() {
        Some(l) if used > l => Err(guard_error(format!(
            "stopped after writing {} MiB of unpacked data to temporary files, the limit per file (inspect.temp_limit)",
            l >> 20
        ))),
        _ => Ok(()),
    }
}

/// Time limit per file in milliseconds; 0: none.
static LIMIT_MS: AtomicU64 = AtomicU64::new(DEFAULT_TIME_LIMIT.as_millis() as u64);

/// The time limit per file for inspections started from now on (all threads).
pub fn set_time_limit(limit: Option<Duration>) {
    let ms = limit.map_or(0, |l| (l.as_millis() as u64).max(1));
    LIMIT_MS.store(ms, Ordering::Relaxed);
}

/// The time limit per file.
pub fn time_limit() -> Option<Duration> {
    match LIMIT_MS.load(Ordering::Relaxed) {
        0 => None,
        ms => Some(Duration::from_millis(ms)),
    }
}

/// Starts the clock for one file on this thread, unless one is running (files
/// inside an archive share the time of the archive). Dropping the returned
/// guard stops the clock it started.
pub fn start_clock() -> Clock {
    let started = DEADLINE.with(|d| {
        if d.get().is_some() {
            false
        } else {
            d.set(time_limit().map(|l| Instant::now() + l));
            SPOOLED.with(|s| s.set(0));
            true
        }
    });
    Clock { started }
}

pub struct Clock {
    started: bool,
}

impl Drop for Clock {
    fn drop(&mut self) {
        if self.started {
            DEADLINE.with(|d| d.set(None));
            SPOOLED.with(|s| s.set(0));
        }
    }
}

/// Time left for the current file, if a clock runs.
pub fn time_left() -> Option<Duration> {
    DEADLINE
        .with(Cell::get)
        .map(|d| d.saturating_duration_since(Instant::now()))
}

/// Fails with a [`guard_error`] once the file's time is up.
pub fn check_time() -> io::Result<()> {
    match DEADLINE.with(Cell::get) {
        Some(d) if Instant::now() > d => Err(guard_error(format!(
            "stopped after {:.1} s, the time limit per file",
            time_limit().map_or(0.0, |l| l.as_secs_f64())
        ))),
        _ => Ok(()),
    }
}

/// A check stopped by the time or memory guard; the message says which.
#[derive(Debug)]
struct Guard(String);

impl std::fmt::Display for Guard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Guard {}

pub fn guard_error(why: impl Into<String>) -> io::Error {
    io::Error::other(Guard(why.into()))
}

/// The reason, if `e` came from the time or memory guard.
pub fn guard_reason(e: &io::Error) -> Option<String> {
    e.get_ref()
        .and_then(|i| i.downcast_ref::<Guard>())
        .map(|g| g.0.clone())
}

/// Bytes of a file (or of a buffer, an unpacked member, a part of a file).
pub trait Bytes {
    fn len(&self) -> u64;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Up to `len` bytes from `off` (fewer at the end).
    fn read(&mut self, off: u64, len: usize) -> io::Result<Vec<u8>>;
    /// The file on disk that holds exactly these bytes, if there is one (for
    /// engines that read files themselves, such as YARA).
    fn path(&self) -> Option<&Path> {
        None
    }
}

fn check_read(len: usize) -> io::Result<()> {
    check_time()?;
    if len > MAX_READ {
        return Err(guard_error(format!(
            "one structure needed {len} bytes in memory at once (most: {MAX_READ})"
        )));
    }
    Ok(())
}

/// A file on disk.
pub struct FileBytes {
    file: File,
    size: u64,
    path: Option<std::path::PathBuf>,
}

impl FileBytes {
    pub fn open(p: &Path) -> io::Result<Self> {
        let mut f = Self::from_file(File::open(p)?)?;
        f.path = Some(p.to_path_buf());
        Ok(f)
    }

    pub fn from_file(file: File) -> io::Result<Self> {
        let size = file.metadata()?.len();
        Ok(Self {
            file,
            size,
            path: None,
        })
    }
}

impl Bytes for FileBytes {
    fn len(&self) -> u64 {
        self.size
    }

    fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    fn read(&mut self, off: u64, len: usize) -> io::Result<Vec<u8>> {
        if off >= self.size {
            return Ok(Vec::new());
        }
        let n = (len as u64).min(self.size - off) as usize;
        check_read(n)?;
        self.file.seek(SeekFrom::Start(off))?;
        let mut buf = vec![0u8; n];
        let mut got = 0;
        while got < buf.len() {
            match self.file.read(&mut buf[got..]) {
                Ok(0) => break,
                Ok(k) => got += k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        buf.truncate(got);
        Ok(buf)
    }
}

/// An in-memory buffer.
pub struct SliceBytes<'a>(pub &'a [u8]);

impl Bytes for SliceBytes<'_> {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn read(&mut self, off: u64, len: usize) -> io::Result<Vec<u8>> {
        let s = (off as usize).min(self.0.len());
        let e = s.saturating_add(len).min(self.0.len());
        check_read(e - s)?;
        Ok(self.0[s..e].to_vec())
    }
}

/// The part `[start, start + len)` of other bytes, e.g. data appended after
/// the end of an image, opened as a file of its own.
pub struct Window<'a> {
    pub inner: &'a mut dyn Bytes,
    pub start: u64,
    pub len: u64,
}

impl Bytes for Window<'_> {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&mut self, off: u64, len: usize) -> io::Result<Vec<u8>> {
        if off >= self.len {
            return Ok(Vec::new());
        }
        let n = (len as u64).min(self.len - off) as usize;
        self.inner.read(self.start + off, n)
    }
}

/// Sequential reading of [`Bytes`] (`Read + Seek`), for the libraries that
/// open archives and compressed streams.
pub struct Reader<'a> {
    src: &'a mut dyn Bytes,
    pos: u64,
}

impl<'a> Reader<'a> {
    pub fn new(src: &'a mut dyn Bytes) -> Self {
        Self { src, pos: 0 }
    }
    pub fn at(src: &'a mut dyn Bytes, pos: u64) -> Self {
        Self { src, pos }
    }
}

/// Chunk size of [`Reader`] reads.
const CHUNK: usize = 1 << 20;

impl Read for Reader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let b = self.src.read(self.pos, buf.len().min(CHUNK))?;
        buf[..b.len()].copy_from_slice(&b);
        self.pos += b.len() as u64;
        Ok(b.len())
    }
}

impl Seek for Reader<'_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let len = self.src.len() as i128;
        let p = match to {
            SeekFrom::Start(p) => i128::from(p),
            SeekFrom::End(d) => len + i128::from(d),
            SeekFrom::Current(d) => i128::from(self.pos) + i128::from(d),
        };
        if p < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek before the start",
            ));
        }
        self.pos = p as u64;
        Ok(self.pos)
    }
}

/// Bytes of one byte position at a time, read through a window (for formats
/// that are walked byte by byte, such as GIF blocks).
pub struct Cursor<'a> {
    src: &'a mut dyn Bytes,
    start: u64,
    buf: Vec<u8>,
}

impl<'a> Cursor<'a> {
    pub fn new(src: &'a mut dyn Bytes) -> Self {
        Self {
            src,
            start: 0,
            buf: Vec::new(),
        }
    }

    pub fn len(&self) -> u64 {
        self.src.len()
    }

    pub fn is_empty(&self) -> bool {
        self.src.is_empty()
    }

    /// The byte at `pos`, `None` after the end.
    pub fn byte(&mut self, pos: u64) -> io::Result<Option<u8>> {
        if pos < self.start || pos >= self.start + self.buf.len() as u64 {
            if pos >= self.src.len() {
                return Ok(None);
            }
            self.buf = self.src.read(pos, CHUNK)?;
            self.start = pos;
        }
        Ok(self.buf.get((pos - self.start) as usize).copied())
    }

    /// Up to `n` bytes from `pos`.
    pub fn bytes(&mut self, pos: u64, n: usize) -> io::Result<Vec<u8>> {
        if pos >= self.start && pos + n as u64 <= self.start + self.buf.len() as u64 {
            let s = (pos - self.start) as usize;
            return Ok(self.buf[s..s + n].to_vec());
        }
        self.src.read(pos, n)
    }
}

/// Unpacked data of unknown size: kept in memory up to [`SPOOL_MEMORY`] bytes,
/// then moved to a temporary file that is deleted when it is dropped. There is
/// no size limit; the time guard is checked on every write.
pub struct Spool {
    mem: Vec<u8>,
    file: Option<tempfile::NamedTempFile>,
    len: u64,
}

/// Unpacked data kept in memory before it goes to a temporary file.
pub const SPOOL_MEMORY: usize = 32 << 20;

impl Spool {
    pub fn new() -> Self {
        Self {
            mem: Vec::new(),
            file: None,
            len: 0,
        }
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The data, ready to be read.
    pub fn finish(self) -> io::Result<SpoolBytes> {
        Ok(match self.file {
            None => SpoolBytes::Mem(self.mem),
            Some(mut f) => {
                f.flush()?;
                let mut b = FileBytes::from_file(f.reopen()?)?;
                b.path = Some(f.path().to_path_buf());
                // the file is deleted when `f` is dropped, after the check
                SpoolBytes::File(b, f)
            }
        })
    }
}

impl Default for Spool {
    fn default() -> Self {
        Self::new()
    }
}

impl Write for Spool {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        check_time()?;
        if let Some(f) = &mut self.file {
            spend_temp(buf.len() as u64)?;
            f.write_all(buf)?;
        } else if self.mem.len() + buf.len() > SPOOL_MEMORY {
            spend_temp((self.mem.len() + buf.len()) as u64)?;
            let mut f = tempfile::NamedTempFile::new()?;
            f.write_all(&self.mem)?;
            f.write_all(buf)?;
            self.mem = Vec::new();
            self.file = Some(f);
        } else {
            self.mem.extend_from_slice(buf);
        }
        self.len += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.file {
            Some(f) => f.flush(),
            None => Ok(()),
        }
    }
}

/// The bytes of a finished [`Spool`].
pub enum SpoolBytes {
    Mem(Vec<u8>),
    File(FileBytes, tempfile::NamedTempFile),
}

impl Bytes for SpoolBytes {
    fn len(&self) -> u64 {
        match self {
            Self::Mem(v) => v.len() as u64,
            Self::File(f, _) => f.len(),
        }
    }
    fn path(&self) -> Option<&Path> {
        match self {
            Self::Mem(_) => None,
            Self::File(f, _) => f.path(),
        }
    }
    fn read(&mut self, off: u64, len: usize) -> io::Result<Vec<u8>> {
        match self {
            Self::Mem(v) => SliceBytes(v).read(off, len),
            Self::File(f, _) => f.read(off, len),
        }
    }
}

/// Copies `r` into a new [`Spool`]. Returns the spool and whether `r` ended
/// with an error (then the spool holds what was unpacked before it).
pub fn spool(r: &mut dyn Read) -> (Spool, Option<io::Error>) {
    let mut s = Spool::new();
    let mut buf = vec![0u8; 256 << 10];
    loop {
        match r.read(&mut buf) {
            Ok(0) => return (s, None),
            Ok(n) => {
                if let Err(e) = s.write_all(&buf[..n]) {
                    return (s, Some(e));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return (s, Some(e)),
        }
    }
}

pub fn be16(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(i..i + 2)?.try_into().ok()?))
}
pub fn be32(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?))
}
pub fn be64(b: &[u8], i: usize) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(i..i + 8)?.try_into().ok()?))
}
pub fn le16(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(i..i + 2)?.try_into().ok()?))
}
pub fn le32(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?))
}

/// Position of `needle` in `hay`.
pub fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Last position of `needle` in `hay`.
pub fn rfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).rposition(|w| w == needle)
}

/// Shannon entropy of `b` in bits per byte (0–8).
pub fn entropy(b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let mut h = [0u64; 256];
    for &x in b {
        h[x as usize] += 1;
    }
    let n = b.len() as f64;
    h.iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}
