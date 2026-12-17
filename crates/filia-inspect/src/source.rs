//! Bounded, read-only access to a file's bytes.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

/// Most bytes read from one file by all checks together.
pub const READ_BUDGET: u64 = 8 << 20;

/// Bytes of a file (or of a buffer, for nested structures and tests).
pub trait Bytes {
    fn len(&self) -> u64;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Up to `len` bytes from `off` (fewer at the end).
    fn read(&mut self, off: u64, len: usize) -> io::Result<Vec<u8>>;
}

pub struct FileBytes {
    file: File,
    size: u64,
    budget: u64,
}

impl FileBytes {
    pub fn open(p: &Path) -> io::Result<Self> {
        let file = File::open(p)?;
        let size = file.metadata()?.len();
        Ok(Self {
            file,
            size,
            budget: READ_BUDGET,
        })
    }
}

/// Reading stopped because a file needs more than [`READ_BUDGET`] bytes.
pub fn budget_error() -> io::Error {
    io::Error::other("read limit of the inspection reached")
}

pub fn is_budget_error(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::Other && e.to_string().contains("read limit")
}

impl Bytes for FileBytes {
    fn len(&self) -> u64 {
        self.size
    }

    fn read(&mut self, off: u64, len: usize) -> io::Result<Vec<u8>> {
        if off >= self.size {
            return Ok(Vec::new());
        }
        let n = (len as u64).min(self.size - off);
        if n > self.budget {
            return Err(budget_error());
        }
        self.budget -= n;
        self.file.seek(SeekFrom::Start(off))?;
        let mut buf = vec![0u8; n as usize];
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
        Ok(self.0[s..e].to_vec())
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
