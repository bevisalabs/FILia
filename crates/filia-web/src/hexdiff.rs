//! Byte comparison of two files of a report, for the hex view of partial
//! matches. Reads only files listed in the report, read-only, a bounded window
//! per request; finding the next difference reads at most [`SEARCH_CAP`] bytes.

use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

/// The most bytes compared while looking for the next difference.
pub const SEARCH_CAP: u64 = 1 << 30;
/// Bytes per window: default and maximum.
pub const WINDOW: u64 = 512;
pub const MAX_WINDOW: u64 = 4096;
const CHUNK: usize = 1 << 20;

#[derive(Debug, Clone, Deserialize)]
pub struct HexQuery {
    /// File ids from the report.
    pub a: u64,
    pub b: u64,
    /// Look for the first difference at or after this offset (default 0).
    pub from: Option<u64>,
    /// Show the window at this offset instead of looking for a difference.
    pub at: Option<u64>,
    /// Window length in bytes (default 512, at most 4096).
    pub len: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HexSide {
    pub id: u64,
    pub path: String,
    /// Size on disk now.
    pub size: u64,
    /// Size or modification time differ from the scan: the file changed since.
    pub changed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct HexDiff {
    pub a: HexSide,
    pub b: HexSide,
    /// The difference found (at or after `from`); `None`: no difference up to
    /// `searched_to`, which is the end of both files if `identical_to_end`.
    pub diff: Option<u64>,
    pub searched_to: u64,
    pub identical_to_end: bool,
    /// The difference is where the shorter file ends (a truncated copy).
    pub at_end_of_shorter: bool,
    /// The window: its first offset, and the bytes of each file (hex, may be
    /// shorter than the window where a file ends).
    pub start: u64,
    pub len: u64,
    pub a_hex: String,
    pub b_hex: String,
}

/// The offset of the first differing byte at or after `from`, comparing at
/// most `cap` bytes; a file ending before the other counts as a difference.
/// `Ok((Some(offset), _))`, or `Ok((None, searched_to))`.
pub fn first_difference(a: &Path, b: &Path, from: u64, cap: u64) -> io::Result<(Option<u64>, u64)> {
    let (mut fa, mut fb) = (File::open(a)?, File::open(b)?);
    let (sa, sb) = (fa.metadata()?.len(), fb.metadata()?.len());
    let common = sa.min(sb);
    if from >= common {
        return Ok((
            (sa != sb && from <= common).then_some(common),
            from.max(common),
        ));
    }
    fa.seek(SeekFrom::Start(from))?;
    fb.seek(SeekFrom::Start(from))?;
    let (mut ba, mut bb) = (vec![0u8; CHUNK], vec![0u8; CHUNK]);
    let end = common.min(from.saturating_add(cap));
    let mut pos = from;
    while pos < end {
        let n = (end - pos).min(CHUNK as u64) as usize;
        fa.read_exact(&mut ba[..n])?;
        fb.read_exact(&mut bb[..n])?;
        if let Some(i) = ba[..n].iter().zip(&bb[..n]).position(|(x, y)| x != y) {
            return Ok((Some(pos + i as u64), pos + i as u64));
        }
        pos += n as u64;
    }
    if pos == common && sa != sb {
        return Ok((Some(common), common));
    }
    Ok((None, pos))
}

/// The most bytes compared for a block map.
pub const BLOCK_CAP: u64 = 16 << 30;
/// The most differing blocks listed.
pub const MAX_BLOCKS: usize = 20_000;

#[derive(Debug, Clone, Deserialize)]
pub struct BlockQuery {
    pub a: u64,
    pub b: u64,
    /// Block size in bytes: a power of two from 4 KiB to 1 GiB (default 64 KiB).
    pub block: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BlockDiff {
    pub a: HexSide,
    pub b: HexSide,
    pub block: u64,
    /// Blocks (index = offset / block) with at least one differing byte, within
    /// the bytes both files have.
    pub diff_blocks: Vec<u64>,
    /// More differing blocks than listed.
    pub more: bool,
    /// Compared up to this offset (the shorter file's end, or the cap).
    pub compared_to: u64,
}

/// Indices of the blocks in which `a` and `b` differ, over the bytes both have,
/// comparing at most `cap` bytes and listing at most `max` blocks.
pub fn block_differences(
    a: &Path,
    b: &Path,
    block: u64,
    cap: u64,
    max: usize,
) -> io::Result<(Vec<u64>, bool, u64)> {
    let (mut fa, mut fb) = (File::open(a)?, File::open(b)?);
    let common = fa.metadata()?.len().min(fb.metadata()?.len()).min(cap);
    let (mut ba, mut bb) = (vec![0u8; CHUNK], vec![0u8; CHUNK]);
    let mut out: Vec<u64> = Vec::new();
    let mut pos = 0u64;
    while pos < common {
        let n = (common - pos).min(CHUNK as u64) as usize;
        fa.read_exact(&mut ba[..n])?;
        fb.read_exact(&mut bb[..n])?;
        let mut i = 0usize;
        while i < n {
            // the rest of the current block within this chunk
            let off = pos + i as u64;
            let end = (((off / block) + 1) * block - pos).min(n as u64) as usize;
            if ba[i..end] != bb[i..end] {
                let idx = off / block;
                if out.last() != Some(&idx) {
                    if out.len() == max {
                        return Ok((out, true, off));
                    }
                    out.push(idx);
                }
            }
            i = end;
        }
        pos += n as u64;
    }
    Ok((out, false, pos))
}

/// Up to `len` bytes of a file from `start`, as lowercase hex.
pub fn read_hex(p: &Path, start: u64, len: u64) -> io::Result<String> {
    let mut f = File::open(p)?;
    f.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::with_capacity(len as usize);
    f.take(len).read_to_end(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// The window start shown for a difference at `d`: a few rows before it.
pub fn window_start(d: u64) -> u64 {
    d.saturating_sub(64) / 16 * 16
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files(a: &[u8], b: &[u8]) -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let (pa, pb) = (d.path().join("a"), d.path().join("b"));
        std::fs::write(&pa, a).unwrap();
        std::fs::write(&pb, b).unwrap();
        (d, pa, pb)
    }

    #[test]
    fn finds_differences_ends_and_identical_files() {
        let base: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
        let mut edited = base.clone();
        edited[2_500_000] ^= 0xff;
        edited[2_500_010] ^= 0xff;
        let (_d, a, b) = files(&base, &edited);
        assert_eq!(
            first_difference(&a, &b, 0, SEARCH_CAP).unwrap(),
            (Some(2_500_000), 2_500_000)
        );
        assert_eq!(
            first_difference(&a, &b, 2_500_001, SEARCH_CAP).unwrap().0,
            Some(2_500_010)
        );
        assert_eq!(
            first_difference(&a, &b, 2_500_011, SEARCH_CAP).unwrap(),
            (None, 3_000_000)
        );
        // the search stops at the cap and says how far it got
        assert_eq!(
            first_difference(&a, &b, 0, 1_000_000).unwrap(),
            (None, 1_000_000)
        );

        let (_d, a, b) = files(&base, &base[..1_234_567]);
        assert_eq!(
            first_difference(&a, &b, 0, SEARCH_CAP).unwrap(),
            (Some(1_234_567), 1_234_567)
        );
        assert_eq!(
            first_difference(&a, &b, 1_234_567, SEARCH_CAP).unwrap().0,
            Some(1_234_567)
        );
        assert_eq!(
            first_difference(&a, &b, 2_000_000, SEARCH_CAP).unwrap().0,
            None
        );

        let (_d, a, b) = files(&base, &base);
        assert_eq!(
            first_difference(&a, &b, 0, SEARCH_CAP).unwrap(),
            (None, 3_000_000)
        );
    }

    #[test]
    fn block_maps() {
        let base: Vec<u8> = (0..1_000_000u32).map(|i| (i % 253) as u8).collect();
        let mut edited = base.clone();
        for at in [10, 70_000, 70_001, 999_999] {
            edited[at] ^= 1;
        }
        let (_d, a, b) = files(&base, &edited);
        let (blocks, more, to) = block_differences(&a, &b, 65_536, BLOCK_CAP, MAX_BLOCKS).unwrap();
        assert_eq!((blocks, more, to), (vec![0, 1, 15], false, 1_000_000));
        let (blocks, more, _) = block_differences(&a, &b, 4096, BLOCK_CAP, 2).unwrap();
        assert_eq!((blocks, more), (vec![0, 17], true));
        // a truncated copy: no differences in the part it has
        let (_d, a, b) = files(&base, &base[..300_000]);
        assert_eq!(
            block_differences(&a, &b, 65_536, BLOCK_CAP, MAX_BLOCKS).unwrap(),
            (vec![], false, 300_000)
        );
    }

    #[test]
    fn windows() {
        let (_d, a, _b) = files(&[0x00, 0x0f, 0xab, 0xff], b"");
        assert_eq!(read_hex(&a, 1, 2).unwrap(), "0fab");
        assert_eq!(read_hex(&a, 2, 100).unwrap(), "abff");
        assert_eq!(read_hex(&a, 10, 100).unwrap(), "");
        assert_eq!(window_start(5), 0);
        assert_eq!(window_start(1000), 928);
    }
}
