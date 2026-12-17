//! A tar stream with one file, for `docker cp - <container>:/sandbox/in`.
//! The file is streamed, so its size does not matter. Writing the stream
//! ourselves sets the owner and mode inside the container (readable by the
//! sandbox user) whatever they are on the host.

use std::io::{self, Read, Write};

const BLOCK: usize = 512;

/// `value` in an octal field of `width` bytes (NUL-terminated), or in the
/// GNU base-256 form when it does not fit (sizes from 8 GiB).
fn number(field: &mut [u8], value: u64) {
    let width = field.len();
    let octal = format!("{value:0w$o}", w = width - 1);
    if octal.len() < width {
        field[..width - 1].copy_from_slice(octal.as_bytes());
        field[width - 1] = 0;
    } else {
        field.fill(0);
        let bytes = value.to_be_bytes();
        field[width - bytes.len()..].copy_from_slice(&bytes);
        field[0] |= 0x80;
    }
}

/// The 512-byte header of a regular file `name` (at most 100 bytes).
pub fn header(name: &str, size: u64, uid: u64, mtime: u64) -> io::Result<[u8; BLOCK]> {
    let n = name.as_bytes();
    if n.is_empty() || n.len() > 100 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tar name must be 1 to 100 bytes",
        ));
    }
    let mut h = [0u8; BLOCK];
    h[..n.len()].copy_from_slice(n);
    number(&mut h[100..108], 0o644);
    number(&mut h[108..116], uid);
    number(&mut h[116..124], uid);
    number(&mut h[124..136], size);
    number(&mut h[136..148], mtime);
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    // checksum: computed with the field as spaces
    h[148..156].fill(b' ');
    let sum: u64 = h.iter().map(|&b| u64::from(b)).sum();
    let s = format!("{sum:06o}\0 ");
    h[148..156].copy_from_slice(s.as_bytes());
    Ok(h)
}

/// Writes the whole archive: header, `size` bytes from `data`, padding, end.
pub fn write_one(
    out: &mut dyn Write,
    name: &str,
    size: u64,
    uid: u64,
    data: &mut dyn Read,
) -> io::Result<()> {
    out.write_all(&header(name, size, uid, 0)?)?;
    let copied = io::copy(&mut data.take(size), out)?;
    if copied != size {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the file got shorter while it was copied",
        ));
    }
    let pad = (BLOCK - (size % BLOCK as u64) as usize) % BLOCK;
    out.write_all(&vec![0u8; pad + 2 * BLOCK])?;
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_fields() {
        let h = header("input.zip", 1234, 1000, 0).unwrap();
        assert_eq!(&h[..9], b"input.zip");
        assert_eq!(&h[124..136], b"00000002322\0");
        assert_eq!(&h[108..116], b"0001750\0");
        let mut big = [0u8; 12];
        number(&mut big, 10 << 30);
        assert_eq!(big[0] & 0x80, 0x80);
        assert!(header(&"x".repeat(101), 0, 0, 0).is_err());
    }

    #[test]
    fn stream_is_padded() {
        let mut out = Vec::new();
        write_one(&mut out, "a", 3, 1000, &mut &b"abc"[..]).unwrap();
        assert_eq!(out.len(), 512 * 4);
        assert_eq!(&out[512..515], b"abc");
    }
}
