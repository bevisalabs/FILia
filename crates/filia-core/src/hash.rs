//! Pluggable content hashing.

use serde::{Serialize, Serializer};
use std::fmt;

/// Largest digest supported (BLAKE3/SHA-256 size), so other hashers can be plugged in.
pub const MAX_DIGEST_LEN: usize = 32;

/// A fixed-capacity, copyable digest usable as a hash map key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Digest {
    len: u8,
    bytes: [u8; MAX_DIGEST_LEN],
}

impl Digest {
    /// # Panics
    /// If `b` is longer than [`MAX_DIGEST_LEN`].
    pub fn from_slice(b: &[u8]) -> Self {
        assert!(b.len() <= MAX_DIGEST_LEN, "digest too long");
        let mut bytes = [0u8; MAX_DIGEST_LEN];
        bytes[..b.len()].copy_from_slice(b);
        Self {
            len: b.len() as u8,
            bytes,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    /// Parses a hex string as produced by [`Digest::to_hex`].
    pub fn from_hex(s: &str) -> Option<Self> {
        if !s.len().is_multiple_of(2) || s.len() > MAX_DIGEST_LEN * 2 {
            return None;
        }
        let mut b = [0u8; MAX_DIGEST_LEN];
        for (i, pair) in s.as_bytes().chunks(2).enumerate() {
            let hi = (pair[0] as char).to_digit(16)?;
            let lo = (pair[1] as char).to_digit(16)?;
            b[i] = (hi * 16 + lo) as u8;
        }
        Some(Self::from_slice(&b[..s.len() / 2]))
    }

    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(self.len as usize * 2);
        for b in self.as_bytes() {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 0xf) as usize] as char);
        }
        s
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({})", self.to_hex())
    }
}

impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

/// A streaming hash algorithm. The state must be `Clone` so the prefix digest
/// can be taken from a copy while the original continues over the rest of the file.
pub trait ContentHasher: Send + Sync {
    type State: Clone + Send;

    /// Short identifier stored in reports, e.g. `"md5"`.
    fn name(&self) -> &'static str;
    fn begin(&self) -> Self::State;
    fn update(&self, state: &mut Self::State, data: &[u8]);
    fn finish(&self, state: Self::State) -> Digest;
}

/// MD5 (RustCrypto `md-5`). Fast, but not collision resistant against
/// deliberately crafted files; see the security section of the architecture doc.
#[derive(Debug, Default, Clone, Copy)]
pub struct Md5Hasher;

impl ContentHasher for Md5Hasher {
    type State = md5::Md5;

    fn name(&self) -> &'static str {
        "md5"
    }

    fn begin(&self) -> Self::State {
        use md5::Digest as _;
        md5::Md5::new()
    }

    fn update(&self, state: &mut Self::State, data: &[u8]) {
        use md5::Digest as _;
        state.update(data);
    }

    fn finish(&self, state: Self::State) -> Digest {
        use md5::Digest as _;
        Digest::from_slice(&state.finalize())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn md5_hex(data: &[u8]) -> String {
        let h = Md5Hasher;
        let mut s = h.begin();
        h.update(&mut s, data);
        h.finish(s).to_hex()
    }

    #[test]
    fn md5_known_vectors() {
        // RFC 1321 test suite
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(
                b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"
            ),
            "57edf4a22be3c955ac49da2e2107b67a"
        );
    }

    #[test]
    fn cloned_state_continues_like_single_pass() {
        let h = Md5Hasher;
        let data: Vec<u8> = (0..200_000u32).map(|i| (i * 31 % 251) as u8).collect();
        let mut s = h.begin();
        h.update(&mut s, &data[..51_200]);
        let _prefix = h.finish(s.clone());
        h.update(&mut s, &data[51_200..]);
        assert_eq!(h.finish(s).to_hex(), md5_hex(&data));
    }

    #[test]
    fn digest_roundtrip_and_ordering() {
        let a = Digest::from_slice(&[0x00, 0xff]);
        let b = Digest::from_slice(&[0x01]);
        assert_eq!(a.to_hex(), "00ff");
        assert_eq!(a.as_bytes(), &[0x00, 0xff]);
        assert_eq!(Digest::from_hex("00ff"), Some(a));
        assert_eq!(Digest::from_hex("0g"), None);
        assert_eq!(Digest::from_hex("abc"), None);
        assert_ne!(a, b);
    }
}
