//! The DeepSound format: an own implementation, so that FILia needs no
//! Windows tool (AGENTS rule 12) to make or read DeepSound files.
//!
//! **What is verified and what is not.**
//!
//! - *Published* (john's `deepsound2john.py`, Ryan Govostes 2018, written
//!   for files of DeepSound 2.0): the header is 26 bytes, `DSCF`, a mode byte
//!   (2 low, 4 normal, 8 high quality), an encryption flag (0/1) and 20 bytes
//!   `SHA-1(password zero-padded to 32 bytes)` (john format
//!   `dynamic_1529`). It is stored in the sample bytes of a 16-bit WAV, one
//!   nibble in the low byte of each sample (header bytes `(b[i] & 15) << 4 |
//!   (b[i+2] & 15)`, 104 carrier bytes). The same script reads the payload
//!   with 8 bits per sample (low), 4 (normal) or 2 (high): those are the bit
//!   planes per mode. **Our header writer is checked against that reader.**
//! - *Not published, not verified*: where DeepSound puts the header in the
//!   data, the layout of its file table, whether unencrypted headers carry a
//!   hash, and its AES-256 scheme. For those this module uses **FILia's own
//!   layout** (below), so files from [`encode`] are DeepSound-shaped test
//!   data, and [`decode`] reads the file table only of files written that way.
//!   On a real DeepSound file it reports the header (mode, encryption, key
//!   check) and says that the table is not in FILia's layout.
//!
//! FILia's payload layout (after the header, in the mode's bit planes):
//! `FDS1`, a u32 LE file count, per file a u16 LE name length, the name
//! (UTF-8), a u64 LE size and the bytes, then the SHA-256 of everything
//! before it. With a password, the payload after `FDS1` is XOR-ed with a
//! SHA-256 counter keystream of the password: a stand-in for DeepSound's AES
//! that looks like ciphertext; FILia never guesses passwords.

use sha1::Digest as _;

pub const MAGIC: &[u8; 4] = b"DSCF";
pub const LAYOUT: &[u8; 4] = b"FDS1";
const HEADER: usize = 26;
const HEADER_CARRIER: usize = HEADER * 4;

/// Quality mode: how many bits of each 16-bit sample carry data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum Mode {
    /// mode byte 2: the whole low byte (8 bits per sample)
    Low,
    /// mode byte 4: the low nibble (4 bits)
    Normal,
    /// mode byte 8: the two lowest bits
    High,
}

impl Mode {
    pub fn byte(self) -> u8 {
        match self {
            Mode::Low => 2,
            Mode::Normal => 4,
            Mode::High => 8,
        }
    }

    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            2 => Some(Mode::Low),
            4 => Some(Mode::Normal),
            8 => Some(Mode::High),
            _ => None,
        }
    }

    /// Bits per carrier sample.
    pub fn bits(self) -> usize {
        match self {
            Mode::Low => 8,
            Mode::Normal => 4,
            Mode::High => 2,
        }
    }
}

/// `SHA-1(password zero-padded to 32 bytes)`, the key check in the header.
pub fn key_check(password: &str) -> Option<[u8; 20]> {
    let p = password.as_bytes();
    if p.len() > 32 {
        return None;
    }
    let mut buf = [0u8; 32];
    buf[..p.len()].copy_from_slice(p);
    Some(sha1::Sha1::digest(buf).into())
}

fn keystream(password: &str, len: usize) -> Vec<u8> {
    use sha2::Digest;
    let mut out = Vec::with_capacity(len + 32);
    let mut ctr = 0u64;
    while out.len() < len {
        let mut h = sha2::Sha256::new();
        h.update(b"FILia DeepSound-format test keystream");
        h.update(password.as_bytes());
        h.update(ctr.to_le_bytes());
        out.extend_from_slice(&h.finalize());
        ctr += 1;
    }
    out.truncate(len);
    out
}

/// Writes `bytes` into the low `bits` of the low byte of each 16-bit LE
/// sample of `data` from byte offset `at` (most significant bits first).
fn put(data: &mut [u8], at: usize, bytes: &[u8], bits: usize) -> Result<usize, String> {
    let per = 8 / bits;
    let need = bytes.len() * per * 2;
    if at + need > data.len() {
        return Err(format!(
            "the carrier is too small: {need} bytes needed from offset {at}, {} available",
            data.len().saturating_sub(at)
        ));
    }
    let mask = ((1u16 << bits) - 1) as u8;
    let mut p = at;
    for &b in bytes {
        for k in (0..per).rev() {
            let v = (b >> (k * bits)) & mask;
            data[p] = (data[p] & !mask) | v;
            p += 2;
        }
    }
    Ok(p)
}

fn get(data: &[u8], at: usize, n: usize, bits: usize) -> Option<Vec<u8>> {
    let per = 8 / bits;
    if n.checked_mul(per * 2)?.checked_add(at)? > data.len() {
        return None;
    }
    let mask = ((1u16 << bits) - 1) as u8;
    let mut out = Vec::with_capacity(n);
    let mut p = at;
    for _ in 0..n {
        let mut b = 0u16;
        for _ in 0..per {
            b = (b << bits) | u16::from(data[p] & mask);
            p += 2;
        }
        out.push(b as u8);
    }
    Some(out)
}

/// Hides `files` in the 16-bit little-endian PCM bytes `data` (a WAV data
/// chunk), header at byte offset `at` (even), payload behind it.
pub fn encode(
    data: &mut [u8],
    at: usize,
    files: &[(&str, &[u8])],
    mode: Mode,
    password: Option<&str>,
) -> Result<(), String> {
    if !at.is_multiple_of(2) {
        return Err("the header must start at a sample boundary".into());
    }
    let mut hdr = MAGIC.to_vec();
    hdr.push(mode.byte());
    hdr.push(u8::from(password.is_some()));
    match password {
        Some(p) => hdr.extend(key_check(p).ok_or("the password is longer than 32 bytes")?),
        None => hdr.extend([0u8; 20]),
    }
    let mut body = Vec::new();
    body.extend((files.len() as u32).to_le_bytes());
    for (name, bytes) in files {
        let n = name.as_bytes();
        body.extend((n.len() as u16).to_le_bytes());
        body.extend(n);
        body.extend((bytes.len() as u64).to_le_bytes());
        body.extend(*bytes);
    }
    {
        use sha2::Digest;
        let h = sha2::Sha256::digest(&body);
        body.extend_from_slice(&h);
    }
    if let Some(p) = password {
        let ks = keystream(p, body.len());
        for (b, k) in body.iter_mut().zip(ks) {
            *b ^= k;
        }
    }
    let p = put(data, at, &hdr, 4)?;
    let mut payload = LAYOUT.to_vec();
    payload.extend(body);
    put(data, p, &payload, mode.bits())?;
    Ok(())
}

/// A file found in the table.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Hidden {
    pub name: String,
    pub size: u64,
    /// The bytes, if the payload is not encrypted.
    #[serde(skip)]
    pub bytes: Vec<u8>,
}

/// What [`decode`] found.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Found {
    /// Byte offset of the header in the data searched.
    pub offset: usize,
    pub mode: Mode,
    pub encrypted: bool,
    /// The key check as hex (`$dynamic_1529$…` in john's notation); only
    /// meaningful when encrypted.
    pub key_check: String,
    /// "filia" if the payload is in FILia's layout (made by [`encode`]),
    /// "unknown" otherwise (e.g. a file of DeepSound itself).
    pub layout: &'static str,
    /// The file table (FILia layout, not encrypted, checksum right).
    pub files: Vec<Hidden>,
    /// FILia layout but the checksum does not match (damaged or edited).
    pub damaged: bool,
}

/// Finds the first DeepSound header in `data` (any byte offset, as john's
/// script searches) and reads what follows.
pub fn decode(data: &[u8]) -> Option<Found> {
    if data.len() < HEADER_CARRIER {
        return None;
    }
    for i in 0..=data.len() - HEADER_CARRIER {
        if data[i] & 15 != 4 {
            continue;
        }
        let Some(h) = get(data, i, HEADER, 4) else {
            break;
        };
        if &h[..4] != MAGIC {
            continue;
        }
        let Some(mode) = Mode::from_byte(h[4]) else {
            continue;
        };
        if h[5] > 1 {
            continue;
        }
        let encrypted = h[5] == 1;
        let key_check: String = h[6..26].iter().map(|b| format!("{b:02x}")).collect();
        let mut f = Found {
            offset: i,
            mode,
            encrypted,
            key_check,
            layout: "unknown",
            files: Vec::new(),
            damaged: false,
        };
        let p = i + HEADER_CARRIER;
        if get(data, p, 4, mode.bits()).as_deref() == Some(LAYOUT) {
            f.layout = "filia";
            if !encrypted {
                read_table(data, p + 4 * (8 / mode.bits()) * 2, mode, &mut f);
            }
        }
        return Some(f);
    }
    None
}

fn read_table(data: &[u8], at: usize, mode: Mode, f: &mut Found) {
    struct R<'a> {
        data: &'a [u8],
        p: usize,
        bits: usize,
        body: Vec<u8>,
    }
    impl R<'_> {
        fn take(&mut self, n: usize) -> Option<Vec<u8>> {
            let b = get(self.data, self.p, n, self.bits)?;
            self.p += n * (8 / self.bits) * 2;
            self.body.extend_from_slice(&b);
            Some(b)
        }
    }
    let mut r = R {
        data,
        p: at,
        bits: mode.bits(),
        body: Vec::new(),
    };
    let ok = (|| {
        let n = u32::from_le_bytes(r.take(4)?.try_into().ok()?);
        if n > 10_000 {
            return None;
        }
        let mut files = Vec::new();
        for _ in 0..n {
            let l = u16::from_le_bytes(r.take(2)?.try_into().ok()?) as usize;
            let name = String::from_utf8_lossy(&r.take(l)?).into_owned();
            let size = u64::from_le_bytes(r.take(8)?.try_into().ok()?);
            let bytes = r.take(usize::try_from(size).ok()?)?;
            files.push(Hidden { name, size, bytes });
        }
        let sum = get(r.data, r.p, 32, r.bits)?;
        use sha2::Digest;
        let good = sha2::Sha256::digest(&r.body)[..] == sum[..];
        Some((files, good))
    })();
    match ok {
        Some((files, true)) => f.files = files,
        _ => f.damaged = true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn carrier(n: usize) -> Vec<u8> {
        filia_testkit::audio::le16(&filia_testkit::audio::tone16(n, 2, 44_100, 3))
    }

    #[test]
    fn round_trip_every_mode() {
        for mode in [Mode::Low, Mode::Normal, Mode::High] {
            let mut d = carrier(40_000);
            encode(
                &mut d,
                2000,
                &[("secret.txt", b"attack at dawn"), ("b.bin", &[1, 2, 3])],
                mode,
                None,
            )
            .unwrap();
            let f = decode(&d).unwrap();
            assert_eq!(f.offset, 2000);
            assert_eq!(f.mode, mode);
            assert!(!f.encrypted && !f.damaged);
            assert_eq!(f.layout, "filia");
            assert_eq!(f.files.len(), 2);
            assert_eq!(f.files[0].name, "secret.txt");
            assert_eq!(f.files[0].bytes, b"attack at dawn");
            assert_eq!(f.files[1].bytes, [1, 2, 3]);
        }
    }

    #[test]
    fn encrypted_shows_key_check_only() {
        let mut d = carrier(40_000);
        encode(
            &mut d,
            0,
            &[("s.txt", b"hidden")],
            Mode::Normal,
            Some("hunter2"),
        )
        .unwrap();
        let f = decode(&d).unwrap();
        assert!(f.encrypted);
        assert!(f.files.is_empty());
        let want: String = key_check("hunter2")
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(f.key_check, want);
    }

    #[test]
    fn key_check_matches_john_dynamic_1529() {
        // sha1 of "password" zero-padded to 32 bytes
        let k = key_check("password").unwrap();
        let mut buf = [0u8; 32];
        buf[..8].copy_from_slice(b"password");
        assert_eq!(k, <[u8; 20]>::from(sha1::Sha1::digest(buf)));
        assert!(key_check(&"x".repeat(33)).is_none());
    }

    #[test]
    fn clean_audio_has_no_header_and_a_damaged_table_is_reported() {
        assert!(decode(&carrier(100_000)).is_none());
        let mut d = carrier(40_000);
        encode(&mut d, 0, &[("a", b"hello world")], Mode::Low, None).unwrap();
        // flip a payload byte (well behind the header)
        d[104 + 2 * 40] ^= 0x01;
        let f = decode(&d).unwrap();
        assert!(f.damaged, "{f:?}");
    }

    #[test]
    fn too_small_carrier_is_an_error() {
        let mut d = carrier(100);
        assert!(encode(&mut d, 0, &[("a", &[0; 1000])], Mode::High, None).is_err());
    }
}
