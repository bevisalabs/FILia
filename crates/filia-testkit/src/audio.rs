//! Small but structurally valid audio files, built byte by byte (no
//! third-party audio): WAV, AIFF, MP3, ADTS AAC, FLAC, Ogg Opus and M4A, plus
//! the pieces to build hidden-data variants of them for the audio checks.

use crate::Rng;

/// A RIFF chunk (little endian size, pad byte after odd data).
pub fn chunk(id: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut v = id.to_vec();
    v.extend_from_slice(&(body.len() as u32).to_le_bytes());
    v.extend_from_slice(body);
    if body.len() % 2 == 1 {
        v.push(0);
    }
    v
}

/// An AIFF chunk (big endian size).
pub fn chunk_be(id: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut v = id.to_vec();
    v.extend_from_slice(&(body.len() as u32).to_be_bytes());
    v.extend_from_slice(body);
    if body.len() % 2 == 1 {
        v.push(0);
    }
    v
}

/// A WAVE `fmt ` chunk body for integer PCM.
pub fn fmt(channels: u16, rate: u32, bits: u16) -> Vec<u8> {
    let align = channels * bits.div_ceil(8);
    let mut v = Vec::new();
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&channels.to_le_bytes());
    v.extend_from_slice(&rate.to_le_bytes());
    v.extend_from_slice(&(rate * u32::from(align)).to_le_bytes());
    v.extend_from_slice(&align.to_le_bytes());
    v.extend_from_slice(&bits.to_le_bytes());
    v
}

/// A RIFF/WAVE file of the given chunks.
pub fn wav_of(chunks: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = chunks.concat();
    let mut v = b"RIFF".to_vec();
    v.extend_from_slice(&((body.len() + 4) as u32).to_le_bytes());
    v.extend_from_slice(b"WAVE");
    v.extend(body);
    v
}

/// Music-like 16-bit samples: two tones and a little noise, `frames` frames
/// of `channels` channels.
pub fn tone16(frames: usize, channels: usize, rate: u32, seed: u64) -> Vec<i16> {
    let mut r = Rng::new(seed);
    let mut out = Vec::with_capacity(frames * channels);
    for i in 0..frames {
        let t = i as f64 / f64::from(rate);
        let s = 6000.0 * (2.0 * std::f64::consts::PI * 440.0 * t).sin()
            + 2500.0 * (2.0 * std::f64::consts::PI * 1234.5 * t).sin();
        for c in 0..channels {
            let noise = (r.range(0, 200) as f64) - 100.0;
            out.push((s * (1.0 - 0.2 * c as f64) + noise) as i16);
        }
    }
    out
}

pub fn le16(samples: &[i16]) -> Vec<u8> {
    samples.iter().flat_map(|s| s.to_le_bytes()).collect()
}

/// A clean 16-bit WAV of `seconds` (stereo, 44.1 kHz) with an INFO list.
pub fn wav_clean(seconds: f64) -> Vec<u8> {
    let frames = (44_100.0 * seconds) as usize;
    let data = le16(&tone16(frames, 2, 44_100, 7));
    let info = [
        b"INFO".to_vec(),
        chunk(b"INAM", b"Test tone\0"),
        chunk(b"ISFT", b"Lavf61.7.100\0"),
    ]
    .concat();
    wav_of(&[
        chunk(b"fmt ", &fmt(2, 44_100, 16)),
        chunk(b"LIST", &info),
        chunk(b"data", &data),
    ])
}

/// A WAV with `data` as its sample data.
pub fn wav_with_data(channels: u16, rate: u32, bits: u16, data: &[u8]) -> Vec<u8> {
    wav_of(&[
        chunk(b"fmt ", &fmt(channels, rate, bits)),
        chunk(b"data", data),
    ])
}

/// Base64 (standard alphabet, with line breaks every 76 characters).
pub fn base64(b: &[u8]) -> Vec<u8> {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    for (i, c) in b.chunks(3).enumerate() {
        if i > 0 && i % 19 == 0 {
            out.extend_from_slice(b"\r\n");
        }
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        out.push(A[(n >> 18) as usize & 63]);
        out.push(A[(n >> 12) as usize & 63]);
        out.push(if c.len() > 1 {
            A[(n >> 6) as usize & 63]
        } else {
            b'='
        });
        out.push(if c.len() > 2 {
            A[n as usize & 63]
        } else {
            b'='
        });
    }
    out
}

/// Writes DeepSound's header (DSCF, mode, encryption flag, 20 bytes of a
/// hash) into the low nibbles of every second byte of `data` from `at`, as
/// DeepSound stores it in 16-bit samples.
pub fn deepsound_header(data: &mut [u8], at: usize, mode: u8, encrypted: bool) {
    let mut hdr = b"DSCF".to_vec();
    hdr.push(mode);
    hdr.push(u8::from(encrypted));
    hdr.extend((0..20u8).map(|i| i.wrapping_mul(37)));
    for (k, &c) in hdr.iter().enumerate() {
        let i = at + 4 * k;
        data[i] = (data[i] & 0xF0) | (c >> 4);
        data[i + 2] = (data[i + 2] & 0xF0) | (c & 15);
    }
}

/// An AIFF file with 16-bit big-endian samples `data`.
pub fn aiff(channels: u16, rate: u32, data: &[u8]) -> Vec<u8> {
    let frames = data.len() as u32 / (2 * u32::from(channels));
    let mut comm = Vec::new();
    comm.extend_from_slice(&channels.to_be_bytes());
    comm.extend_from_slice(&frames.to_be_bytes());
    comm.extend_from_slice(&16u16.to_be_bytes());
    // 80-bit extended rate
    let e = 16383 + (31 - rate.leading_zeros() as u16);
    let mant = u64::from(rate) << (63 - (31 - rate.leading_zeros()));
    comm.extend_from_slice(&e.to_be_bytes());
    comm.extend_from_slice(&mant.to_be_bytes());
    let mut ssnd = vec![0u8; 8];
    ssnd.extend_from_slice(data);
    let body = [chunk_be(b"COMM", &comm), chunk_be(b"SSND", &ssnd)].concat();
    let mut v = b"FORM".to_vec();
    v.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    v.extend_from_slice(b"AIFF");
    v.extend(body);
    v
}

/// An MPEG-1 layer III frame (128 kbit/s, 44.1 kHz, 417 bytes) with header
/// bits `private` and a body of `fill`.
pub fn mp3_frame(private: bool, fill: u8) -> Vec<u8> {
    let mut f = vec![0xFF, 0xFB, 0x90 | u8::from(private), 0x64];
    f.resize(417, fill);
    f
}

/// An ID3v2.3 tag of the given frames, with `padding` bytes of padding.
pub fn id3v23(frames: &[(&[u8; 4], Vec<u8>)], padding: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    for (id, data) in frames {
        body.extend_from_slice(&id[..]);
        body.extend_from_slice(&(data.len() as u32).to_be_bytes());
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(data);
    }
    body.extend_from_slice(padding);
    let n = body.len() as u32;
    let mut v = b"ID3\x03\x00\x00".to_vec();
    v.extend_from_slice(&[
        ((n >> 21) & 0x7F) as u8,
        ((n >> 14) & 0x7F) as u8,
        ((n >> 7) & 0x7F) as u8,
        (n & 0x7F) as u8,
    ]);
    v.extend(body);
    v
}

/// A Latin-1 ID3 text frame body.
pub fn id3_text(s: &str) -> Vec<u8> {
    let mut v = vec![0];
    v.extend_from_slice(s.as_bytes());
    v
}

/// An ID3v1 tag.
pub fn id3v1(title: &str) -> Vec<u8> {
    let mut v = b"TAG".to_vec();
    let mut t = title.as_bytes().to_vec();
    t.resize(30, 0);
    v.extend(t);
    v.resize(128, 0);
    v[127] = 12;
    v
}

/// A clean MP3: an ID3v2.3 tag, `frames` frames and an ID3v1 tag.
pub fn mp3_clean(frames: usize) -> Vec<u8> {
    let mut v = id3v23(
        &[
            (b"TIT2", id3_text("Test tone")),
            (b"TSSE", id3_text("LAME 3.100")),
        ],
        &[0; 64],
    );
    for _ in 0..frames {
        v.extend(mp3_frame(false, 0x55));
    }
    v.extend(id3v1("Test tone"));
    v
}

/// An ADTS (AAC-LC, 44.1 kHz, stereo) frame of `len` bytes.
pub fn adts_frame(len: usize) -> Vec<u8> {
    let mut f = vec![
        0xFF,
        0xF1,
        0x50,
        0x80 | ((len >> 11) & 3) as u8,
        ((len >> 3) & 0xFF) as u8,
        (((len & 7) << 5) | 0x1F) as u8,
        0xFC,
    ];
    f.resize(len, 0x21);
    f
}

/// Writes bits, most significant first.
#[derive(Default)]
pub struct BitWriter {
    out: Vec<u8>,
    acc: u64,
    n: u32,
}

impl BitWriter {
    pub fn put(&mut self, v: u64, bits: u32) {
        for i in (0..bits).rev() {
            self.acc = (self.acc << 1) | ((v >> i) & 1);
            self.n += 1;
            if self.n == 8 {
                self.out.push(self.acc as u8);
                self.acc = 0;
                self.n = 0;
            }
        }
    }

    pub fn finish(mut self) -> Vec<u8> {
        if self.n > 0 {
            self.put(0, 8 - self.n);
        }
        self.out
    }
}

pub fn crc8(b: &[u8]) -> u8 {
    let mut c = 0u8;
    for &x in b {
        c ^= x;
        for _ in 0..8 {
            c = if c & 0x80 != 0 {
                (c << 1) ^ 0x07
            } else {
                c << 1
            };
        }
    }
    c
}

pub fn crc16(b: &[u8]) -> u16 {
    let mut c = 0u16;
    for &x in b {
        c ^= u16::from(x) << 8;
        for _ in 0..8 {
            c = if c & 0x8000 != 0 {
                (c << 1) ^ 0x8005
            } else {
                c << 1
            };
        }
    }
    c
}

/// A FLAC metadata block.
pub fn flac_block(kind: u8, last: bool, body: &[u8]) -> Vec<u8> {
    let n = body.len() as u32;
    let mut v = vec![
        kind | if last { 0x80 } else { 0 },
        (n >> 16) as u8,
        (n >> 8) as u8,
        n as u8,
    ];
    v.extend_from_slice(body);
    v
}

/// STREAMINFO for 16-bit stereo 44.1 kHz, block size 4096.
pub fn flac_streaminfo(total: u64) -> Vec<u8> {
    let mut w = BitWriter::default();
    w.put(4096, 16);
    w.put(4096, 16);
    w.put(0, 24);
    w.put(0, 24);
    w.put(44_100, 20);
    w.put(1, 3);
    w.put(15, 5);
    w.put(total, 36);
    let mut v = w.finish();
    v.extend_from_slice(&[0; 16]);
    v
}

/// One FLAC frame (number `n`, 4096 samples, stereo 16-bit): the left
/// channel a FIXED order-2 subframe with Rice-coded residuals, the right a
/// CONSTANT one.
pub fn flac_frame(n: u8, seed: u64) -> Vec<u8> {
    let mut r = Rng::new(seed);
    let mut w = BitWriter::default();
    w.put(0xFFF8, 16);
    w.put(12, 4); // 4096 samples
    w.put(9, 4); // 44.1 kHz
    w.put(1, 4); // two independent channels
    w.put(4, 3); // 16 bits
    w.put(0, 1);
    w.put(u64::from(n & 0x7F), 8);
    let mut head = w.finish();
    head.push(crc8(&head));
    let mut w = BitWriter::default();
    // subframe 1: FIXED, order 2
    w.put(0, 1);
    w.put(8 + 2, 6);
    w.put(0, 1);
    w.put(100, 16);
    w.put(120, 16);
    // residual: Rice, partition order 2, parameter 3
    w.put(0, 2);
    w.put(2, 4);
    for p in 0..4 {
        w.put(3, 4);
        let count = 1024 - if p == 0 { 2 } else { 0 };
        for _ in 0..count {
            let q = r.range(0, 3) as u64;
            w.put(0, q as u32);
            w.put(1, 1);
            w.put(r.range(0, 8) as u64, 3);
        }
    }
    // subframe 2: CONSTANT
    w.put(0, 1);
    w.put(0, 6);
    w.put(0, 1);
    w.put(0x1234, 16);
    let mut v = head;
    v.extend(w.finish());
    let c = crc16(&v);
    v.extend_from_slice(&c.to_be_bytes());
    v
}

/// A clean FLAC of `frames` frames with a Vorbis comment and padding.
pub fn flac_clean(frames: u8) -> Vec<u8> {
    flac_with(frames, &[], &[0; 128])
}

/// A FLAC with `extra` metadata blocks before a PADDING block of `padding`.
pub fn flac_with(frames: u8, extra: &[Vec<u8>], padding: &[u8]) -> Vec<u8> {
    let mut v = b"fLaC".to_vec();
    v.extend(flac_block(
        0,
        false,
        &flac_streaminfo(u64::from(frames) * 4096),
    ));
    let mut vc = Vec::new();
    vc.extend_from_slice(&13u32.to_le_bytes());
    vc.extend_from_slice(b"reference 1.4");
    vc.extend_from_slice(&1u32.to_le_bytes());
    vc.extend_from_slice(&15u32.to_le_bytes());
    vc.extend_from_slice(b"TITLE=Test tone");
    v.extend(flac_block(4, false, &vc));
    for e in extra {
        v.extend_from_slice(e);
    }
    v.extend(flac_block(1, true, padding));
    for i in 0..frames {
        v.extend(flac_frame(i, u64::from(i) + 1));
    }
    v
}

fn ogg_crc(page: &[u8]) -> u32 {
    let mut c = 0u32;
    for &x in page {
        c ^= u32::from(x) << 24;
        for _ in 0..8 {
            c = if c & 0x8000_0000 != 0 {
                (c << 1) ^ 0x04C1_1DB7
            } else {
                c << 1
            };
        }
    }
    c
}

/// An Ogg page of whole packets.
pub fn ogg_page(flags: u8, granule: u64, serial: u32, seq: u32, packets: &[&[u8]]) -> Vec<u8> {
    let mut lacing = Vec::new();
    for p in packets {
        let mut n = p.len();
        while n >= 255 {
            lacing.push(255u8);
            n -= 255;
        }
        lacing.push(n as u8);
    }
    let mut v = b"OggS\0".to_vec();
    v.push(flags);
    v.extend_from_slice(&granule.to_le_bytes());
    v.extend_from_slice(&serial.to_le_bytes());
    v.extend_from_slice(&seq.to_le_bytes());
    v.extend_from_slice(&[0; 4]);
    v.push(lacing.len() as u8);
    v.extend(lacing);
    for p in packets {
        v.extend_from_slice(p);
    }
    let c = ogg_crc(&v);
    v[22..26].copy_from_slice(&c.to_le_bytes());
    v
}

pub fn opus_head(channels: u8) -> Vec<u8> {
    let mut v = b"OpusHead\x01".to_vec();
    v.push(channels);
    v.extend_from_slice(&312u16.to_le_bytes());
    v.extend_from_slice(&48_000u32.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.push(0);
    v
}

/// OpusTags with one comment and `padding` after the comments.
pub fn opus_tags(comment: &str, padding: &[u8]) -> Vec<u8> {
    let mut v = b"OpusTags".to_vec();
    v.extend_from_slice(&7u32.to_le_bytes());
    v.extend_from_slice(b"libopus");
    v.extend_from_slice(&1u32.to_le_bytes());
    v.extend_from_slice(&(comment.len() as u32).to_le_bytes());
    v.extend_from_slice(comment.as_bytes());
    v.extend_from_slice(padding);
    v
}

/// The pages of one Opus stream with `packets` audio packets.
pub fn opus_stream(serial: u32, packets: usize, tags: &[u8]) -> Vec<Vec<u8>> {
    let head = opus_head(2);
    let mut pages = vec![
        ogg_page(2, 0, serial, 0, &[&head]),
        ogg_page(0, 0, serial, 1, &[tags]),
    ];
    let audio = vec![0xFCu8; 120];
    for i in 0..packets {
        let eos = if i + 1 == packets { 4 } else { 0 };
        pages.push(ogg_page(
            eos,
            (i as u64 + 1) * 960,
            serial,
            i as u32 + 2,
            &[&audio],
        ));
    }
    pages
}

/// A clean Ogg Opus file.
pub fn ogg_clean() -> Vec<u8> {
    opus_stream(0x1234_5678, 4, &opus_tags("TITLE=Test tone", &[])).concat()
}

/// A small M4A (ftyp M4A, moov with an iTunes title).
pub fn m4a(title: &[u8]) -> Vec<u8> {
    fn bx(t: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut v = ((body.len() + 8) as u32).to_be_bytes().to_vec();
        v.extend_from_slice(t);
        v.extend_from_slice(body);
        v
    }
    let ftyp = bx(b"ftyp", b"M4A \0\0\x02\0M4A mp42isom");
    let nam = bx(
        b"\xA9nam",
        &bx(b"data", &[&[0, 0, 0, 1, 0, 0, 0, 0][..], title].concat()),
    );
    let ilst = bx(b"ilst", &nam);
    let meta = bx(b"meta", &[&[0, 0, 0, 0][..], &ilst].concat());
    let udta = bx(b"udta", &meta);
    let moov = bx(b"moov", &[bx(b"mvhd", &[0; 100]), udta].concat());
    [ftyp, moov, bx(b"mdat", &[0x21; 64])].concat()
}

// --- generators for the positives of the audio checks (no Windows tools,
// AGENTS rule 12): every hidden-data case comes from this code ---------------

/// Replaces the lowest bit of the first `share` (0–1) of `samples` with the
/// bits of `message` (repeated), as LSB tools (S-Tools, WavSteg, stegpy,
/// SilentEye) do with sequential embedding.
pub fn lsb_embed16(samples: &mut [i16], message: &[u8], share: f64) {
    let n = ((samples.len() as f64) * share.clamp(0.0, 1.0)) as usize;
    if message.is_empty() {
        return;
    }
    for (i, s) in samples.iter_mut().take(n).enumerate() {
        let byte = message[(i / 8) % message.len()];
        let bit = (byte >> (7 - i % 8)) & 1;
        *s = (*s & !1) | i16::from(bit);
    }
}

/// An MP3 whose header private bit carries `message`, one bit per frame
/// (as tamp3r does).
pub fn mp3_private_message(message: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    for i in 0..message.len() * 8 {
        let bit = (message[i / 8] >> (7 - i % 8)) & 1 == 1;
        v.extend(mp3_frame(bit, 0x55));
    }
    v
}

/// A music-like signal in -1..1: a few tones with vibrato and band-limited
/// noise (nothing above about 16 kHz), `frames` mono frames.
pub fn music(frames: usize, rate: u32, seed: u64) -> Vec<f32> {
    let mut r = Rng::new(seed);
    let mut out = Vec::with_capacity(frames);
    let mut lp = 0.0f64;
    let a = (-2.0 * std::f64::consts::PI * 6000.0 / f64::from(rate)).exp();
    for i in 0..frames {
        let t = i as f64 / f64::from(rate);
        let vib = 1.0 + 0.003 * (2.0 * std::f64::consts::PI * 5.0 * t).sin();
        let env = 0.6 + 0.4 * (2.0 * std::f64::consts::PI * 0.5 * t).sin().abs();
        let tones = 0.20 * (2.0 * std::f64::consts::PI * 220.0 * vib * t).sin()
            + 0.10 * (2.0 * std::f64::consts::PI * 660.0 * vib * t).sin()
            + 0.05 * (2.0 * std::f64::consts::PI * 1320.0 * vib * t).sin();
        let white = (r.next_u64() % 20_001) as f64 / 10_000.0 - 1.0;
        lp = a * lp + (1.0 - a) * white;
        out.push((env * tones + 0.15 * lp) as f32);
    }
    out
}

/// Adds a near-ultrasonic FSK beacon (two tones `f0`/`f1`, one symbol per
/// `symbol_ms`, symbols from `seed`) at amplitude `level` to `x`.
pub fn add_fsk_beacon(
    x: &mut [f32],
    rate: u32,
    f0: f64,
    f1: f64,
    symbol_ms: f64,
    level: f32,
    seed: u64,
) {
    let mut r = Rng::new(seed);
    let per = ((symbol_ms / 1000.0) * f64::from(rate)) as usize;
    let mut f = f0;
    let mut phase = 0.0f64;
    for (i, s) in x.iter_mut().enumerate() {
        if per > 0 && i % per == 0 {
            f = if r.chance(0.5) { f0 } else { f1 };
        }
        phase += 2.0 * std::f64::consts::PI * f / f64::from(rate);
        *s += level * phase.sin() as f32;
    }
}

/// Echo hiding: each segment of `segment` frames gets an echo of `alpha`
/// after `d0` or `d1` frames, by the bits of `message`.
pub fn echo_hide(
    x: &[f32],
    d0: usize,
    d1: usize,
    alpha: f32,
    segment: usize,
    message: &[u8],
) -> Vec<f32> {
    let mut out = x.to_vec();
    for i in 0..x.len() {
        let seg = i / segment.max(1);
        let bit = (message[(seg / 8) % message.len().max(1)] >> (7 - seg % 8)) & 1;
        let d = if bit == 1 { d1 } else { d0 };
        if i >= d {
            out[i] += alpha * x[i - d];
        }
    }
    out
}

/// Samples in -1..1 as 16-bit integers.
pub fn to_i16(x: &[f32]) -> Vec<i16> {
    x.iter()
        .map(|&v| (v.clamp(-1.0, 1.0) * 32_000.0).round() as i16)
        .collect()
}
