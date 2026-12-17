//! Generators producing bytes that look like real files: correct magic numbers
//! and headers, compressible text where real files have text, high-entropy
//! payload where real files are compressed (images, audio, video).

use crate::rng::Rng;

const WORDS: &[&str] = &[
    "the", "project", "invoice", "meeting", "summary", "budget", "report", "quarter", "customer",
    "delivery", "schedule", "update", "server", "backup", "holiday", "photo", "family", "contract",
    "payment", "review", "draft", "final", "team", "result", "analysis", "data", "plan", "and",
    "with", "for", "from", "next", "week", "please", "check", "attached", "version", "notes",
];

/// Natural-language-like text of exactly `size` bytes.
pub fn text(rng: &mut Rng, size: usize) -> Vec<u8> {
    let mut s = String::with_capacity(size + 64);
    let mut sentence = 0;
    while s.len() < size {
        let w = *rng.pick(WORDS);
        if sentence == 0 {
            let mut c = w.chars();
            if let Some(f) = c.next() {
                s.extend(f.to_uppercase());
                s.push_str(c.as_str());
            }
        } else {
            s.push_str(w);
        }
        sentence += 1;
        if sentence > rng.range(6, 16) {
            s.push_str(if rng.chance(0.15) { ".\n\n" } else { ". " });
            sentence = 0;
        } else {
            s.push(' ');
        }
    }
    let mut v = s.into_bytes();
    v.truncate(size);
    v
}

/// JPEG/JFIF with EXIF-like camera text and a high-entropy scan segment.
pub fn jpeg(rng: &mut Rng, size: usize) -> Vec<u8> {
    // structurally valid: every segment length matches its data
    let mut v = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
    v.extend_from_slice(b"JFIF\0\x01\x01\x00\x00\x48\x00\x48\x00\x00");
    let app1: &[u8] = b"Exif\0\0Canon EOS R6 2023:07:14 18:22:31 f/2.8 1/250 ISO100";
    v.extend_from_slice(&[0xFF, 0xE1]);
    v.extend_from_slice(&((app1.len() + 2) as u16).to_be_bytes());
    v.extend_from_slice(app1);
    v.extend_from_slice(&[
        0xFF, 0xDA, 0x00, 0x0C, 0x03, 0x01, 0x00, 0x02, 0x11, 0x03, 0x11, 0x00, 0x3F, 0x00,
    ]);
    let payload = size.saturating_sub(v.len() + 2);
    v.extend(rng.bytes(payload));
    v.extend_from_slice(&[0xFF, 0xD9]);
    v.truncate(size);
    v
}

/// PDF 1.7: text objects plus a binary stream; `shared_head` (e.g. an embedded
/// font) is placed right after the header, as many PDF writers do.
pub fn pdf(rng: &mut Rng, size: usize, shared_head: Option<&[u8]>) -> Vec<u8> {
    let mut v = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec();
    if let Some(h) = shared_head {
        v.extend_from_slice(b"1 0 obj\n<< /Type /FontFile2 /Length ");
        v.extend_from_slice(h.len().to_string().as_bytes());
        v.extend_from_slice(b" >>\nstream\n");
        v.extend_from_slice(h);
        v.extend_from_slice(b"\nendstream\nendobj\n");
    }
    let mut obj = 2;
    while v.len() + 64 < size {
        v.extend_from_slice(
            format!("{obj} 0 obj\n<< /Length 4096 >>\nstream\nBT /F1 12 Tf ").as_bytes(),
        );
        let n = rng.range(400, 4000);
        let t = text(rng, n);
        v.extend_from_slice(&t);
        v.extend_from_slice(b" ET\nendstream\nendobj\n");
        if rng.chance(0.3) {
            let n = rng.range(1000, 20000);
            v.extend(rng.bytes(n));
        }
        obj += 1;
    }
    v.truncate(size.saturating_sub(6));
    v.extend_from_slice(b"%%EOF\n");
    v.truncate(size);
    v
}

/// MP3 with ID3v2 tag and frames.
pub fn mp3(rng: &mut Rng, size: usize, title: &str) -> Vec<u8> {
    let mut v = b"ID3\x04\x00\x00\x00\x00\x02\x00TIT2".to_vec();
    v.extend_from_slice(title.as_bytes());
    while v.len() < size {
        v.extend_from_slice(&[0xFF, 0xFB, 0x90, 0x64]);
        v.extend(rng.bytes(413));
    }
    v.truncate(size);
    v
}

/// MP4 with ftyp/moov boxes and a large mdat payload.
pub fn mp4(rng: &mut Rng, size: usize) -> Vec<u8> {
    let mut v = b"\x00\x00\x00\x20ftypisom\x00\x00\x02\x00isomiso2avc1mp41".to_vec();
    // moov (256 bytes) holding a complete mvhd box (248 bytes)
    v.extend_from_slice(b"\x00\x00\x01\x00moov\x00\x00\x00\xf8mvhd");
    v.extend(rng.bytes(240));
    v.extend_from_slice(b"\x00\x00\x00\x00mdat");
    let n = size.saturating_sub(v.len());
    v.extend(rng.bytes(n));
    v.truncate(size);
    v
}

/// CSV export (e.g. bank statement), `rows` lines.
pub fn csv(rng: &mut Rng, rows: usize) -> Vec<u8> {
    let mut s = String::from("date;description;amount;balance\n");
    let mut bal: i64 = 100_000;
    for i in 0..rows {
        let amt = rng.range(0, 40_000) as i64 - 20_000;
        bal += amt;
        let w = rng.pick(WORDS);
        s.push_str(&format!(
            "2026-{:02}-{:02};{} {};{}.{:02};{}.{:02}\n",
            1 + i % 12,
            1 + i % 28,
            w,
            i,
            amt / 100,
            (amt % 100).abs(),
            bal / 100,
            (bal % 100).abs()
        ));
    }
    s.into_bytes()
}

/// Application log, `lines` lines.
pub fn log(rng: &mut Rng, lines: usize) -> Vec<u8> {
    let lv = ["INFO", "INFO", "INFO", "DEBUG", "WARN", "ERROR"];
    let mut s = String::new();
    for i in 0..lines {
        s.push_str(&format!(
            "2026-12-{:02}T{:02}:{:02}:{:02}Z {} worker-{} {} id={}\n",
            1 + i / 5000 % 28,
            i / 360 % 24,
            i / 60 % 60,
            i % 60,
            rng.pick(&lv),
            rng.range(1, 9),
            rng.pick(WORDS),
            rng.next_u64() % 100_000
        ));
    }
    s.into_bytes()
}

/// Opaque binary (installer, archive).
pub fn binary(rng: &mut Rng, size: usize) -> Vec<u8> {
    let mut v = b"MZ\x90\x00".to_vec();
    v.extend(rng.bytes(size.saturating_sub(4)));
    v.truncate(size);
    v
}
