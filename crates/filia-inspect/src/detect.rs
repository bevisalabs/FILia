//! What a file really is, judged by its first bytes, and what its extension promises.

/// Broad kind of a format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Image,
    Video,
    /// Audio files (owner, 23 Dec 2026: checked statically by default).
    Audio,
    /// Formats that image tools render or interpret and that attacks hide as photos:
    /// documents, vector graphics, scripts, programs, archives.
    Risky,
    Other,
}

/// Type ids, as used in rules (`types = [...]`, `disguised:<type>`).
pub fn detect(head: &[u8]) -> Option<&'static str> {
    let h = head;
    let starts = |m: &[u8]| h.starts_with(m);
    let at = |i: usize, m: &[u8]| h.get(i..i + m.len()) == Some(m);
    if starts(&[0xFF, 0xD8, 0xFF]) {
        return Some("jpeg");
    }
    if starts(b"\x89PNG\r\n\x1a\n") {
        return Some("png");
    }
    if starts(b"GIF87a") || starts(b"GIF89a") {
        return Some("gif");
    }
    if starts(b"RIFF") {
        return Some(if at(8, b"WEBP") {
            "webp"
        } else if at(8, b"AVI ") {
            "avi"
        } else if at(8, b"WAVE") {
            "wav"
        } else {
            "riff"
        });
    }
    if (starts(b"RF64") || starts(b"BW64")) && at(8, b"WAVE") {
        return Some("rf64");
    }
    if starts(b"FORM") && (at(8, b"AIFF") || at(8, b"AIFC")) {
        return Some("aiff");
    }
    if let Some(t) = audio(h) {
        return Some(t);
    }
    if at(4, b"ftyp") {
        let brand = h.get(8..12).unwrap_or(b"    ");
        return Some(match brand {
            b"M4A " | b"M4B " | b"M4P " => "m4a",
            b"heic" | b"heix" | b"hevc" | b"heim" | b"heis" | b"mif1" | b"msf1" => "heic",
            b"avif" | b"avis" => "avif",
            b"qt  " => "mov",
            b"crx " => "cr3",
            b if b.starts_with(b"3g") => "3gp",
            _ => "mp4",
        });
    }
    if starts(b"II*\0") || starts(b"MM\0*") || starts(b"IIRO") || starts(b"IIU\0") {
        return Some("tiff");
    }
    if starts(&[0x1A, 0x45, 0xDF, 0xA3]) {
        return Some("matroska");
    }
    if starts(&[0xFF, 0x0A]) || starts(b"\0\0\0\x0cJXL \r\n\x87\n") {
        return Some("jxl");
    }
    if starts(b"BM") && h.len() > 14 {
        return Some("bmp");
    }
    if starts(&[0, 0, 1, 0xBA]) || (starts(&[0x47]) && at(188, &[0x47])) {
        return Some("mpeg");
    }
    // formats attacks disguise as photos
    if starts(b"AT&TFORM") {
        return Some("djvu");
    }
    if starts(b"%PDF-") {
        return Some("pdf");
    }
    if starts(b"%!PS") || starts(&[0xC5, 0xD0, 0xD3, 0xC6]) {
        return Some("postscript");
    }
    if starts(b"\x97JB2\r\n\x1a\n") {
        return Some("jbig2");
    }
    if starts(b"PK\x03\x04") || starts(b"PK\x05\x06") || starts(b"PK\x07\x08") {
        return Some("zip");
    }
    if starts(b"Rar!\x1a\x07") {
        return Some("rar");
    }
    if starts(b"7z\xbc\xaf\x27\x1c") {
        return Some("7z");
    }
    if starts(&[0x1F, 0x8B]) {
        return Some("gzip");
    }
    if starts(b"BZh") && h.get(3).is_some_and(|c| (b'1'..=b'9').contains(c)) {
        return Some("bzip2");
    }
    if starts(b"\xFD7zXZ\0") {
        return Some("xz");
    }
    if starts(&[0x28, 0xB5, 0x2F, 0xFD]) {
        return Some("zstd");
    }
    if at(257, b"ustar") {
        return Some("tar");
    }
    if starts(b"\x7fELF")
        || starts(b"MZ")
        || starts(&[0xCF, 0xFA, 0xED, 0xFE])
        || starts(&[0xFE, 0xED, 0xFA, 0xCE])
    {
        return Some("executable");
    }
    // before the text formats: AMR starts with "#!AMR", not a script
    if starts(b"#!AMR") {
        return Some("amr");
    }
    // old (V7) tar archives have no "ustar" mark: a header whose checksum is right
    if v7_tar_header(h) {
        return Some("tar");
    }
    // text formats: look at the first non-blank bytes, ignoring case
    let text = String::from_utf8_lossy(&h[..h.len().min(1024)]).to_ascii_lowercase();
    let t = text.trim_start_matches('\u{feff}').trim_start();
    if t.starts_with("#!") {
        return Some("script");
    }
    if t.starts_with("<?php") || t.contains("<?php") {
        return Some("php");
    }
    if t.starts_with("push graphic-context")
        || t.starts_with("viewbox ")
        || t.contains("\nviewbox ")
    {
        return Some("mvg");
    }
    if t.contains("<svg") {
        return Some("svg");
    }
    if t.starts_with("<!doctype html") || t.starts_with("<html") || t.contains("<script") {
        return Some("html");
    }
    if t.starts_with("<?xml") {
        return Some("xml");
    }
    None
}

/// Audio content types; see [`audio`].
pub const AUDIO_TYPES: &[&str] = &[
    "wav", "rf64", "aiff", "flac", "ogg", "mp3", "adts", "m4a", "amr", "caf", "ape", "au", "asf",
];

/// The Windows Media (ASF) header object GUID.
const ASF_GUID: [u8; 16] = [
    0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11, 0xA6, 0xD9, 0x00, 0xAA, 0x00, 0x62, 0xCE, 0x6C,
];

/// Audio formats by their first bytes (RIFF, RF64 and AIFF are handled with
/// the other IFF types). An ID3v2 tag says MP3 here; the walk looks behind it
/// (a FLAC or AAC stream may follow, see `formats::mpeg_audio::after_id3`).
/// Plain MPEG audio and ADTS have no magic: a chain of frame headers that
/// agree, from the first byte or after zero padding, says what they are.
fn audio(h: &[u8]) -> Option<&'static str> {
    let starts = |m: &[u8]| h.starts_with(m);
    if starts(b"fLaC") {
        return Some("flac");
    }
    if starts(b"OggS") {
        return Some("ogg");
    }
    if starts(b"ID3") && h.len() >= 10 && h[3] < 5 && h[3] >= 2 {
        return Some("mp3");
    }
    if starts(b"caff") {
        return Some("caf");
    }
    if starts(b"MAC ") {
        return Some("ape");
    }
    if starts(b".snd") {
        return Some("au");
    }
    if starts(&ASF_GUID) {
        return Some("asf");
    }
    let skip = h.iter().take_while(|&&c| c == 0).count();
    // at most 4 KiB of leading zeros, and something after them
    if skip >= h.len() || skip > 4096 {
        return None;
    }
    crate::formats::mpeg_audio::sync_chain(&h[skip..])
}

/// A tar header without the "ustar" mark (V7 tar): a name, octal numbers for
/// mode and size, and a checksum that matches the header's bytes.
fn v7_tar_header(h: &[u8]) -> bool {
    if h.len() < 512 || h[0] == 0 {
        return false;
    }
    let octal = |f: &[u8]| -> Option<u64> {
        let f: &[u8] = {
            let start = f.iter().position(|&c| c != b' ')?;
            let end = f[start..]
                .iter()
                .position(|&c| c == 0 || c == b' ')
                .map_or(f.len(), |e| start + e);
            &f[start..end]
        };
        if f.is_empty() || !f.iter().all(|c| (b'0'..=b'7').contains(c)) {
            return None;
        }
        u64::from_str_radix(std::str::from_utf8(f).ok()?, 8).ok()
    };
    // the name: printable up to its end, no control characters
    let name_end = h[..100].iter().position(|&c| c == 0).unwrap_or(100);
    if h[..name_end].iter().any(|&c| c < 0x20 || c == 0x7f) {
        return false;
    }
    let (Some(_mode), Some(_size), Some(sum)) = (
        octal(&h[100..108]),
        octal(&h[124..136]),
        octal(&h[148..156]),
    ) else {
        return false;
    };
    let actual: u64 = h[..512]
        .iter()
        .enumerate()
        .map(|(i, &c)| {
            if (148..156).contains(&i) {
                32
            } else {
                u64::from(c)
            }
        })
        .sum();
    sum == actual
}

pub fn class_of(t: &str) -> Class {
    match t {
        "jpeg" | "png" | "gif" | "webp" | "heic" | "avif" | "tiff" | "cr3" | "jxl" | "bmp" => {
            Class::Image
        }
        "mp4" | "mov" | "3gp" | "avi" | "matroska" | "mpeg" => Class::Video,
        t if AUDIO_TYPES.contains(&t) => Class::Audio,
        "djvu" | "pdf" | "postscript" | "jbig2" | "executable" | "script" | "php" | "mvg"
        | "svg" | "html" | "xml" => Class::Risky,
        t if is_container(t) => Class::Risky,
        _ => Class::Other,
    }
}

/// Archives and compressed files: FILia opens them and checks what is inside.
pub fn is_container(t: &str) -> bool {
    matches!(
        t,
        "zip" | "rar" | "7z" | "gzip" | "bzip2" | "xz" | "zstd" | "tar"
    )
}

/// The signal suffix for a type in `disguised:<x>` and `trailing:<x>`:
/// every archive or compressed format is an `archive` there.
pub fn family(t: &str) -> &str {
    if is_container(t) { "archive" } else { t }
}

/// Stage 1 fallback for content FILia's own table does not know: the name and
/// kind the `file-format` crate (about 200 signatures) gives it, e.g.
/// ("Windows Shortcut", "executable").
pub fn identify(head: &[u8]) -> Option<(String, &'static str)> {
    use file_format::{FileFormat, Kind};
    let f = FileFormat::from_bytes(head);
    if matches!(
        f,
        FileFormat::ArbitraryBinaryData | FileFormat::PlainText | FileFormat::Empty
    ) {
        return None;
    }
    let kind = match f.kind() {
        Kind::Executable => "executable",
        Kind::Archive | Kind::Compressed | Kind::Package | Kind::Disk => "archive",
        Kind::Image => "image",
        Kind::Video => "video",
        Kind::Audio => "audio",
        Kind::Document | Kind::Ebook | Kind::Presentation | Kind::Spreadsheet => "document",
        _ => "other",
    };
    Some((f.name().to_string(), kind))
}

/// Extensions whose content is checked by default besides photos and videos:
/// PDF (active content) and archives (opened, their contents checked).
pub fn ext_in_scope(ext: &str) -> bool {
    ext_class(ext) != Class::Other
        || matches!(
            ext,
            "pdf"
                | "zip"
                | "7z"
                | "rar"
                | "tar"
                | "gz"
                | "tgz"
                | "bz2"
                | "tbz"
                | "tbz2"
                | "xz"
                | "txz"
                | "zst"
                | "zstd"
                | "tzst"
                | "cbz"
                | "cb7"
                | "cbr"
        )
}

/// Whether content of type `t` (see [`detect`]) is checked by default,
/// whatever the file is called: photos, videos, PDFs, archives and
/// compressed files. The content-side twin of [`ext_in_scope`].
pub fn type_in_scope(t: &str) -> bool {
    matches!(class_of(t), Class::Image | Class::Video | Class::Audio)
        || t == "pdf"
        || is_container(t)
}

/// Whether a file whose first bytes are `head` is checked by content in
/// `inspect.scope = "content"`, whatever its name: a type stage 1 knows
/// ([`detect`]: photos, videos, PDFs, archives, programs, scripts, markup), or
/// an archive or compressed format that only [`identify`] knows (FILia cannot
/// open those, and says so, instead of looking at their name only).
pub fn known_by_content(head: &[u8]) -> bool {
    detect(head).is_some() || identify(head).is_some_and(|(_, kind)| kind == "archive")
}

/// The class an extension promises (lower case, without the dot).
pub fn ext_class(ext: &str) -> Class {
    match ext {
        "jpg" | "jpeg" | "jpe" | "jfif" | "png" | "gif" | "webp" | "heic" | "heif" | "avif"
        | "tif" | "tiff" | "bmp" | "jxl" | "dng" | "cr2" | "cr3" | "nef" | "nrw" | "arw"
        | "srf" | "sr2" | "orf" | "rw2" | "raf" | "srw" | "pef" | "3fr" | "erf" | "kdc" | "mos"
        | "iiq" | "x3f" => Class::Image,
        "mp4" | "m4v" | "mov" | "qt" | "3gp" | "3g2" | "mkv" | "webm" | "avi" | "mts" | "m2ts"
        | "ts" | "mpg" | "mpeg" | "wmv" | "insv" | "lrv" | "ogv" => Class::Video,
        "wav" | "wave" | "bwf" | "rf64" | "aif" | "aiff" | "aifc" | "flac" | "mp3" | "mp2"
        | "m4a" | "m4b" | "aac" | "ogg" | "oga" | "opus" | "spx" | "amr" | "awb" | "caf"
        | "ape" | "au" | "snd" | "wma" | "mka" | "weba" => Class::Audio,
        _ => Class::Other,
    }
}

/// The types a media extension is expected to hold; `None`: any media type is fine.
pub fn expected_types(ext: &str) -> Option<&'static [&'static str]> {
    Some(match ext {
        "jpg" | "jpeg" | "jpe" | "jfif" => &["jpeg"],
        "png" => &["png"],
        "gif" => &["gif"],
        "webp" => &["webp"],
        "heic" | "heif" => &["heic"],
        "avif" => &["avif"],
        "tif" | "tiff" | "dng" | "nef" | "nrw" | "arw" | "srf" | "sr2" | "pef" | "3fr" | "erf"
        | "kdc" | "mos" | "iiq" | "cr2" | "orf" | "rw2" => &["tiff"],
        "cr3" => &["cr3", "mp4"],
        "mp4" | "m4v" | "insv" | "lrv" => &["mp4", "mov", "m4a"],
        "mov" | "qt" => &["mov", "mp4"],
        "3gp" | "3g2" => &["3gp", "mp4"],
        "mkv" | "webm" => &["matroska"],
        "avi" => &["avi"],
        "mts" | "m2ts" | "ts" | "mpg" | "mpeg" => &["mpeg"],
        "ogv" => &["ogg"],
        "wmv" => &["asf"],
        // audio: the same codec is found in several containers, so each
        // extension allows the ones real tools write under it
        "wav" | "wave" | "bwf" => &["wav", "rf64"],
        "rf64" => &["rf64", "wav"],
        "aif" | "aiff" | "aifc" => &["aiff"],
        "flac" => &["flac", "ogg"],
        "mp3" | "mp2" => &["mp3"],
        "m4a" | "m4b" => &["m4a", "mp4", "3gp", "mov"],
        "aac" => &["adts", "m4a", "mp4"],
        "ogg" | "oga" | "opus" | "spx" => &["ogg"],
        "amr" | "awb" => &["amr"],
        "caf" => &["caf"],
        "ape" => &["ape"],
        "au" | "snd" => &["au"],
        "wma" => &["asf"],
        "mka" | "weba" => &["matroska"],
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn types() {
        assert_eq!(detect(&[0xFF, 0xD8, 0xFF, 0xE0]), Some("jpeg"));
        assert_eq!(detect(b"AT&TFORM\0\0\0\x10DJVM"), Some("djvu"));
        assert_eq!(detect(b"\0\0\0\x18ftypheic"), Some("heic"));
        assert_eq!(detect(b"\0\0\0\x18ftypisom"), Some("mp4"));
        assert_eq!(detect(b"RIFF\0\0\0\0WEBPVP8 "), Some("webp"));
        assert_eq!(
            detect(b"push graphic-context\nviewbox 0 0 1 1"),
            Some("mvg")
        );
        assert_eq!(
            detect(b"\xef\xbb\xbf  <?xml version=\"1.0\"?><svg xmlns="),
            Some("svg")
        );
        assert_eq!(detect(b"GIF89a<?php system($_GET[c]); ?>"), Some("gif"));
        assert_eq!(detect(b"<?php echo 1;"), Some("php"));
        assert_eq!(detect(b"hello"), None);
        assert_eq!(class_of("djvu"), Class::Risky);
        assert_eq!(ext_class("CR2".to_ascii_lowercase().as_str()), Class::Image);
    }

    #[test]
    fn scope_by_content() {
        // photos, videos, PDFs and archives whatever their name
        assert!(known_by_content(&[0xFF, 0xD8, 0xFF, 0xE0]));
        assert!(known_by_content(b"\0\0\0\x18ftypisom"));
        assert!(known_by_content(b"%PDF-1.7\n"));
        assert!(known_by_content(b"PK\x03\x04\x14\0"));
        assert!(known_by_content(&[0x1F, 0x8B, 8, 0]));
        // an archive format FILia cannot open: still read, to be reported
        assert!(known_by_content(b"MSCF\0\0\0\0"));
        // programs and scripts are known formats too
        assert!(known_by_content(b"#!/bin/sh\necho hi\n"));
        assert!(known_by_content(b"\x7fELF\x02\x01\x01\0"));
        // text and data of no known type: by name only
        assert!(!known_by_content(b"hello world\n"));
        assert!(!known_by_content(b""));
    }
}
