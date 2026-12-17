//! Which programs open which kind of file. Each program runs in a container
//! of its own, the way a person would run it on their own computer.

use std::io::{self, Read};
use std::path::Path;

/// The kind of file, from its first bytes (the name does not matter).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Zip,
    SevenZ,
    Rar,
    Tar,
    Gzip,
    Bzip2,
    Xz,
    Zstd,
    Pdf,
    Jpeg,
    /// PNG, GIF, WebP, TIFF, BMP, HEIF/AVIF, ICO.
    Image,
    /// MP4/MOV, Matroska/WebM, AVI, FLV, MPEG.
    Video,
    /// MP3, FLAC, Ogg, WAV.
    Audio,
    Other,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Zip => "zip",
            Kind::SevenZ => "7z",
            Kind::Rar => "rar",
            Kind::Tar => "tar",
            Kind::Gzip => "gzip",
            Kind::Bzip2 => "bzip2",
            Kind::Xz => "xz",
            Kind::Zstd => "zstd",
            Kind::Pdf => "pdf",
            Kind::Jpeg => "jpeg",
            Kind::Image => "image",
            Kind::Video => "video",
            Kind::Audio => "audio",
            Kind::Other => "other",
        }
    }

    /// File name inside the container (some programs look at the extension).
    pub fn file_name(self) -> &'static str {
        match self {
            Kind::Zip => "input.zip",
            Kind::SevenZ => "input.7z",
            Kind::Rar => "input.rar",
            Kind::Tar => "input.tar",
            Kind::Gzip => "input.gz",
            Kind::Bzip2 => "input.bz2",
            Kind::Xz => "input.xz",
            Kind::Zstd => "input.zst",
            Kind::Pdf => "input.pdf",
            Kind::Jpeg => "input.jpg",
            Kind::Image => "input.img",
            Kind::Video => "input.video",
            Kind::Audio => "input.audio",
            Kind::Other => "input.bin",
        }
    }
}

pub fn sniff(head: &[u8]) -> Kind {
    let starts = |m: &[u8]| head.starts_with(m);
    if starts(b"PK\x03\x04") || starts(b"PK\x05\x06") || starts(b"PK\x07\x08") {
        Kind::Zip
    } else if starts(b"7z\xbc\xaf\x27\x1c") {
        Kind::SevenZ
    } else if starts(b"Rar!\x1a\x07") {
        Kind::Rar
    } else if head.get(257..262) == Some(b"ustar") {
        Kind::Tar
    } else if starts(b"\x1f\x8b") {
        Kind::Gzip
    } else if starts(b"BZh") {
        Kind::Bzip2
    } else if starts(b"\xfd7zXZ\x00") {
        Kind::Xz
    } else if starts(b"\x28\xb5\x2f\xfd") {
        Kind::Zstd
    } else if starts(b"\xff\xd8\xff") {
        Kind::Jpeg
    } else if starts(b"\x89PNG\r\n\x1a\n")
        || starts(b"GIF87a")
        || starts(b"GIF89a")
        || (starts(b"RIFF") && head.get(8..12) == Some(b"WEBP"))
        || starts(b"II*\0")
        || starts(b"MM\0*")
        || starts(b"BM")
        || starts(b"\0\0\x01\0")
        || (head.get(4..8) == Some(b"ftyp")
            && head
                .get(8..12)
                .is_some_and(|b| [&b"heic"[..], b"heix", b"mif1", b"msf1", b"avif"].contains(&b)))
    {
        Kind::Image
    } else if head.get(4..8) == Some(b"ftyp")
        || starts(b"\x1a\x45\xdf\xa3")
        || (starts(b"RIFF") && head.get(8..12) == Some(b"AVI "))
        || starts(b"FLV\x01")
        || starts(b"\0\0\x01\xba")
        || starts(b"\0\0\x01\xb3")
    {
        Kind::Video
    } else if starts(b"ID3")
        || starts(b"\xff\xfb")
        || starts(b"\xff\xf3")
        || starts(b"fLaC")
        || starts(b"OggS")
        || (starts(b"RIFF") && head.get(8..12) == Some(b"WAVE"))
    {
        Kind::Audio
    } else if head.len() >= 5
        && head[..head.len().min(1024)]
            .windows(5)
            .any(|w| w == b"%PDF-")
    {
        Kind::Pdf
    } else {
        Kind::Other
    }
}

pub fn sniff_file(path: &Path) -> io::Result<Kind> {
    let mut head = Vec::with_capacity(1024);
    crate::regular_file(path)?
        .take(1024)
        .read_to_end(&mut head)?;
    Ok(sniff(&head))
}

/// One program run: its name, its command line (`{in}` = the file), and the
/// programs it is known to start itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tool {
    pub name: String,
    pub argv: Vec<String>,
    pub helpers: Vec<String>,
}

impl Tool {
    fn new(name: &str, argv: &[&str], helpers: &[&str]) -> Self {
        Self {
            name: name.to_string(),
            argv: argv.iter().map(|s| s.to_string()).collect(),
            helpers: helpers.iter().map(|s| s.to_string()).collect(),
        }
    }

    /// A command given by the user; `{in}` is replaced by the file.
    pub fn custom(argv: &[String]) -> Self {
        let mut argv = argv.to_vec();
        if !argv.iter().any(|a| a.contains("{in}")) {
            argv.push("{in}".to_string());
        }
        Self {
            name: argv.first().cloned().unwrap_or_default(),
            argv,
            helpers: Vec::new(),
        }
    }

    pub fn command(&self, input: &str) -> Vec<String> {
        self.argv.iter().map(|a| a.replace("{in}", input)).collect()
    }
}

/// Every program in the image, by name.
pub fn all() -> Vec<Tool> {
    vec![
        Tool::new("unzip", &["unzip", "-o", "{in}"], &[]),
        Tool::new("7z", &["7z", "x", "-y", "{in}"], &["/usr/lib/7zip/7z"]),
        Tool::new("bsdtar", &["bsdtar", "-xf", "{in}"], &[]),
        Tool::new("unrar", &["unrar", "x", "-o+", "-y", "{in}"], &[]),
        Tool::new("pdfdetach", &["pdfdetach", "-saveall", "{in}"], &[]),
        Tool::new("pdftotext", &["pdftotext", "{in}", "text.txt"], &[]),
        // photos, videos and audio: the decoders behind most viewers and
        // thumbnailers, each decoding the whole file
        Tool::new("djpeg", &["djpeg", "-outfile", "decoded.ppm", "{in}"], &[]),
        Tool::new("imagemagick", &["identify", "-verbose", "--", "{in}"], &[]),
        Tool::new("exiftool", &["exiftool", "--", "{in}"], &[]),
        Tool::new(
            "ffmpeg",
            &[
                "ffmpeg",
                "-nostdin",
                "-v",
                "error",
                "-i",
                "file:{in}",
                "-f",
                "null",
                "-",
            ],
            &[],
        ),
        Tool::new(
            "ffprobe",
            &[
                "ffprobe",
                "-v",
                "error",
                "-show_format",
                "-show_streams",
                "file:{in}",
            ],
            &[],
        ),
    ]
}

/// The files an earlier run extracted (copied into `/sandbox/in/out`),
/// each opened with the programs for its type, archives inside them again
/// (`open-one` in the image).
pub fn contents() -> Tool {
    let helpers = [
        "/usr/bin/find",
        "/opt/filia/open-one",
        "/usr/bin/file",
        "/usr/bin/mktemp",
        "/usr/bin/bsdtar",
        "/usr/bin/djpeg",
        "/usr/bin/identify",
        "/usr/bin/exiftool",
        "/usr/bin/ffmpeg",
        "/usr/bin/ffprobe",
        "/usr/bin/pdftotext",
    ];
    Tool::new("contents", &["/opt/filia/contents", "{in}"], &helpers)
}

/// The programs that open `kind`, most used first.
pub fn for_kind(kind: Kind) -> Vec<Tool> {
    let names: &[&str] = match kind {
        Kind::Zip => &["unzip", "7z", "bsdtar"],
        Kind::SevenZ => &["7z", "bsdtar"],
        Kind::Rar => &["unrar", "bsdtar"],
        Kind::Tar | Kind::Gzip | Kind::Bzip2 | Kind::Xz | Kind::Zstd => &["bsdtar", "7z"],
        Kind::Pdf => &["pdfdetach", "pdftotext"],
        Kind::Jpeg => &["djpeg", "imagemagick", "exiftool", "ffmpeg"],
        Kind::Image => &["imagemagick", "exiftool", "ffmpeg"],
        Kind::Video | Kind::Audio => &["ffprobe", "ffmpeg", "exiftool"],
        Kind::Other => &["7z", "bsdtar"],
    };
    let all = all();
    names
        .iter()
        .filter_map(|n| all.iter().find(|t| t.name == *n).cloned())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds() {
        assert_eq!(sniff(b"PK\x03\x04rest"), Kind::Zip);
        assert_eq!(sniff(b"Rar!\x1a\x07\x01\x00"), Kind::Rar);
        assert_eq!(sniff(b"%PDF-1.7"), Kind::Pdf);
        let mut tar = vec![0u8; 512];
        tar[257..262].copy_from_slice(b"ustar");
        assert_eq!(sniff(&tar), Kind::Tar);
        assert_eq!(sniff(b"hello"), Kind::Other);
        assert_eq!(sniff(b"\xff\xd8\xff\xe0"), Kind::Jpeg);
        assert_eq!(sniff(b"\x89PNG\r\n\x1a\n"), Kind::Image);
        assert_eq!(sniff(b"\0\0\0\x18ftypheic"), Kind::Image);
        assert_eq!(sniff(b"\0\0\0\x18ftypisom"), Kind::Video);
        assert_eq!(sniff(b"ID3\x04"), Kind::Audio);
        assert_eq!(for_kind(Kind::Jpeg)[0].name, "djpeg");
        assert_eq!(for_kind(Kind::Rar)[0].name, "unrar");
        let t = Tool::custom(&["sh".into(), "-c".into(), "cat {in}".into()]);
        assert_eq!(t.command("/x"), ["sh", "-c", "cat /x"]);
        assert_eq!(Tool::custom(&["file".into()]).command("/x"), ["file", "/x"]);
    }
}
