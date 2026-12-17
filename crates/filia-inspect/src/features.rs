//! The facts of stages 1 and 2 as numbers, for training and running the tree
//! models (FILia-detect-train). `filia features` writes them as JSON lines.
//!
//! The training repository never computes a feature itself: it calls this
//! code through `filia features`, so a model sees exactly the numbers FILia
//! computes when it runs. A change to a feature's meaning raises [`SCHEMA`].
//!
//! Column groups (every line has all of them, 0 where they do not apply):
//! `name.*` (the file name), `signal.*` (each signal as a count), sizes,
//! regions and the entropy profile, `bytes.*` (format markers counted in the
//! raw bytes, see [`TOKENS`]) and `inner.*` (the files inside this one, all
//! levels down, see [`Inner`]).

use crate::analysis::{Analysis, RegionKind};
use crate::source::{self, Bytes};
use crate::vocab;
use serde::Serialize;
use std::collections::BTreeMap;
use std::io;

/// Version of the feature set. Models record the schema they were trained on.
pub const SCHEMA: u32 = 2;

/// Size of the windows of the entropy profile.
pub const WINDOW: usize = 64 << 10;

/// The features of one file (or of one file inside it).
#[derive(Debug, Clone, Serialize)]
pub struct Features {
    pub schema: u32,
    /// Categorical values: extension, detected type, identified format.
    pub labels: BTreeMap<&'static str, String>,
    /// Numbers. Every key is always present (0 when it does not apply), so
    /// every line has the same columns.
    pub values: BTreeMap<String, f64>,
}

fn frac(n: usize, d: usize) -> f64 {
    if d == 0 { 0.0 } else { n as f64 / d as f64 }
}

/// Features of a file name alone.
pub fn name_values(name: &str, out: &mut BTreeMap<String, f64>) {
    let chars: Vec<char> = name.chars().collect();
    let n = chars.len();
    let count = |f: &dyn Fn(char) -> bool| chars.iter().filter(|&&c| f(c)).count();
    let stem_ext: Vec<&str> = name.split('.').collect();
    let ext_len = if stem_ext.len() > 1 {
        stem_ext.last().map_or(0, |e| e.chars().count())
    } else {
        0
    };
    let mut put = |k: &str, v: f64| {
        out.insert(format!("name.{k}"), v);
    };
    put("bytes", name.len() as f64);
    put("chars", n as f64);
    put("dots", count(&|c| c == '.') as f64);
    put("ext_len", ext_len as f64);
    put("entropy", source::entropy(name.as_bytes()));
    put("frac_digit", frac(count(&|c| c.is_ascii_digit()), n));
    put("frac_upper", frac(count(&|c| c.is_uppercase()), n));
    put("frac_alpha", frac(count(&|c| c.is_alphabetic()), n));
    put("frac_non_ascii", frac(count(&|c| !c.is_ascii()), n));
    put("spaces", count(&|c| c.is_whitespace()) as f64);
    put(
        "shell_meta",
        count(&|c| "$`;|&<>(){}[]*?!~\\".contains(c)) as f64,
    );
    put("quotes", count(&|c| c == '\'' || c == '"') as f64);
    put("control", count(&|c| c.is_control()) as f64);
    put("invisible", count(&crate::names::is_invisible) as f64);
    put("leading_dash", f64::from(u8::from(name.starts_with('-'))));
    put(
        "double_ext",
        f64::from(u8::from(
            stem_ext.len() > 2 && stem_ext[stem_ext.len() - 2].len() <= 4,
        )),
    );
}

/// Features of an analysed file. `profile`: the entropy profile of its
/// content, from [`entropy_profile`] (all zeros if `None`).
pub fn of(a: &Analysis, name: &str, depth: usize, profile: Option<&Profile>) -> Features {
    let mut values = BTreeMap::new();
    name_values(name, &mut values);
    for s in vocab::SIGNALS {
        values.insert(format!("signal.{s}"), 0.0);
    }
    for s in &a.signals {
        *values.entry(format!("signal.{}", s.id)).or_insert(0.0) += 1.0;
    }
    let mut put = |k: &str, v: f64| {
        values.insert(k.to_string(), v);
    };
    put("size", a.size as f64);
    put("log2_size", (a.size as f64 + 1.0).log2());
    put("depth", depth as f64);
    put("trailing", a.trailing as f64);
    put("trailing_frac", frac(a.trailing as usize, a.size as usize));
    put("members", a.members as f64);
    put("unpacked", a.unpacked as f64);
    put(
        "unpack_ratio",
        if a.size == 0 {
            0.0
        } else {
            a.unpacked as f64 / a.size as f64
        },
    );
    put(
        "class_media",
        f64::from(u8::from(a.detected.is_some_and(|t| {
            matches!(
                crate::detect::class_of(t),
                crate::detect::Class::Image | crate::detect::Class::Video
            )
        }))),
    );
    put(
        "type_matches_ext",
        f64::from(u8::from(a.detected.is_some_and(|t| {
            crate::detect::expected_types(&a.ext).is_some_and(|w| w.contains(&t))
        }))),
    );
    for (kind, key) in [
        (RegionKind::Metadata, "metadata"),
        (RegionKind::Trailing, "trailing_region"),
        (RegionKind::Content, "content"),
    ] {
        let rs: Vec<_> = a.regions.iter().filter(|r| r.kind == kind).collect();
        put(&format!("{key}.count"), rs.len() as f64);
        put(
            &format!("{key}.bytes"),
            rs.iter().map(|r| r.bytes.len()).sum::<usize>() as f64,
        );
        put(
            &format!("{key}.max_bytes"),
            rs.iter().map(|r| r.bytes.len()).max().unwrap_or(0) as f64,
        );
        put(
            &format!("{key}.max_entropy"),
            rs.iter()
                .map(|r| source::entropy(&r.bytes))
                .fold(0.0, f64::max),
        );
        put(&format!("{key}.frac_printable"), {
            let total: usize = rs.iter().map(|r| r.bytes.len()).sum();
            let printable: usize = rs
                .iter()
                .map(|r| {
                    r.bytes
                        .iter()
                        .filter(|&&c| c.is_ascii_graphic() || c.is_ascii_whitespace())
                        .count()
                })
                .sum();
            frac(printable, total)
        });
    }
    let p = profile.cloned().unwrap_or_default();
    for (i, t) in TOKENS.iter().enumerate() {
        let n = p.tokens.get(i).copied().unwrap_or_default();
        put(&format!("bytes.{}", t.name), n.count as f64);
        if t.first {
            put(&format!("bytes.{}.first", t.name), n.first as f64);
        }
        if t.from_end {
            put(
                &format!("bytes.{}.from_end", t.name),
                if n.count == 0 {
                    0.0
                } else {
                    a.size.saturating_sub(n.last) as f64
                },
            );
        }
    }
    put("entropy.windows", p.windows as f64);
    put("entropy.mean", p.mean);
    put("entropy.min", p.min);
    put("entropy.max", p.max);
    put("entropy.std", p.std);
    put("entropy.low_windows", p.low as f64);
    put("entropy.low_in_high", p.low_in_high as f64);
    Inner::default().apply(&mut values);
    let mut labels = BTreeMap::new();
    labels.insert("ext", a.ext.clone());
    labels.insert("detected", a.detected.unwrap_or("").to_string());
    labels.insert("identified", a.identified.clone().unwrap_or_default());
    Features {
        schema: SCHEMA,
        labels,
        values,
    }
}

/// A format marker counted in the raw bytes of a file, in the manner of pdfid
/// (no decoding: names hidden with `#xx` escapes or in compressed streams are
/// not counted here; the PDF check finds those and raises its signals).
/// Markers of a second format inside a file are what polyglots are made of.
#[derive(Debug, Clone, Copy)]
pub struct Token {
    /// Column `bytes.<name>`: how often it occurs.
    pub name: &'static str,
    pub bytes: &'static [u8],
    /// ASCII letters match in either case.
    pub caseless: bool,
    /// Also column `bytes.<name>.first`: offset of the first one + 1 (0: none).
    pub first: bool,
    /// Also column `bytes.<name>.from_end`: bytes from the start of the last
    /// one to the end of the file (0: none).
    pub from_end: bool,
}

const fn tok(name: &'static str, bytes: &'static [u8]) -> Token {
    Token {
        name,
        bytes,
        caseless: false,
        first: false,
        from_end: false,
    }
}

/// The markers counted, in column order.
pub const TOKENS: &[Token] = &[
    Token {
        first: true,
        ..tok("pdf.header", b"%PDF-")
    },
    Token {
        from_end: true,
        ..tok("pdf.eof", b"%%EOF")
    },
    tok("pdf.obj", b" obj"),
    tok("pdf.endobj", b"endobj"),
    tok("pdf.endstream", b"endstream"),
    tok("pdf.startxref", b"startxref"),
    tok("pdf.objstm", b"/ObjStm"),
    tok("pdf.page", b"/Page"),
    tok("pdf.js", b"/JS"),
    tok("pdf.javascript", b"/JavaScript"),
    tok("pdf.openaction", b"/OpenAction"),
    tok("pdf.aa", b"/AA"),
    tok("pdf.launch", b"/Launch"),
    tok("pdf.embeddedfile", b"/EmbeddedFile"),
    tok("pdf.uri", b"/URI"),
    tok("pdf.acroform", b"/AcroForm"),
    tok("pdf.xfa", b"/XFA"),
    tok("pdf.richmedia", b"/RichMedia"),
    tok("pdf.encrypt", b"/Encrypt"),
    Token {
        first: true,
        ..tok("jpeg.soi", b"\xFF\xD8\xFF")
    },
    Token {
        from_end: true,
        ..tok("jpeg.eoi", b"\xFF\xD9")
    },
    Token {
        first: true,
        ..tok("png.signature", b"\x89PNG\r\n\x1A\n")
    },
    Token {
        from_end: true,
        ..tok("png.iend", b"IEND")
    },
    tok("gif.header", b"GIF8"),
    tok("riff.header", b"RIFF"),
    tok("bmff.ftyp", b"ftyp"),
    Token {
        first: true,
        ..tok("zip.local", b"PK\x03\x04")
    },
    tok("zip.central", b"PK\x01\x02"),
    Token {
        from_end: true,
        ..tok("zip.end", b"PK\x05\x06")
    },
    tok("rar.header", b"Rar!\x1A\x07"),
    tok("7z.header", b"7z\xBC\xAF\x27\x1C"),
    tok("gzip.header", b"\x1F\x8B\x08"),
    Token {
        first: true,
        ..tok("elf.header", b"\x7FELF")
    },
    tok("pe.header", b"PE\0\0"),
    tok("pe.dos_stub", b"This program cannot be run"),
    Token {
        caseless: true,
        first: true,
        ..tok("php.open", b"<?php")
    },
    Token {
        caseless: true,
        ..tok("html.script", b"<script")
    },
    Token {
        caseless: true,
        ..tok("html.tag", b"<html")
    },
    tok("shebang", b"#!/"),
];

/// Longest entry of [`TOKENS`].
const TOKEN_MAX: usize = 32;

/// Where a [`Token`] was found.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct TokenCount {
    pub count: u64,
    /// Offset of the first + 1 (0: none).
    pub first: u64,
    /// Offset of the last.
    pub last: u64,
}

/// Entropy of the content in windows of [`WINDOW`] bytes, through the whole
/// file: compressed pixels and video are close to 8 bits per byte, so a
/// window of text or code inside them stands out. The same pass counts the
/// [`TOKENS`].
#[derive(Debug, Clone, Default, Serialize)]
pub struct Profile {
    pub windows: u64,
    pub mean: f64,
    pub min: f64,
    pub max: f64,
    pub std: f64,
    /// Windows under 6 bits per byte.
    pub low: u64,
    /// Low windows between two windows over 7.5 bits per byte: plain data
    /// inside compressed data.
    pub low_in_high: u64,
    /// One per entry of [`TOKENS`] (empty: none were looked for).
    pub tokens: Vec<TokenCount>,
}

/// Counts the [`TOKENS`] in `buf`, whose first `carry` bytes were already
/// searched with the previous window; `base`: offset of `buf[0]` in the file.
fn count_tokens(
    buf: &[u8],
    carry: usize,
    base: u64,
    by_first: &[Vec<usize>],
    out: &mut [TokenCount],
) {
    for (i, &b) in buf.iter().enumerate() {
        for &t in &by_first[b as usize] {
            let pat = TOKENS[t].bytes;
            let end = i + pat.len();
            if end <= carry || end > buf.len() {
                continue;
            }
            let hit = if TOKENS[t].caseless {
                buf[i..end].eq_ignore_ascii_case(pat)
            } else {
                &buf[i..end] == pat
            };
            if hit {
                let c = &mut out[t];
                let at = base + i as u64;
                if c.count == 0 {
                    c.first = at + 1;
                }
                c.count += 1;
                c.last = at;
            }
        }
    }
}

/// Computed in one pass with constant memory, whatever the file's size
/// (Welford's method for the variance; the last two windows for `low_in_high`;
/// the last bytes of the previous window for a marker across the border).
pub fn entropy_profile(src: &mut dyn Bytes) -> io::Result<Profile> {
    let mut p = Profile {
        min: f64::INFINITY,
        tokens: vec![TokenCount::default(); TOKENS.len()],
        ..Profile::default()
    };
    let mut by_first: Vec<Vec<usize>> = vec![Vec::new(); 256];
    for (i, t) in TOKENS.iter().enumerate() {
        debug_assert!(t.bytes.len() <= TOKEN_MAX);
        let f = t.bytes[0];
        by_first[f as usize].push(i);
        if t.caseless && f.to_ascii_uppercase() != f.to_ascii_lowercase() {
            let other = if f.is_ascii_lowercase() {
                f.to_ascii_uppercase()
            } else {
                f.to_ascii_lowercase()
            };
            by_first[other as usize].push(i);
        }
    }
    let (mut m2, mut prev2, mut prev1) = (0.0f64, None::<f64>, None::<f64>);
    let mut carry: Vec<u8> = Vec::new();
    let mut pos = 0;
    while pos < src.len() {
        let w = src.read(pos, WINDOW)?;
        if w.is_empty() {
            break;
        }
        let x = source::entropy(&w);
        let kept = carry.len();
        carry.extend_from_slice(&w);
        count_tokens(&carry, kept, pos - kept as u64, &by_first, &mut p.tokens);
        let keep_from = carry.len().saturating_sub(TOKEN_MAX - 1);
        carry.drain(..keep_from);
        p.windows += 1;
        let d = x - p.mean;
        p.mean += d / p.windows as f64;
        m2 += d * (x - p.mean);
        p.min = p.min.min(x);
        p.max = p.max.max(x);
        if x < 6.0 {
            p.low += 1;
        }
        if let (Some(a), Some(b)) = (prev2, prev1)
            && b < 6.0
            && a > 7.5
            && x > 7.5
        {
            p.low_in_high += 1;
        }
        (prev2, prev1) = (prev1, Some(x));
        pos += w.len() as u64;
    }
    if p.windows == 0 {
        return Ok(Profile::default());
    }
    p.std = (m2 / p.windows as f64).sqrt();
    Ok(p)
}

/// Columns of the files inside a file summed over them (`inner.<column>`).
fn inner_sum_columns() -> impl Iterator<Item = String> {
    vocab::SIGNALS
        .iter()
        .map(|s| format!("signal.{s}"))
        .chain(["entropy.low_in_high".to_string()])
}

/// Columns of the files inside a file whose largest value is kept
/// (`inner.max.<column>`).
const INNER_MAX: &[&str] = &[
    "trailing",
    "trailing_frac",
    "unpack_ratio",
    "content.bytes",
    "metadata.max_entropy",
    "name.shell_meta",
    "name.control",
    "name.invisible",
    "name.frac_non_ascii",
    "name.double_ext",
];

/// What the files inside a file add up to, all levels down: `inner.files`
/// (how many), `inner.depth` (how deep the deepest is), `inner.<column>` for
/// every signal (and `entropy.low_in_high`) summed, and `inner.max.<column>`
/// for a few sizes and name facts. A file found deep inside an archive thus
/// shows in the line of the file that was inspected, which is the line a
/// model scores.
#[derive(Debug, Clone, Default)]
pub struct Inner {
    files: f64,
    depth: f64,
    sums: BTreeMap<String, f64>,
    maxes: BTreeMap<&'static str, f64>,
}

impl Inner {
    /// Adds a file inside, given the values of its own line (which already
    /// hold what is inside it in turn).
    pub fn add(&mut self, child: &BTreeMap<String, f64>) {
        let get = |k: &str| child.get(k).copied().unwrap_or_default();
        self.files += 1.0 + get("inner.files");
        self.depth = self.depth.max(1.0 + get("inner.depth"));
        for k in inner_sum_columns() {
            let v = get(&k) + get(&format!("inner.{k}"));
            *self.sums.entry(k).or_default() += v;
        }
        for &k in INNER_MAX {
            let v = get(k).max(get(&format!("inner.max.{k}")));
            let e = self.maxes.entry(k).or_default();
            *e = e.max(v);
        }
    }

    /// Writes the `inner.*` columns into `values`.
    pub fn apply(&self, values: &mut BTreeMap<String, f64>) {
        values.insert("inner.files".into(), self.files);
        values.insert("inner.depth".into(), self.depth);
        for k in inner_sum_columns() {
            let v = self.sums.get(&k).copied().unwrap_or_default();
            values.insert(format!("inner.{k}"), v);
        }
        for &k in INNER_MAX {
            let v = self.maxes.get(k).copied().unwrap_or_default();
            values.insert(format!("inner.max.{k}"), v);
        }
    }
}

/// Fills the `inner.*` columns of the lines of one inspected file. Lines come
/// as the files inside are found, each after the files inside it (see
/// [`crate::analysis::Member`]), so the sums are complete when a line is
/// written and only the open levels are kept (memory grows with depth, not
/// with the number of files).
#[derive(Debug, Default)]
pub struct Nesting {
    open: std::collections::HashMap<Vec<String>, Inner>,
}

impl Nesting {
    /// The features of the file at `path` inside the inspected one (empty:
    /// the inspected file itself, the last line), before they are written.
    pub fn finish(&mut self, path: &[String], f: &mut Features) {
        if let Some(inner) = self.open.remove(path) {
            inner.apply(&mut f.values);
        }
        if let Some((_, parent)) = path.split_last() {
            self.open.entry(parent.to_vec()).or_default().add(&f.values);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::SliceBytes;

    #[test]
    fn every_line_has_the_same_columns() {
        let (a, _) = crate::analyze(&mut SliceBytes(b"\xFF\xD8\xFF\xD9"), "a.jpg").unwrap();
        let b = crate::analyze_name("$(id).sh", true);
        let fa = of(&a, "a.jpg", 0, None);
        let fb = of(&b, "$(id).sh", 0, None);
        assert_eq!(
            fa.values.keys().collect::<Vec<_>>(),
            fb.values.keys().collect::<Vec<_>>()
        );
        assert_eq!(fb.values["name.shell_meta"], 3.0);
        assert_eq!(fa.labels["detected"], "jpeg");
    }

    #[test]
    fn text_inside_random_data_is_seen() {
        let mut data = Vec::new();
        let mut x = 1u32;
        for i in 0..5 * WINDOW {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
            let in_text = (2 * WINDOW..3 * WINDOW).contains(&i);
            data.push(if in_text {
                b'a' + (i % 7) as u8
            } else {
                (x >> 16) as u8
            });
        }
        let p = entropy_profile(&mut SliceBytes(&data)).unwrap();
        assert_eq!(p.windows, 5);
        assert_eq!(p.low_in_high, 1);
    }

    fn col(p: &Profile, name: &str) -> TokenCount {
        let i = TOKENS.iter().position(|t| t.name == name).unwrap();
        p.tokens[i]
    }

    #[test]
    fn markers_are_counted_also_across_window_borders() {
        let mut data = vec![b'x'; 3 * WINDOW];
        // one across the first border, one inside the second window
        let at = WINDOW - 3;
        data[at..at + 5].copy_from_slice(b"%PDF-");
        data[WINDOW + 100..WINDOW + 105].copy_from_slice(b"<?PhP");
        let end = 3 * WINDOW - 30;
        data[end..end + 4].copy_from_slice(b"PK\x05\x06");
        let p = entropy_profile(&mut SliceBytes(&data)).unwrap();
        assert_eq!(col(&p, "pdf.header").count, 1);
        assert_eq!(col(&p, "pdf.header").first, at as u64 + 1);
        assert_eq!(col(&p, "php.open").count, 1, "caseless");
        assert_eq!(col(&p, "zip.end").count, 1);
        assert_eq!(col(&p, "pdf.eof").count, 0);
        let (a, _) = crate::analyze(&mut SliceBytes(&data), "x.bin").unwrap();
        let f = of(&a, "x.bin", 0, Some(&p));
        assert_eq!(f.values["bytes.zip.end.from_end"], 30.0);
        assert_eq!(f.values["bytes.pdf.eof.from_end"], 0.0);
        assert_eq!(f.values["bytes.pdf.header.first"], at as f64 + 1.0);
    }

    #[test]
    fn a_marker_is_counted_once_in_overlapping_windows() {
        // the marker lies wholly in the bytes carried over to the next window
        let mut data = vec![0u8; WINDOW + 10];
        data[WINDOW - 8..WINDOW - 4].copy_from_slice(b"IEND");
        let p = entropy_profile(&mut SliceBytes(&data)).unwrap();
        assert_eq!(col(&p, "png.iend").count, 1);
    }

    #[test]
    fn inner_columns_sum_up_all_levels() {
        let line = |sigs: &[&str], trailing: u64| {
            let mut a = crate::analyze_name("m.jpg", true);
            a.size = 100;
            a.trailing = trailing;
            for s in sigs {
                a.signal(*s, "", None);
            }
            of(&a, "m.jpg", 1, None)
        };
        let mut n = Nesting::default();
        let p = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // archive > (inner.zip > deep.jpg), top.jpg; children come first
        let mut deep = line(&["trailing:script"], 40);
        n.finish(&p(&["a.zip", "deep.jpg"]), &mut deep);
        let mut zip = line(&["container:zip"], 0);
        n.finish(&p(&["a.zip"]), &mut zip);
        assert_eq!(zip.values["inner.files"], 1.0);
        assert_eq!(zip.values["inner.signal.trailing:script"], 1.0);
        let mut top_member = line(&["trailing:script"], 7);
        n.finish(&p(&["top.jpg"]), &mut top_member);
        assert_eq!(top_member.values["inner.files"], 0.0);
        let mut top = line(&[], 0);
        n.finish(&[], &mut top);
        assert_eq!(top.values["inner.files"], 3.0);
        assert_eq!(top.values["inner.depth"], 2.0);
        assert_eq!(top.values["inner.signal.trailing:script"], 2.0);
        assert_eq!(top.values["inner.signal.container:zip"], 1.0);
        assert_eq!(top.values["inner.max.trailing"], 40.0);
        assert!(n.open.is_empty(), "nothing is kept after the last line");
        // the same columns as a line with nothing inside
        assert_eq!(
            top.values.keys().collect::<Vec<_>>(),
            line(&[], 0).values.keys().collect::<Vec<_>>()
        );
    }
}
