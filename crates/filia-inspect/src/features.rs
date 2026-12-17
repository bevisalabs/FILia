//! The facts of stages 1 and 2 as numbers, for training and running the tree
//! models (FILia-detect-train). `filia features` writes them as JSON lines.
//!
//! The training repository never computes a feature itself: it calls this
//! code through `filia features`, so a model sees exactly the numbers FILia
//! computes when it runs. A change to a feature's meaning raises [`SCHEMA`].

use crate::analysis::{Analysis, RegionKind};
use crate::source::{self, Bytes};
use crate::vocab;
use serde::Serialize;
use std::collections::BTreeMap;
use std::io;

/// Version of the feature set. Models record the schema they were trained on.
pub const SCHEMA: u32 = 1;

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
    put("entropy.windows", p.windows as f64);
    put("entropy.mean", p.mean);
    put("entropy.min", p.min);
    put("entropy.max", p.max);
    put("entropy.std", p.std);
    put("entropy.low_windows", p.low as f64);
    put("entropy.low_in_high", p.low_in_high as f64);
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

/// Entropy of the content in windows of [`WINDOW`] bytes, through the whole
/// file: compressed pixels and video are close to 8 bits per byte, so a
/// window of text or code inside them stands out.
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
}

/// Computed in one pass with constant memory, whatever the file's size
/// (Welford's method for the variance; the last two windows for `low_in_high`).
pub fn entropy_profile(src: &mut dyn Bytes) -> io::Result<Profile> {
    let mut p = Profile {
        min: f64::INFINITY,
        ..Profile::default()
    };
    let (mut m2, mut prev2, mut prev1) = (0.0f64, None::<f64>, None::<f64>);
    let mut pos = 0;
    while pos < src.len() {
        let w = src.read(pos, WINDOW)?;
        if w.is_empty() {
            break;
        }
        let x = source::entropy(&w);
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
}
