//! PDF: active content. Most PDFs hold only text, pictures and fonts.
//! JavaScript, actions that start programs or send data, attached files and
//! forms with scripts have legitimate uses too, but they are how a PDF attacks
//! its reader, so each one is reported for review.
//!
//! Two passes, so a damaged or deliberately malformed file can't hide them:
//!
//! 1. A keyword scan through the whole file and through every compressed
//!    stream that holds PDF syntax (object streams hide objects there), with
//!    `#xx` escapes in names decoded (`/J#61vaScript` is `/JavaScript`), in
//!    the manner of pdfid.
//! 2. The `lopdf` parser (MIT) for what needs structure: the text of scripts
//!    (searched by the code rules) and attached files, which are checked as
//!    files of their own.

use crate::analysis::{Analysis, Ctx, RegionKind};
use crate::source::{self, Bytes, Reader, SliceBytes, SpoolBytes};
use std::collections::{BTreeMap, HashMap};
use std::io::{self, Read};

/// Names that make a PDF active, and the signal each one raises.
const KEYWORDS: &[(&[u8], &str, &str)] = &[
    (b"JavaScript", "pdf:javascript", "JavaScript"),
    (b"JS", "pdf:javascript", "JavaScript"),
    (
        b"Launch",
        "pdf:launch",
        "an action that starts a program (/Launch)",
    ),
    (
        b"SubmitForm",
        "pdf:submit-form",
        "a form that sends data (/SubmitForm)",
    ),
    (
        b"ImportData",
        "pdf:import-data",
        "an action that loads data (/ImportData)",
    ),
    (
        b"EmbeddedFile",
        "pdf:embedded-file",
        "an attached file (/EmbeddedFile)",
    ),
    (
        b"EmbeddedFiles",
        "pdf:embedded-file",
        "attached files (/EmbeddedFiles)",
    ),
    (
        b"RichMedia",
        "pdf:rich-media",
        "Flash or other rich media (/RichMedia)",
    ),
    (
        b"XFA",
        "pdf:xfa",
        "an XFA form, which can hold scripts (/XFA)",
    ),
    (
        b"OpenAction",
        "pdf:open-action",
        "an action run when the file is opened (/OpenAction)",
    ),
    (
        b"AA",
        "pdf:auto-action",
        "actions run on events such as opening a page (/AA)",
    ),
    (
        b"GoToR",
        "pdf:remote-goto",
        "a link that opens another file (/GoToR)",
    ),
    (
        b"GoToE",
        "pdf:remote-goto",
        "a link into an attached file (/GoToE)",
    ),
    (b"Encrypt", "pdf:encrypted", "encryption (/Encrypt)"),
];

/// Bytes scanned at a time, and kept from the previous chunk so a name
/// across the border is found.
const CHUNK: usize = 1 << 20;
const OVERLAP: usize = 128;

/// PDFs up to this size are also parsed by lopdf (which needs the whole file
/// in memory, and can't be stopped by the time limit); larger ones get the
/// keyword scan and the stream scan only, and a finding that says so.
pub const PARSE_MAX: u64 = source::MAX_READ as u64;

/// Streams with filters other than FlateDecode are decoded by lopdf in memory,
/// so only when they are at most this large.
const OTHER_FILTER_MAX: usize = 1 << 20;

#[derive(Default)]
struct Found {
    /// signal -> (what, count, first offset)
    hits: BTreeMap<&'static str, (&'static str, u64, Option<u64>)>,
    /// names written with #xx escapes that decode to a keyword
    obfuscated: Vec<(String, Option<u64>)>,
}

impl Found {
    fn add(&mut self, sig: &'static str, what: &'static str, at: Option<u64>) {
        let e = self.hits.entry(sig).or_insert((what, 0, at));
        e.1 += 1;
    }

    /// Found by the structured pass: counted only when the keyword scan
    /// missed it (otherwise the same name would be counted twice).
    fn structured(&mut self, sig: &'static str, what: &'static str) {
        self.hits.entry(sig).or_insert((what, 1, None));
    }
}

pub fn walk(src: &mut dyn Bytes, a: &mut Analysis, ctx: &mut Ctx<'_>) -> io::Result<()> {
    let mut found = Found::default();
    let res = scan(src, a, ctx, &mut found);
    report(&found, a);
    res
}

fn scan(
    src: &mut dyn Bytes,
    a: &mut Analysis,
    ctx: &mut Ctx<'_>,
    found: &mut Found,
) -> io::Result<()> {
    let size = src.len();
    let mut streams = Vec::new();
    let mut pos = 0u64;
    let mut carry: Vec<u8> = Vec::new();
    while pos < size {
        let chunk = src.read(pos, CHUNK)?;
        if chunk.is_empty() {
            break;
        }
        let base = pos - carry.len() as u64;
        let mut buf = std::mem::take(&mut carry);
        buf.extend_from_slice(&chunk);
        let last = pos + chunk.len() as u64 >= size;
        // names starting in the overlap are scanned with the next chunk
        let scan_to = if last {
            buf.len()
        } else {
            buf.len().saturating_sub(OVERLAP)
        };
        scan_names(&buf, scan_to, Some(base), found);
        stream_starts(&buf, scan_to, base, &mut streams);
        carry = buf[scan_to..].to_vec();
        pos += chunk.len() as u64;
        // compressed streams: object streams and scripts hide keywords there;
        // scanned chunk by chunk, so the list of starts stays small
        for at in streams.drain(..) {
            source::check_time()?;
            scan_stream(src, at, found)?;
        }
    }
    if size <= PARSE_MAX {
        parse(src, a, ctx, found)?;
    } else {
        a.signal(
            "limit",
            format!(
                "the PDF is larger than {} MiB: the keyword and stream scan covered the whole file, but scripts and attached files were not extracted",
                PARSE_MAX >> 20
            ),
            None,
        );
    }
    Ok(())
}

fn report(found: &Found, a: &mut Analysis) {
    for (sig, (what, n, at)) in &found.hits {
        let times = if *n > 1 {
            format!(" ({n} times)")
        } else {
            String::new()
        };
        a.signal(*sig, format!("the PDF has {what}{times}"), *at);
    }
    if let Some((name, at)) = found.obfuscated.first() {
        a.signal(
            "pdf:obfuscated-name",
            format!(
                "the PDF writes the name {name} with #xx escapes ({} such names), a way to hide it from scanners",
                found.obfuscated.len()
            ),
            *at,
        );
    }
}

fn is_delim(c: u8) -> bool {
    matches!(
        c,
        b'/' | b'[' | b']' | b'<' | b'>' | b'(' | b')' | b'{' | b'}' | b'%'
    ) || c.is_ascii_whitespace()
        || c == 0
}

/// Finds PDF names (`/Name`) in `b[..to]` that are keywords.
fn scan_names(b: &[u8], to: usize, base: Option<u64>, f: &mut Found) {
    let mut i = 0;
    while i < to {
        if b[i] != b'/' {
            i += 1;
            continue;
        }
        let start = i + 1;
        let mut j = start;
        while j < b.len() && !is_delim(b[j]) && j - start < 64 {
            j += 1;
        }
        let raw = &b[start..j];
        if !raw.is_empty() {
            let escaped = raw.contains(&b'#');
            let name = if escaped { unescape(raw) } else { raw.to_vec() };
            if let Some((_, sig, what)) = KEYWORDS.iter().find(|(k, _, _)| *k == name.as_slice()) {
                let at = base.map(|b| b + i as u64);
                f.add(sig, what, at);
                if escaped && f.obfuscated.len() < 100 {
                    f.obfuscated
                        .push((format!("/{}", String::from_utf8_lossy(&name)), at));
                }
            }
        }
        i = j.max(i + 1);
    }
}

/// `#xx` escapes in a name decoded.
fn unescape(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'#'
            && let Some(h) = raw.get(i + 1..i + 3)
            && let Ok(s) = std::str::from_utf8(h)
            && let Ok(v) = u8::from_str_radix(s, 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(raw[i]);
        i += 1;
    }
    out
}

/// Offsets where stream data starts (after `stream` and its line end).
fn stream_starts(b: &[u8], to: usize, base: u64, out: &mut Vec<u64>) {
    let mut i = 0;
    while let Some(k) = source::find(&b[i..to.min(b.len())], b"stream") {
        let at = i + k;
        let before_ok = at == 0 || !b[at - 1].is_ascii_alphanumeric();
        let rest = &b[at + 6..];
        let skip = if rest.starts_with(b"\r\n") {
            Some(2)
        } else if rest.starts_with(b"\n") || rest.starts_with(b"\r") {
            Some(1)
        } else {
            None
        };
        if before_ok && let Some(s) = skip {
            out.push(base + (at + 6 + s) as u64);
        }
        i = at + 6;
        if i >= to {
            break;
        }
    }
}

/// Inflates the stream at `at` if it is zlib data and scans it for keywords,
/// when it holds PDF syntax (not pictures: names found by chance in pixel data
/// would be false alarms).
fn scan_stream(src: &mut dyn Bytes, at: u64, f: &mut Found) -> io::Result<()> {
    let head = src.read(at, 2)?;
    // zlib header: CMF 0x78 (deflate, 32K window) and a valid check value
    if head.len() < 2 || head[0] != 0x78 || (u16::from(head[0]) << 8 | u16::from(head[1])) % 31 != 0
    {
        return Ok(());
    }
    let mut z = flate2::read::ZlibDecoder::new(Reader::at(src, at));
    let mut first = true;
    let mut carry: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; CHUNK];
    loop {
        source::check_time()?;
        let n = match z.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if source::guard_reason(&e).is_some() => return Err(e),
            // the end of the stream is reached or the data is damaged
            Err(_) => break,
        };
        let chunk = &buf[..n];
        if first {
            first = false;
            let sample = &chunk[..chunk.len().min(1024)];
            let text = sample
                .iter()
                .filter(|&&c| c.is_ascii_graphic() || c.is_ascii_whitespace())
                .count();
            if text * 10 < sample.len() * 9 {
                return Ok(());
            }
        }
        let mut b = std::mem::take(&mut carry);
        b.extend_from_slice(chunk);
        let to = b.len().saturating_sub(OVERLAP);
        // offsets inside unpacked data are not file offsets
        scan_names(&b, to, None, f);
        carry = b[to..].to_vec();
    }
    scan_names(&carry, carry.len(), None, f);
    Ok(())
}

/// The structured pass with lopdf: script text, XFA forms, attached files.
fn parse(
    src: &mut dyn Bytes,
    a: &mut Analysis,
    ctx: &mut Ctx<'_>,
    f: &mut Found,
) -> io::Result<()> {
    let bytes = src.read(0, src.len() as usize)?;
    let loaded = std::panic::catch_unwind(|| lopdf::Document::load_mem(&bytes));
    let doc = match loaded {
        Ok(Ok(d)) => d,
        Ok(Err(e)) => {
            a.signal(
                "pdf:damaged",
                format!("the PDF cannot be parsed ({e}); only the keyword scan was done"),
                None,
            );
            return Ok(());
        }
        Err(_) => {
            a.signal(
                "pdf:damaged",
                "the PDF parser failed on this file; only the keyword scan was done",
                None,
            );
            return Ok(());
        }
    };
    drop(bytes);
    use lopdf::Object;
    let get = |o: &Object| -> Option<Object> {
        match o {
            Object::Reference(id) => doc.objects.get(id).cloned(),
            other => Some(other.clone()),
        }
    };
    // names of attached files: filespec /EF << /F ref >> with /UF or /F
    let mut names: HashMap<lopdf::ObjectId, String> = HashMap::new();
    for obj in doc.objects.values() {
        let Object::Dictionary(d) = obj else { continue };
        let Ok(Object::Dictionary(ef)) = d.get(b"EF").map(|o| get(o).unwrap_or(Object::Null))
        else {
            continue;
        };
        let name = [b"UF".as_slice(), b"F"]
            .iter()
            .find_map(|k| match d.get(k) {
                Ok(Object::String(s, _)) => Some(pdf_text(s)),
                _ => None,
            })
            .unwrap_or_default();
        for (_, v) in ef.iter() {
            if let Object::Reference(id) = v {
                names.insert(*id, name.clone());
            }
        }
    }
    let mut attached = 0usize;
    let mut too_deep = 0usize;
    for (id, obj) in &doc.objects {
        source::check_time()?;
        let dict = match obj {
            Object::Dictionary(d) => d,
            Object::Stream(s) => &s.dict,
            _ => continue,
        };
        // the parsed names, whatever filter or object stream held them
        structured_names(dict, f, 0);
        // script text: /JS (string or stream)
        if let Ok(js) = dict.get(b"JS") {
            let label = format!("PDF JavaScript (object {} {})", id.0, id.1);
            match get(js) {
                Some(Object::String(s, _)) => {
                    f.add("pdf:javascript", "JavaScript", None);
                    text_regions(a, &label, &mut SliceBytes(&s))?;
                }
                Some(Object::Stream(s)) => {
                    f.add("pdf:javascript", "JavaScript", None);
                    if let Some(mut d) = decoded(&s, a)? {
                        text_regions(a, &label, &mut d)?;
                    }
                }
                _ => {}
            }
        }
        // XFA forms: XML that can hold scripts
        if let Ok(x) = dict.get(b"XFA") {
            let parts: Vec<Object> = match get(x) {
                Some(Object::Array(items)) => items.iter().filter_map(&get).collect(),
                Some(o) => vec![o],
                None => Vec::new(),
            };
            for o in parts {
                if let Object::Stream(s) = o
                    && let Some(mut d) = decoded(&s, a)?
                {
                    text_regions(a, "PDF XFA form", &mut d)?;
                }
            }
        }
        // attached files: checked as files of their own
        if let Object::Stream(s) = obj
            && (s.dict.has_type(b"EmbeddedFile") || names.contains_key(id))
        {
            attached += 1;
            if !crate::containers::open() {
                continue;
            }
            if ctx.depth() >= crate::analysis::MAX_NESTING {
                too_deep += 1;
                continue;
            }
            let name = names
                .get(id)
                .filter(|n| !n.is_empty())
                .cloned()
                .unwrap_or_else(|| format!("attached file {attached}"));
            let label = format!("attached file {name}");
            match decoded(s, a)? {
                Some(mut d) => ctx.member(&mut d, label, &name, true, None)?,
                // not decodable: the stored bytes, as they are
                None => ctx.member(&mut SliceBytes(&s.content), label, &name, true, None)?,
            }
        }
    }
    if too_deep > 0 {
        a.signal(
            "unpack:depth",
            format!(
                "{too_deep} attached file(s) were not opened: they are more than {} levels deep",
                crate::analysis::MAX_NESTING
            ),
            None,
        );
    }
    Ok(())
}

/// Checks the keys and name values of a parsed dictionary (and the
/// dictionaries inside it) against the keywords: lopdf has already undone
/// escapes, filters and object streams, so nothing hides from this pass.
fn structured_names(d: &lopdf::Dictionary, f: &mut Found, depth: usize) {
    use lopdf::Object;
    if depth > 8 {
        return;
    }
    for (k, v) in d.iter() {
        structured_name(k, f);
        match v {
            Object::Name(n) => structured_name(n, f),
            Object::Dictionary(inner) => structured_names(inner, f, depth + 1),
            _ => {}
        }
    }
}

fn structured_name(name: &[u8], f: &mut Found) {
    if let Some((_, sig, what)) = KEYWORDS.iter().find(|(k, _, _)| *k == name) {
        f.structured(sig, what);
    }
}

/// The decoded data of a stream, without unbounded memory: FlateDecode is
/// inflated piece by piece into a spool (memory up to 32 MiB, then a temporary
/// file) under the time limit. Other filters are decoded by lopdf, in memory,
/// only for small streams. `None` when the stream can't be decoded.
fn decoded(s: &lopdf::Stream, a: &mut Analysis) -> io::Result<Option<SpoolBytes>> {
    let filters = s.filters().unwrap_or_default();
    if filters.is_empty() {
        return Ok(Some(SpoolBytes::Mem(s.content.clone())));
    }
    if filters.len() == 1 && filters[0] == b"FlateDecode" && !s.dict.has(b"DecodeParms") {
        let mut z = flate2::read::ZlibDecoder::new(s.content.as_slice());
        let (sp, err) = source::spool(&mut z);
        // damaged data: what was decoded before the damage is checked
        if let Some(e) = err
            && source::guard_reason(&e).is_some()
        {
            return Err(e);
        }
        return sp.finish().map(Some);
    }
    if s.content.len() > OTHER_FILTER_MAX {
        let names: Vec<String> = filters
            .iter()
            .map(|f| String::from_utf8_lossy(f).into_owned())
            .collect();
        a.signal(
            "limit",
            format!(
                "a stream with the filters {} is larger than {} MiB and was not decoded",
                names.join(", "),
                OTHER_FILTER_MAX >> 20
            ),
            None,
        );
        return Ok(None);
    }
    Ok(s.decompressed_content().ok().map(SpoolBytes::Mem))
}

/// Text kept from one region in the next, so code across the border is found.
const REGION_OVERLAP: usize = 4096;

/// Script or form text as `content` regions: 1 MiB each, overlapping, so a
/// script of any length is searched by the code rules.
fn text_regions(a: &mut Analysis, label: &str, src: &mut dyn Bytes) -> io::Result<()> {
    let size = src.len();
    let max = crate::analysis::MAX_REGION;
    let step = (max - REGION_OVERLAP) as u64;
    let mut pos = 0u64;
    let mut part = 0;
    while pos < size {
        source::check_time()?;
        let b = src.read(pos, max)?;
        if b.is_empty() {
            break;
        }
        part += 1;
        let at = if size <= max as u64 {
            label.to_string()
        } else {
            format!("{label}, part {part}")
        };
        // at most MAX_READ of one text is held in memory
        if part > source::MAX_READ / max || !a.region_decoded(RegionKind::Content, at, 0, b) {
            a.signal(
                "limit",
                format!(
                    "{label}: only the first {} MiB of the text were searched",
                    pos >> 20
                ),
                None,
            );
            break;
        }
        if pos + max as u64 >= size {
            break;
        }
        pos += step;
    }
    Ok(())
}

/// A PDF text string: UTF-16BE with a byte order mark, or PDFDocEncoding
/// (read as Latin-1, which matches it for names).
fn pdf_text(s: &[u8]) -> String {
    if let Some(u) = s.strip_prefix(&[0xFE, 0xFF]) {
        let units: Vec<u16> = u
            .chunks(2)
            .filter(|c| c.len() == 2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    s.iter().map(|&c| c as char).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_with_escapes_are_found() {
        let mut f = Found::default();
        let b = b"<< /S /J#61vaScript /JS (app.alert(1)) >> /OpenAction 5 0 R";
        scan_names(b, b.len(), Some(0), &mut f);
        assert!(f.hits.contains_key("pdf:javascript"));
        assert!(f.hits.contains_key("pdf:open-action"));
        assert_eq!(f.hits["pdf:javascript"].1, 2);
        assert_eq!(f.obfuscated.len(), 1);
        assert_eq!(f.obfuscated[0].0, "/JavaScript");
    }

    #[test]
    fn similar_names_are_not_keywords() {
        let mut f = Found::default();
        let b = b"<< /JSON 1 /AAA 2 /Launcher 3 /Type /Page >>";
        scan_names(b, b.len(), Some(0), &mut f);
        assert!(f.hits.is_empty(), "{:?}", f.hits.keys().collect::<Vec<_>>());
    }
}
