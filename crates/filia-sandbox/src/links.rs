//! Finds the symbolic links a run left in the extraction folder, from
//! outside: the engine streams the folder out as a tar (`cp <id>:/sandbox/out -`),
//! this reads only the headers, and every link is followed through the
//! others, the way the kernel would, to see where it really ends.
//!
//! The tar comes from files a hostile program may have made: it is only
//! parsed (no file is written on the host), names are taken as text, and
//! everything is bounded (header sizes, hops, number of links).

use crate::trace::{OUT, under};
use std::collections::HashMap;
use std::io::{self, Read};

const BLOCK: usize = 512;
/// Links kept; more are counted.
pub const MAX_LINKS: usize = 100_000;

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

fn size(field: &[u8]) -> u64 {
    if field[0] & 0x80 != 0 {
        let mut v: u64 = u64::from(field[0] & 0x7f);
        for &b in &field[1..] {
            v = v.saturating_mul(256).saturating_add(u64::from(b));
        }
        v
    } else {
        let s = cstr(field);
        u64::from_str_radix(s.trim().trim_matches(' '), 8).unwrap_or(0)
    }
}

fn skip(r: &mut dyn Read, n: u64) -> io::Result<()> {
    let padded = n.div_ceil(BLOCK as u64) * BLOCK as u64;
    let copied = io::copy(&mut r.take(padded), &mut io::sink())?;
    if copied == padded {
        Ok(())
    } else {
        Err(io::ErrorKind::UnexpectedEof.into())
    }
}

/// Reads a small extension record (long name, pax header) of at most 1 MiB.
fn small(r: &mut dyn Read, n: u64) -> io::Result<Vec<u8>> {
    if n > 1 << 20 {
        return Err(io::Error::other("tar extension header too large"));
    }
    let padded = n.div_ceil(BLOCK as u64) * BLOCK as u64;
    let mut buf = vec![0u8; usize::try_from(padded).unwrap_or(0)];
    r.read_exact(&mut buf)?;
    buf.truncate(usize::try_from(n).unwrap_or(0));
    Ok(buf)
}

fn pax(data: &[u8], key: &str) -> Option<String> {
    let text = String::from_utf8_lossy(data);
    text.lines().find_map(|l| {
        let (_, kv) = l.split_once(' ')?;
        let (k, v) = kv.split_once('=')?;
        (k == key).then(|| v.to_string())
    })
}

/// Symbolic links in a tar stream: (path in the tar, target).
pub fn symlinks(r: &mut dyn Read) -> io::Result<(Vec<(String, String)>, u64)> {
    let mut out = Vec::new();
    let mut more = 0u64;
    let mut long_name: Option<String> = None;
    let mut long_link: Option<String> = None;
    let mut h = [0u8; BLOCK];
    loop {
        if r.read_exact(&mut h).is_err() || h.iter().all(|&b| b == 0) {
            break;
        }
        let n = size(&h[124..136]);
        let kind = h[156];
        match kind {
            b'L' => {
                long_name = Some(cstr(&small(r, n)?));
                continue;
            }
            b'K' => {
                long_link = Some(cstr(&small(r, n)?));
                continue;
            }
            b'x' => {
                let d = small(r, n)?;
                if let Some(p) = pax(&d, "path") {
                    long_name = Some(p);
                }
                if let Some(l) = pax(&d, "linkpath") {
                    long_link = Some(l);
                }
                continue;
            }
            b'g' => {
                skip(r, n)?;
                continue;
            }
            _ => {}
        }
        let mut name = cstr(&h[0..100]);
        if &h[257..262] == b"ustar" {
            let prefix = cstr(&h[345..500]);
            if !prefix.is_empty() {
                name = format!("{prefix}/{name}");
            }
        }
        let name = long_name.take().unwrap_or(name);
        let link = long_link.take().unwrap_or_else(|| cstr(&h[157..257]));
        if kind == b'2' {
            if out.len() < MAX_LINKS {
                out.push((name, link));
            } else {
                more += 1;
            }
        }
        // links and folders have no data; a size on them is skipped anyway
        skip(
            r,
            if matches!(kind, b'1' | b'2' | b'5') {
                0
            } else {
                n
            },
        )?;
    }
    Ok((out, more))
}

/// Follows `path` through `links` (absolute path → target) like the kernel:
/// component by component, at most 40 links. `None` for a loop.
pub fn follow(path: &str, links: &HashMap<String, String>) -> Option<String> {
    let mut todo: Vec<String> = path.split('/').rev().map(str::to_string).collect();
    let mut cur = String::new();
    let mut hops = 0;
    while let Some(c) = todo.pop() {
        match c.as_str() {
            "" | "." => {}
            ".." => {
                cur = cur
                    .rsplit_once('/')
                    .map_or(String::new(), |(d, _)| d.to_string());
            }
            _ => {
                let next = format!("{cur}/{c}");
                if let Some(t) = links.get(&next) {
                    hops += 1;
                    if hops > 40 {
                        return None;
                    }
                    if t.starts_with('/') {
                        cur.clear();
                    }
                    todo.extend(t.split('/').rev().map(str::to_string));
                } else {
                    cur = next;
                }
            }
        }
    }
    Some(if cur.is_empty() { "/".into() } else { cur })
}

/// A link left in the extraction folder that ends outside it (or loops).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Escape {
    pub link: String,
    pub target: String,
    /// Where it really ends, or `None` for a loop.
    pub ends: Option<String>,
}

/// Reads `cp <id>:/sandbox/out -` and returns the links that leave the folder.
pub fn escapes(tar: &mut dyn Read) -> io::Result<(Vec<Escape>, u64)> {
    let (raw, more) = symlinks(tar)?;
    // the tar names start with the folder's own name: "out/…"
    let parent = OUT.rsplit_once('/').map_or("", |(d, _)| d);
    let map: HashMap<String, String> = raw
        .iter()
        .map(|(n, t)| (crate::trace::resolve(parent, n), t.clone()))
        .collect();
    let mut out = Vec::new();
    let mut names: Vec<&String> = map.keys().collect();
    names.sort();
    for link in names {
        let ends = follow(link, &map);
        if ends.as_deref().is_none_or(|e| !under(e, OUT)) {
            out.push(Escape {
                link: link.clone(),
                target: map[link].clone(),
                ends,
            });
        }
    }
    Ok((out, more))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(out: &mut Vec<u8>, name: &str, kind: u8, link: &str) {
        let mut h = crate::tar::header(name, 0, 0, 0).unwrap();
        h[156] = kind;
        h[157..157 + link.len()].copy_from_slice(link.as_bytes());
        h[148..156].fill(b' ');
        let sum: u64 = h.iter().map(|&b| u64::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        out.extend_from_slice(&h);
    }

    #[test]
    fn chains_are_followed() {
        let mut t = Vec::new();
        entry(&mut t, "out/", b'5', "");
        entry(&mut t, "out/d/", b'5', "");
        entry(&mut t, "out/d/s", b'2', ".");
        entry(
            &mut t,
            "out/t",
            b'2',
            "d/s/s/s/s/s/../../../../../../home/sandbox/.ssh/authorized_keys",
        );
        entry(&mut t, "out/fine", b'2', "d/s/s");
        entry(&mut t, "out/abs", b'2', "/etc");
        entry(&mut t, "out/a", b'2', "b");
        entry(&mut t, "out/b", b'2', "a");
        crate::tar::write_one(&mut t, "out/data", 3, 0, &mut &b"abc"[..]).unwrap();
        let (e, more) = escapes(&mut t.as_slice()).unwrap();
        assert_eq!(more, 0);
        let got: Vec<(&str, Option<&str>)> = e
            .iter()
            .map(|x| (x.link.as_str(), x.ends.as_deref()))
            .collect();
        assert_eq!(
            got,
            [
                ("/sandbox/out/a", None),
                ("/sandbox/out/abs", Some("/etc")),
                ("/sandbox/out/b", None),
                ("/sandbox/out/t", Some("/home/sandbox/.ssh/authorized_keys")),
            ]
        );
    }

    #[test]
    fn follow_basics() {
        let mut m = HashMap::new();
        m.insert("/sandbox/out/up".to_string(), "../..".to_string());
        assert_eq!(follow("/sandbox/out/up/etc", &m).unwrap(), "/etc");
        assert_eq!(follow("/sandbox/out/x/../y", &m).unwrap(), "/sandbox/out/y");
    }
}
