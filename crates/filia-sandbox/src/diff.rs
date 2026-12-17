//! Reads `docker diff` / `podman diff`: every file the run added (`A`),
//! changed (`C`) or deleted (`D`) in the container, as the engine saw it from
//! outside. This is the verdict on what opening the file changed; nothing
//! inside the container can alter it.

use crate::trace::{OUT, under};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// `A`, `C` or `D`.
    pub kind: char,
    pub path: String,
}

impl Change {
    pub fn verb(&self) -> &'static str {
        match self.kind {
            'A' => "added",
            'D' => "deleted",
            _ => "changed",
        }
    }
}

/// The home folder with the canary files.
pub const HOME: &str = "/home/sandbox";

pub fn parse(text: &str) -> Vec<Change> {
    text.lines().filter_map(parse_line).collect()
}

pub fn parse_line(l: &str) -> Option<Change> {
    let (k, p) = l.split_once(' ')?;
    let kind = k.chars().next().filter(|c| matches!(c, 'A' | 'C' | 'D'))?;
    Some(Change {
        kind,
        path: p.trim().to_string(),
    })
}

/// At most this many changes outside the extraction folder are kept; the
/// rest are counted in [`Changes::dropped`].
pub const KEEP: usize = 10_000;

/// What changed, sorted by where.
#[derive(Debug, Default, Clone)]
pub struct Changes {
    /// Files created in the extraction folder (the normal result), counted.
    pub extracted: usize,
    /// Changes in the home folder with the canary files.
    pub home: Vec<Change>,
    /// Files left in temporary folders.
    pub temp: Vec<Change>,
    /// Changes anywhere else in the file system.
    pub outside: Vec<Change>,
    /// Changes outside the extraction folder not kept because of [`KEEP`].
    pub dropped: u64,
}

/// Sorts the changes of a run, read one at a time (a run can leave millions
/// of files); `before` are those that were already there before the
/// program started (the copied-in file).
pub fn classify(after: impl IntoIterator<Item = Change>, before: &[Change]) -> Changes {
    let mut out = Changes::default();
    let mut kept: Vec<Change> = Vec::new();
    for c in after {
        if before.contains(&c) || c.path == OUT || c.path == "/sandbox" {
            continue;
        }
        if under(&c.path, OUT) {
            if c.kind == 'A' {
                out.extracted += 1;
            }
        } else if under(&c.path, "/sandbox/in") && c.kind == 'A' {
            // the copied-in file, when the engine did not list it before
        } else if kept.len() < KEEP {
            kept.push(c);
        } else {
            out.dropped += 1;
        }
    }
    // a changed folder that holds another change is only its parent: skip it
    let mut parents = std::collections::HashSet::new();
    for c in &kept {
        let mut p = c.path.as_str();
        while let Some(i) = p.rfind('/') {
            p = &p[..i];
            if p.is_empty() || !parents.insert(p.to_string()) {
                break;
            }
        }
    }
    for c in kept {
        if c.kind == 'C' && parents.contains(&c.path) {
            continue;
        }
        if under(&c.path, HOME) {
            out.home.push(c);
        } else if ["/tmp", "/var/tmp", "/dev/shm"]
            .iter()
            .any(|t| under(&c.path, t))
        {
            out.temp.push(c);
        } else {
            out.outside.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorts_changes() {
        let before = parse("C /sandbox\nC /sandbox/in\nA /sandbox/in/input.zip\n");
        let after = parse(
            "C /sandbox\nC /sandbox/in\nA /sandbox/in/input.zip\nC /sandbox/out\n\
             A /sandbox/out/ok.txt\nA /sandbox/out/home\nA /sandbox/out/home/sandbox\n\
             C /home\nC /home/sandbox\nC /home/sandbox/.bashrc\nC /tmp\nA /tmp/drop\n\
             C /etc\nA /etc/evil\nD /usr/bin/x\n",
        );
        let c = classify(after, &before);
        assert_eq!(c.extracted, 3);
        assert_eq!(
            c.home,
            [Change {
                kind: 'C',
                path: "/home/sandbox/.bashrc".into()
            }]
        );
        assert_eq!(c.temp.len(), 1);
        let o: Vec<&str> = c.outside.iter().map(|c| c.path.as_str()).collect();
        assert_eq!(o, ["/etc/evil", "/usr/bin/x"]);
    }

    #[test]
    fn many_changes_are_bounded() {
        let after = (0..KEEP + 5).map(|i| Change {
            kind: 'A',
            path: format!("/etc/x{i}"),
        });
        let c = classify(after, &[]);
        assert_eq!(c.outside.len(), KEEP);
        assert_eq!(c.dropped, 5);
    }
}
