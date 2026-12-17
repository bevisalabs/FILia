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
    text.lines()
        .filter_map(|l| {
            let (k, p) = l.split_once(' ')?;
            let kind = k.chars().next().filter(|c| matches!(c, 'A' | 'C' | 'D'))?;
            Some(Change {
                kind,
                path: p.trim().to_string(),
            })
        })
        .collect()
}

/// What changed, sorted by where.
#[derive(Debug, Default, Clone)]
pub struct Changes {
    /// Files created in the extraction folder (the normal result).
    pub extracted: Vec<String>,
    /// Changes in the home folder with the canary files.
    pub home: Vec<Change>,
    /// Files left in temporary folders.
    pub temp: Vec<Change>,
    /// Changes anywhere else in the file system.
    pub outside: Vec<Change>,
}

/// Sorts the changes of a run; `before` are those that were already there
/// before the program started (the copied-in file).
pub fn classify(after: &[Change], before: &[Change]) -> Changes {
    let new: Vec<&Change> = after.iter().filter(|c| !before.contains(c)).collect();
    // a changed folder that holds another change is only its parent: skip it
    let is_parent = |c: &Change| {
        c.kind == 'C'
            && new
                .iter()
                .any(|o| o.path != c.path && under(&o.path, &c.path))
    };
    let mut out = Changes::default();
    for c in new.iter().copied() {
        if is_parent(c) || c.path == OUT || c.path == "/sandbox" {
            continue;
        }
        if under(&c.path, OUT) {
            if c.kind == 'A' {
                out.extracted.push(c.path.clone());
            }
        } else if under(&c.path, HOME) {
            out.home.push(c.clone());
        } else if ["/tmp", "/var/tmp", "/dev/shm"]
            .iter()
            .any(|t| under(&c.path, t))
        {
            out.temp.push(c.clone());
        } else if under(&c.path, "/sandbox/in") && c.kind == 'A' {
            // the copied-in file, when the engine did not list it before
        } else {
            out.outside.push(c.clone());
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
        let c = classify(&after, &before);
        assert_eq!(
            c.extracted,
            [
                "/sandbox/out/ok.txt",
                "/sandbox/out/home",
                "/sandbox/out/home/sandbox"
            ]
        );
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
}
