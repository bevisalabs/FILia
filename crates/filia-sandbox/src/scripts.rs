//! The VM sandbox's scripts (`vm/`, `android-spike/`, `bundle.sh`), built into the binary
//! (`build.rs`), so that the offline analysis host needs no clone of FILia's source: the
//! release binary writes them once to a read-only folder `scripts/VERSION-ID` in FILia's data
//! folder (`~/.local/share/filia`) and compares that copy with the built-in one, byte for byte,
//! before every use. A copy that differs, has a file too many, a link, or is writable by
//! anyone but its owner is refused, never repaired silently.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

mod built {
    include!(concat!(env!("OUT_DIR"), "/scripts.rs"));
}

/// Every built-in file: path below the scripts folder, content, executable.
pub fn files() -> &'static [(&'static str, &'static [u8], bool)] {
    built::FILES
}

/// The folder name of this binary's scripts: `VERSION-ID` (ID from their names and contents).
pub fn folder_name() -> String {
    format!("{}-{}", env!("CARGO_PKG_VERSION"), &built::ID[..12])
}

/// The uid of this process (from `/proc`; no `unsafe`).
pub fn my_uid() -> Option<u32> {
    fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

fn bad(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Checks a written copy against the built-in scripts. `Err` says what is wrong.
pub fn verify(dir: &Path) -> io::Result<()> {
    let me = my_uid().ok_or_else(|| bad("cannot tell this process's uid".into()))?;
    let want: BTreeMap<&str, (&[u8], bool)> =
        files().iter().map(|(p, c, x)| (*p, (*c, *x))).collect();
    let mut seen = 0usize;
    let mut stack = vec![(dir.to_path_buf(), String::new())];
    while let Some((path, rel)) = stack.pop() {
        let m = fs::symlink_metadata(&path)?;
        let shown = || dir.join(&rel).display().to_string();
        if m.uid() != me || m.mode() & 0o022 != 0 {
            return Err(bad(format!(
                "{}: not this user's alone (owner {}, mode {:o})",
                shown(),
                m.uid(),
                m.mode() & 0o7777
            )));
        }
        if m.is_dir() {
            for e in fs::read_dir(&path)? {
                let e = e?;
                let name = e.file_name().to_string_lossy().into_owned();
                let r = if rel.is_empty() {
                    name
                } else {
                    format!("{rel}/{name}")
                };
                stack.push((e.path(), r));
            }
        } else if m.is_file() {
            let Some((content, exec)) = want.get(rel.as_str()) else {
                return Err(bad(format!("{}: not one of FILia's scripts", shown())));
            };
            if (m.mode() & 0o100 != 0) != *exec || fs::read(&path)? != *content {
                return Err(bad(format!("{}: differs from the built-in copy", shown())));
            }
            seen += 1;
        } else {
            return Err(bad(format!("{}: neither a file nor a folder", shown())));
        }
    }
    if seen != want.len() {
        return Err(bad(format!(
            "{}: {} of {} scripts missing",
            dir.display(),
            want.len() - seen,
            want.len()
        )));
    }
    Ok(())
}

fn write_all(dir: &Path) -> io::Result<()> {
    fs::create_dir(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    for (rel, content, exec) in files() {
        let p = dir.join(rel);
        let parent = p.parent().expect("below the folder");
        if !parent.exists() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&p, content)?;
        fs::set_permissions(
            &p,
            fs::Permissions::from_mode(if *exec { 0o555 } else { 0o444 }),
        )?;
    }
    // folders last (read-only), deepest first
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d)? {
            let e = e?;
            if e.file_type()?.is_dir() {
                stack.push(e.path());
            }
        }
        dirs.push(d);
    }
    for d in dirs.iter().rev() {
        fs::set_permissions(d, fs::Permissions::from_mode(0o555))?;
    }
    Ok(())
}

/// Makes a read-only tree writable again, to remove it.
pub fn make_removable(dir: &Path) {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let _ = fs::set_permissions(&d, fs::Permissions::from_mode(0o700));
        for e in fs::read_dir(&d).into_iter().flatten().flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                stack.push(e.path());
            }
        }
    }
}

/// The built-in scripts as a folder: `data/scripts/VERSION-ID`, written on first use and
/// checked ([`verify`]) every time.
pub fn installed(data: &Path) -> io::Result<PathBuf> {
    let root = data.join("scripts");
    fs::create_dir_all(&root)?;
    let dir = root.join(folder_name());
    if !dir.exists() {
        let part = root.join(format!(".{}.part-{}", folder_name(), std::process::id()));
        if part.exists() {
            make_removable(&part);
            fs::remove_dir_all(&part)?;
        }
        let made = write_all(&part).and_then(|()| fs::rename(&part, &dir));
        if made.is_err() {
            make_removable(&part);
            let _ = fs::remove_dir_all(&part);
            // another FILia may have written it at the same time: then it is checked below
            if !dir.exists() {
                made?;
            }
        }
    }
    verify(&dir).map_err(|e| {
        bad(format!(
            "the sandbox scripts in {} cannot be used: {e}. Remove the folder (chmod -R u+w, rm -rf) and FILia writes it again",
            dir.display()
        ))
    })?;
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scripts_are_built_in() {
        let names: Vec<&str> = files().iter().map(|f| f.0).collect();
        for want in [
            "vm/run-one.sh",
            "vm/vmlib.sh",
            "vm/jail.sh",
            "vm/seccomp-deny.py",
            "vm/sink-pool.sh",
            "vm/baseline.sh",
            "vm/host-check.sh",
            "vm/install-image.sh",
            "android-spike/android-run.sh",
            "android-spike/own-qemu.sh",
            "android-spike/install-android.sh",
            "android-spike/tools/android-items.py",
            "bundle.sh",
        ] {
            assert!(names.contains(&want), "{want} missing");
        }
        assert!(!names.iter().any(|n| n.contains("evidence/")));
        let run_one = files().iter().find(|f| f.0 == "vm/run-one.sh").unwrap();
        assert!(run_one.2, "run-one.sh is executable");
    }

    #[test]
    fn written_once_then_checked() {
        let t = tempfile::tempdir().unwrap();
        let dir = installed(t.path()).unwrap();
        assert!(dir.ends_with(folder_name()));
        let m = fs::metadata(dir.join("vm/run-one.sh")).unwrap();
        assert_eq!(m.mode() & 0o777, 0o555);
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o555);
        // again: the same folder, checked
        assert_eq!(installed(t.path()).unwrap(), dir);

        // a changed script is refused, not repaired
        make_removable(&dir);
        let p = dir.join("vm/run-one.sh");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&p, "#!/bin/sh\necho evil\n").unwrap();
        let e = installed(t.path()).unwrap_err().to_string();
        assert!(e.contains("differs"), "{e}");
        // a file too many, and a group-writable folder
        fs::write(
            &p,
            files().iter().find(|f| f.0 == "vm/run-one.sh").unwrap().1,
        )
        .unwrap();
        fs::write(dir.join("vm/extra.sh"), "x").unwrap();
        fs::set_permissions(dir.join("vm/extra.sh"), fs::Permissions::from_mode(0o444)).unwrap();
        let e = verify(&dir).unwrap_err().to_string();
        assert!(e.contains("not one of"), "{e}");
        fs::remove_file(dir.join("vm/extra.sh")).unwrap();
        fs::set_permissions(dir.join("vm"), fs::Permissions::from_mode(0o775)).unwrap();
        let e = verify(&dir).unwrap_err().to_string();
        assert!(e.contains("alone"), "{e}");
        fs::set_permissions(dir.join("vm"), fs::Permissions::from_mode(0o755)).unwrap();
        verify(&dir).unwrap();
    }
}
