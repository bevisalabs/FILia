//! What `filia bundle prepare` adds so that nothing has to be copied by hand (owner, 2 Jan 2027):
//!
//! * `android-samples.tar`, a part of the bundle: the benign files the phone's baselines are
//!   learned from. The baselines themselves belong to a snapshot, which only restores on the
//!   QEMU and CPU that took it, so every machine learns its own.
//! * `--kit`: one file `filia-kit-V.tar` with the bundle, this `filia`, the setup, a run script
//!   and a README.

use anyhow::{Context, Result, bail};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// The samples part of a bundle.
pub const SAMPLES_TAR: &str = "android-samples.tar";
const RUN: &str = include_str!("kit/run.sh");
const README: &str = include_str!("kit/README.txt");
/// More than any sample set needs; a bundle is checked, but not trusted to fill the disk.
const MAX_SAMPLE: u64 = 1 << 30;

/// A sample's name: plain, so it is the same everywhere.
fn plain(name: &str) -> bool {
    name.len() <= 128
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

fn header(size: u64, mode: u32) -> tar::Header {
    let mut h = tar::Header::new_gnu();
    h.set_size(size);
    h.set_mode(mode);
    h.set_mtime(0);
    h.set_entry_type(tar::EntryType::Regular);
    h
}

/// Packs the files directly in `dir` into `to`; how many. `None`: no folder, or none in it.
pub fn pack_samples(dir: &Path, to: &Path) -> Result<Option<usize>> {
    if !dir.is_dir() {
        return Ok(None);
    }
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    for e in std::fs::read_dir(dir).with_context(|| format!("cannot read {}", dir.display()))? {
        let e = e?;
        if !e.file_type()?.is_file() {
            continue;
        }
        let name = e.file_name().to_string_lossy().into_owned();
        if !plain(&name) {
            bail!(
                "{}: the sample {} needs a plain name (letters, digits, \".\", \"_\", \"-\"): rename it or take it out",
                dir.display(),
                filia_inspect::visible(&name)
            );
        }
        files.push((name, e.path()));
    }
    if files.is_empty() {
        return Ok(None);
    }
    files.sort();
    let out =
        std::fs::File::create(to).with_context(|| format!("cannot write {}", to.display()))?;
    let mut tar = tar::Builder::new(std::io::BufWriter::new(out));
    for (name, p) in &files {
        let f = std::fs::File::open(p).with_context(|| format!("cannot read {}", p.display()))?;
        let size = f.metadata()?.len();
        if size > MAX_SAMPLE {
            bail!("{}: too large for a sample", p.display());
        }
        tar.append_data(&mut header(size, 0o644), name, f.take(size))?;
    }
    tar.into_inner()?.flush()?;
    Ok(Some(files.len()))
}

/// Unpacks the samples part into `dir`. Files already there stay as they are (the researcher's
/// own set). Returns how many were added and how many kept.
pub fn unpack_samples(part: &Path, dir: &Path) -> Result<(usize, usize)> {
    std::fs::create_dir_all(dir).with_context(|| format!("cannot make {}", dir.display()))?;
    let f = std::fs::File::open(part)?;
    let mut ar = tar::Archive::new(std::io::BufReader::new(f));
    let (mut added, mut kept) = (0, 0);
    for entry in ar.entries()? {
        let mut e = entry?;
        let name = String::from_utf8_lossy(&e.path_bytes()).into_owned();
        if !plain(&name) || e.header().entry_type() != tar::EntryType::Regular {
            bail!(
                "{SAMPLES_TAR}: {} is not a plain file",
                filia_inspect::visible(&name)
            );
        }
        if e.size() > MAX_SAMPLE {
            bail!("{SAMPLES_TAR}: {name} is too large for a sample");
        }
        let to = dir.join(&name);
        // a link there counts as present too, and is never followed
        if to.symlink_metadata().is_ok() {
            kept += 1;
            continue;
        }
        let mut t = tempfile::Builder::new().prefix(".part-").tempfile_in(dir)?;
        std::io::copy(&mut e, t.as_file_mut())?;
        t.persist_noclobber(&to)
            .with_context(|| format!("cannot write {}", to.display()))?;
        added += 1;
    }
    Ok((added, kept))
}

/// The setup as the kit carries it: folders and manifests of this machine left out (entries of
/// your own travel in the bundle).
fn setup(c: &filia_config::Config) -> String {
    let mut c = c.clone();
    c.scan.paths.clear();
    c.scan.exclude_from.clear();
    c.bundle.manifests.clear();
    c.bundle.manifest = PathBuf::new();
    c.output.file = filia_config::Output::default().file;
    format!(
        "# The setup this kit was made for (filia bundle prepare --kit). Folders to scan are given\n# to run.sh.\n{}",
        c.to_toml()
    )
}

/// Writes `filia-kit-V.tar` to `to`: the bundle (`sha`: its SHA-256) and everything around it.
pub fn write(
    c: &filia_config::Config,
    version: &str,
    bundle: &Path,
    sha: &str,
    android: bool,
    to: &Path,
) -> Result<()> {
    let root = format!("filia-kit-{version}");
    let bundle_name = format!("filia-bundle-{version}.tar");
    let fill = |t: &str| {
        t.replace("@VERSION@", version)
            .replace("@BUNDLE@", &bundle_name)
            .replace("@ANDROID@", if android { "--android" } else { "" })
    };
    let exe = std::env::current_exe().context("cannot find this filia's own file")?;
    let exe = std::fs::read(&exe).with_context(|| format!("cannot read {}", exe.display()))?;
    let small: [(&str, u32, Vec<u8>); 4] = [
        ("README.txt", 0o644, fill(README).into_bytes()),
        ("run.sh", 0o755, fill(RUN).into_bytes()),
        ("filia.toml", 0o644, setup(c).into_bytes()),
        ("filia", 0o755, exe),
    ];
    let mut sums = String::new();
    for (name, _, data) in &small {
        let (h, _) = filia_models::sha256_of(&mut data.as_slice())?;
        sums.push_str(&format!("{h}  {name}\n"));
    }
    sums.push_str(&format!("{sha}  {bundle_name}\n"));
    let out =
        std::fs::File::create(to).with_context(|| format!("cannot create {}", to.display()))?;
    let mut tar = tar::Builder::new(std::io::BufWriter::new(out));
    for (name, mode, data) in &small {
        tar.append_data(
            &mut header(data.len() as u64, *mode),
            format!("{root}/{name}"),
            data.as_slice(),
        )?;
    }
    tar.append_data(
        &mut header(sums.len() as u64, 0o644),
        format!("{root}/SHA256SUMS"),
        sums.as_bytes(),
    )?;
    let f = std::fs::File::open(bundle)?;
    let size = f.metadata()?.len();
    tar.append_data(&mut header(size, 0o644), format!("{root}/{bundle_name}"), f)?;
    tar.into_inner()?.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samples_travel_and_never_replace_the_researchers_own() {
        let d = tempfile::tempdir().unwrap();
        let (from, to, part) = (
            d.path().join("from"),
            d.path().join("to"),
            d.path().join(SAMPLES_TAR),
        );
        assert_eq!(pack_samples(&from, &part).unwrap(), None);
        std::fs::create_dir(&from).unwrap();
        assert_eq!(pack_samples(&from, &part).unwrap(), None);
        std::fs::write(from.join("a.png"), b"new a").unwrap();
        std::fs::write(from.join("b.mp3"), b"new b").unwrap();
        assert_eq!(pack_samples(&from, &part).unwrap(), Some(2));
        std::fs::create_dir(&to).unwrap();
        std::fs::write(to.join("a.png"), b"mine").unwrap();
        assert_eq!(unpack_samples(&part, &to).unwrap(), (1, 1));
        assert_eq!(std::fs::read(to.join("a.png")).unwrap(), b"mine");
        assert_eq!(std::fs::read(to.join("b.mp3")).unwrap(), b"new b");
        assert_eq!(std::fs::read_dir(&to).unwrap().count(), 2);
        std::fs::write(from.join("my photo.png"), b"x").unwrap();
        assert!(pack_samples(&from, &part).is_err());
    }

    #[test]
    fn a_samples_part_with_a_path_or_a_link_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let part = d.path().join(SAMPLES_TAR);
        for (name, kind) in [
            ("sub/a.png", tar::EntryType::Regular),
            (".hidden", tar::EntryType::Regular),
            ("a.png", tar::EntryType::Symlink),
        ] {
            let mut t = tar::Builder::new(Vec::new());
            let mut h = header(0, 0o644);
            h.set_entry_type(kind);
            if kind == tar::EntryType::Symlink {
                h.set_link_name("/etc/passwd").unwrap();
            }
            t.append_data(&mut h, name, &b""[..]).unwrap();
            std::fs::write(&part, t.into_inner().unwrap()).unwrap();
            let to = d.path().join("to");
            assert!(unpack_samples(&part, &to).is_err(), "{name}");
            assert_eq!(std::fs::read_dir(&to).unwrap().count(), 0, "{name}");
        }
    }
}
