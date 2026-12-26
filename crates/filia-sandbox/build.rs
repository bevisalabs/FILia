//! Builds the list of the VM sandbox's scripts (`vm/`, `android-spike/`, `bundle.sh`) that
//! `filia` carries in its binary (`src/scripts.rs`): the offline analysis host gets them from
//! the binary, without a clone of the source. Only FILia's own text files: research evidence,
//! built helpers and caches are left out (AGENTS rule 2: no third-party binaries).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

const ROOTS: &[&str] = &["vm", "android-spike", "bundle.sh"];

fn skipped(rel: &str, name: &str) -> bool {
    name.starts_with('.')
        || name == "__pycache__"
        || rel == "android-spike/evidence"
        || [
            ".pyc", ".dex", ".class", ".jar", ".tar", ".apk", ".so", ".o", ".img", ".raw",
        ]
        .iter()
        .any(|e| name.ends_with(e))
}

fn walk(base: &Path, rel: &str, out: &mut Vec<(String, PathBuf)>) {
    let path = base.join(rel);
    let meta = std::fs::symlink_metadata(&path).expect("a script path");
    if meta.is_dir() {
        let mut names: Vec<String> = std::fs::read_dir(&path)
            .expect("a script folder")
            .map(|e| {
                e.expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        for n in names {
            let r = format!("{rel}/{n}");
            if !skipped(&r, &n) {
                walk(base, &r, out);
            }
        }
    } else if meta.is_file() {
        out.push((rel.to_string(), path));
    }
}

#[cfg(unix)]
fn executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn executable(_: &Path) -> bool {
    false
}

fn main() {
    let base = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("cargo sets it"));
    let mut files = Vec::new();
    for r in ROOTS {
        println!("cargo:rerun-if-changed={r}");
        walk(&base, r, &mut files);
    }
    // FNV-1a over names, modes and contents: the folder name of a written copy (not a security
    // check: the copy is compared byte for byte with the built-in one before every use)
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut feed = |b: &[u8]| {
        for &x in b {
            h ^= u64::from(x);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    };
    let mut code = String::from("pub static FILES: &[(&str, &[u8], bool)] = &[\n");
    for (rel, path) in &files {
        let exec = executable(path);
        feed(rel.as_bytes());
        feed(&[u8::from(exec)]);
        feed(&std::fs::read(path).expect("a script"));
        writeln!(
            code,
            "    ({rel:?}, include_bytes!({:?}), {exec}),",
            path.display().to_string()
        )
        .unwrap();
    }
    code.push_str("];\n");
    writeln!(code, "pub const ID: &str = \"{h:016x}\";").unwrap();
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("cargo sets it")).join("scripts.rs");
    std::fs::write(out, code).expect("OUT_DIR is writable");
}
