//! Embeds the detection rules of the submodule `detect/` (the FILia-detect
//! repository): every ruleset folder under `detect/rulesets/` with all its
//! `*.toml` files. New rule files need no change here.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::{env, fs};

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("set by cargo"));
    let root = manifest.join("../../detect/rulesets");
    println!("cargo::rerun-if-changed={}", root.display());
    let sets = ruleset_dirs(&root);
    if sets.is_empty() {
        panic!(
            "FILia's detection rules are missing in {}.\n\
             They come from the git submodule `detect/`: run `git submodule update --init`.",
            root.display()
        );
    }
    let mut out = String::from(
        "/// The bundled rules: (\"<ruleset folder>/<file>\", contents), from `detect/rulesets/`.\n\
         pub const BUNDLED: &[(&str, &str)] = &[\n",
    );
    for dir in sets {
        let set = dir.file_name().unwrap().to_string_lossy().into_owned();
        let mut files: Vec<PathBuf> = fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_file() && p.extension().is_some_and(|x| x == "toml"))
            .collect();
        files.sort();
        for f in files {
            let name = f.file_name().unwrap().to_string_lossy();
            let abs = f.canonicalize().expect("listed file exists");
            writeln!(
                out,
                "    ({:?}, include_str!({:?})),",
                format!("{set}/{name}"),
                abs
            )
            .unwrap();
        }
    }
    out.push_str("];\n");
    let dest = PathBuf::from(env::var("OUT_DIR").expect("set by cargo")).join("bundled.rs");
    fs::write(dest, out).expect("OUT_DIR is writable");
}

/// The folders under `root` that hold a `ruleset.toml`, sorted.
fn ruleset_dirs(root: &Path) -> Vec<PathBuf> {
    let Ok(rd) = fs::read_dir(root) else {
        return Vec::new();
    };
    let mut v: Vec<PathBuf> = rd
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.join("ruleset.toml").is_file())
        .collect();
    v.sort();
    v
}
