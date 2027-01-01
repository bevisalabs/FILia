//! Guards for third-party advisories that have no fixed release yet and that
//! we dismissed because our code does not reach the vulnerable function. If one
//! of these tests fails, the dismissal no longer holds: read the report named
//! below before going on.
//!
//! * GHSA-rr9w-vmjp-9cg9 / CVE-2026-137940 (Pillow <= 13.0.0): ImageMath integer
//!   divide/modulo with INT32_MIN / -1 raises SIGFPE. Pillow runs only in the
//!   sandbox VM (vm/wm-requirements.txt, used by vm/wm-detect), which never
//!   calls ImageMath. Report: bugs/third-party/2027-01-01-pillow-imagemath-sigfpe.md
//!   in the FILia workspace.

use std::path::Path;

const PILLOW_IMAGEMATH: &[&str] = &["ImageMath", "lambda_eval", "unsafe_eval"];

fn scan(dir: &Path, needles: &[&str], hits: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        // skip build output and this file, which names the functions
        if name == "target" || name == ".git" || name == "node_modules" || name == "advisories.rs" {
            continue;
        }
        if path.is_dir() {
            scan(&path, needles, hits);
        } else if let Ok(text) = std::fs::read_to_string(&path) {
            for needle in needles {
                if text.contains(needle) {
                    hits.push(format!("{}: {needle}", path.display()));
                }
            }
        }
    }
}

#[test]
fn sandbox_code_does_not_use_pillow_imagemath() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut hits = Vec::new();
    scan(root, PILLOW_IMAGEMATH, &mut hits);
    assert!(
        hits.is_empty(),
        "Pillow ImageMath is used; GHSA-rr9w-vmjp-9cg9 (SIGFPE on INT32_MIN / -1) \
         becomes reachable, so the dismissed Dependabot alert must be re-opened:\n{}",
        hits.join("\n")
    );
}
