//! The command set of 26 Dec 2026: `index` (checksums), `scan` (what the setup selects, one
//! file as a table), `dev`, and the old names as hidden aliases that print the new command and
//! then do what they did. Bundles are tested in tests/models.rs (and tests/bundle_vm.rs).

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn filia() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_filia"));
    c.env("FILIA_SANDBOX_ENGINE", "filia-test-no-engine");
    // no installed models or rule sets of this machine
    c.env(
        "FILIA_MODELS",
        std::env::temp_dir().join("filia-test-no-models"),
    );
    c
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn read_json(p: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

/// A DjVu file named .jpg with a shell command in its metadata: FM-001 (high).
const DJVU_JPG: &[u8] = b"AT&TFORM\0\0\x01\0DJVUINFO\0\0\0\x0a(metadata \"\\c${system('id')};\")";

/// A tree with two duplicate files and one file with a high finding.
fn tree() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join("a")).unwrap();
    std::fs::create_dir_all(d.path().join("b")).unwrap();
    std::fs::write(d.path().join("a/same.txt"), b"the same bytes").unwrap();
    std::fs::write(d.path().join("b/same.txt"), b"the same bytes").unwrap();
    std::fs::write(d.path().join("a/invoice.jpg"), DJVU_JPG).unwrap();
    d
}

fn out_file(dir: &tempfile::TempDir, name: &str) -> PathBuf {
    dir.path().join(name)
}

#[test]
fn index_writes_the_checksums_only_whatever_the_setup_analyses() {
    let t = tree();
    let work = tempfile::tempdir().unwrap();
    // a setup that analyses everything, with the sandbox: index ignores both
    std::fs::write(
        work.path().join("filia.toml"),
        "version = 1\n[inspect]\nenabled = true\nscope = \"all\"\n[sandbox]\nenabled = true\nselect = \"all\"\n",
    )
    .unwrap();
    let out = out_file(&work, "index.json");
    let o = filia()
        .current_dir(work.path())
        .arg("index")
        .arg(t.path())
        .arg("-o")
        .arg(&out)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    let r = read_json(&out);
    assert!(r.get("inspection").is_none(), "no analysis");
    assert!(r.get("sandbox").is_none(), "no sandbox");
    assert_eq!(r["stats"]["full_groups"], 1, "the duplicates are found");
    assert_eq!(r["groups"][0]["full_digest"].as_str().unwrap().len(), 32);
    // recorded, so a rescan of it repeats an index
    let toml = r["config"]["toml"].as_str().unwrap();
    assert!(toml.contains("[inspect]\nenabled = false"), "{toml}");
    assert!(toml.contains("[sandbox]\nenabled = false"), "{toml}");
    assert!(!stderr(&o).contains("Inspected"), "{}", stderr(&o));
    // --rescan works on an index too
    let db = out_file(&work, "index.filia");
    for _ in 0..2 {
        let o = filia()
            .current_dir(work.path())
            .args(["index", "--rescan", "-q", "-o"])
            .arg(&db)
            .arg(t.path())
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", stderr(&o));
    }
}

#[test]
fn scan_without_a_setup_runs_the_static_profile_and_writes_the_index() {
    let t = tree();
    let work = tempfile::tempdir().unwrap();
    let out = out_file(&work, "r.json");
    let o = filia()
        .current_dir(work.path())
        .args(["scan", "--no-config", "-o"])
        .arg(&out)
        .arg(t.path())
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    let err = stderr(&o);
    assert!(err.contains("Inspected ") && err.contains("HIGH"), "{err}");
    let r = read_json(&out);
    // one result: duplicates (the index) and findings
    assert_eq!(r["stats"]["full_groups"], 1);
    assert!(
        r["inspection"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule"] == "FM-001"),
        "{}",
        r["inspection"]
    );
    assert!(
        r.get("sandbox").is_none(),
        "the static profile has no sandbox"
    );

    // --fail-on: the result is written, the exit status is 1
    let o = filia()
        .current_dir(work.path())
        .args([
            "scan",
            "--no-config",
            "--force",
            "-q",
            "--fail-on",
            "high",
            "-o",
        ])
        .arg(&out)
        .arg(t.path())
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    assert!(read_json(&out)["inspection"].is_object());

    // --json with -o FILE on a tree: said, nothing scanned
    let o = filia()
        .current_dir(work.path())
        .args(["scan", "--no-config", "-q", "--json", "-o", "x.json"])
        .arg(t.path())
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(stderr(&o).contains("-o FILE.json"), "{}", stderr(&o));
    // --json: the result on standard output
    let o = filia()
        .current_dir(work.path())
        .args(["scan", "--no-config", "-q", "--json"])
        .arg(t.path())
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    let r: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(r["inspection"].is_object());

    // --min-severity: the summary lists only those
    let o = filia()
        .current_dir(work.path())
        .args([
            "scan",
            "--no-config",
            "--force",
            "--min-severity",
            "high",
            "-o",
        ])
        .arg(&out)
        .arg(t.path())
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stderr(&o).contains("HIGH "), "{}", stderr(&o));
    assert!(!stderr(&o).contains("  MEDIUM "), "{}", stderr(&o));

    // a setup with inspect.enabled = false ("duplicates") still works: index only
    let o = filia()
        .current_dir(work.path())
        .args([
            "scan",
            "--no-config",
            "--force",
            "-q",
            "--set",
            "inspect.enabled=false",
            "-o",
        ])
        .arg(&out)
        .arg(t.path())
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(read_json(&out).get("inspection").is_none());
}

#[test]
fn scan_of_one_file_prints_the_engine_table() {
    let t = tree();
    let file = t.path().join("a/invoice.jpg");
    let o = filia()
        .args(["scan", "--no-config"])
        .arg(&file)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    let out = stdout(&o);
    assert!(out.contains("invoice.jpg"), "{out}");
    assert!(out.contains("Name checks"), "{out}");
    assert!(out.contains("Content type and structure"), "{out}");
    // the static profile has no sandbox: shown as off, not tried
    assert!(!stderr(&o).contains("is deprecated"), "{}", stderr(&o));
    // no result file unless asked for
    assert!(!t.path().join("filia-report.filia").exists());

    let kept = t.path().join("one.filia");
    let o = filia()
        .args(["scan", "--no-config", "--json", "-o"])
        .arg(&kept)
        .arg(&file)
        .output()
        .unwrap();
    assert!(kept.is_file(), "{}", stderr(&o));
    assert!(o.status.success(), "{}", stderr(&o));
    let r: Value = serde_json::from_slice(&o.stdout).unwrap();
    let c = &r["check"];
    assert_eq!(c["verdict"], "high");
    let sandbox = c["engines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["key"] == "sandbox")
        .unwrap();
    assert_eq!(sandbox["state"], "off", "{sandbox}");

    // --fail-on
    let o = filia()
        .args(["scan", "--no-config", "--fail-on", "medium"])
        .arg(&file)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));

    // the setup asks for the sandbox, which cannot run here: the table, then status 1
    let o = filia()
        .args(["scan", "--no-config", "--set", "sandbox.enabled=true"])
        .arg(&file)
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(stdout(&o).contains("Name checks"), "{}", stdout(&o));
    assert!(
        stderr(&o).contains("the sandbox (phase 5) is on in the setup but could not run"),
        "{}",
        stderr(&o)
    );
}

#[test]
fn the_help_shows_the_three_jobs_and_hides_the_old_names() {
    let o = filia().arg("--help").output().unwrap();
    let out = stdout(&o);
    for c in [
        "index", "scan", "bundle", "config", "serve", "export", "rules",
    ] {
        assert!(out.contains(&format!("\n  {c} ")), "{c}: {out}");
    }
    for c in [
        "inspect", "check", "models", "sandbox", "bench", "features", "dev",
    ] {
        assert!(!out.contains(&format!("\n  {c} ")), "{c}: {out}");
    }
    let o = filia().output().unwrap();
    let out = stdout(&o);
    assert!(
        out.contains("filia index") && out.contains("filia bundle"),
        "{out}"
    );
}

#[test]
fn old_names_print_the_new_command_and_do_what_they_did() {
    let t = tree();
    let file = t.path().join("a/invoice.jpg");
    let hint = |o: &Output, old: &str, new: &str| {
        let err = stderr(o);
        assert!(
            err.contains(&format!("`filia {old}` is deprecated"))
                && err.contains(&format!("use `filia {new}"))
                && err.contains("0.3.0"),
            "{old}: {err}"
        );
    };
    // inspect: the old per-file listing
    let o = filia()
        .args(["inspect", "--no-config"])
        .arg(t.path())
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    hint(&o, "inspect", "scan");
    assert!(stdout(&o).contains("FM-001"), "{}", stdout(&o));
    // check: the engine table, the sandbox tried (here: not available)
    let o = filia()
        .args(["check", "--no-config", "--json"])
        .arg(&file)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    hint(&o, "check FILE", "scan FILE");
    let r: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(r["check"]["verdict"], "high");
    // features and bench: dev
    let o = filia()
        .args(["features", "--no-config"])
        .arg(&file)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    hint(&o, "features", "dev features");
    let line: Value = serde_json::from_str(stdout(&o).lines().last().unwrap()).unwrap();
    assert!(line["path"].as_str().unwrap().ends_with("invoice.jpg"));
    let o = filia()
        .args(["dev", "features", "--no-config"])
        .arg(&file)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(!stderr(&o).contains("deprecated"), "{}", stderr(&o));
    let o = filia()
        .args(["bench", "--no-config", "--rounds", "1"])
        .arg(&file)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    hint(&o, "bench", "dev bench");
    // models list: bundle list
    let o = filia().args(["models", "list"]).output().unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    hint(&o, "models list", "bundle list");
    let o = filia().args(["bundle", "list"]).output().unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stdout(&o).contains("Model folder"), "{}", stdout(&o));
    // sandbox: bundle (Linux; elsewhere the sandbox commands say Linux only)
    if cfg!(target_os = "linux") {
        let o = filia()
            .args(["sandbox", "check", "--no-config"])
            .output()
            .unwrap();
        hint(&o, "sandbox check", "bundle check");
        let o = filia()
            .args(["sandbox", "open", "--no-config"])
            .arg(&file)
            .output()
            .unwrap();
        hint(&o, "sandbox open", "scan FILE");
    }
}

#[test]
fn config_check_names_settings_that_now_mean_something_else() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(
        d.path().join("filia.toml"),
        "version = 1\n[scan]\npaths = []\n",
    )
    .unwrap();
    let o = filia()
        .current_dir(d.path())
        .args(["config", "check"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    let out = stdout(&o);
    assert!(out.contains("warning: inspect.enabled is not set"), "{out}");
    // the profile's old name still works and writes the static profile
    let o = filia()
        .current_dir(d.path())
        .args(["config", "init", "--preset", "inspect", "-o", "-"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stdout(&o).contains("(profile static)"), "{}", stdout(&o));
    let o = filia()
        .current_dir(d.path())
        .args(["config", "init", "--preset", "static", "-o", "s.toml"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    let o = filia()
        .current_dir(d.path())
        .args(["config", "check", "s.toml"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(!stdout(&o).contains("warning"), "{}", stdout(&o));
}

#[test]
fn bundle_check_reports_what_the_setup_needs() {
    let d = tempfile::tempdir().unwrap();
    // the static profile without YARA rule sets in the manifest: ready
    let o = filia()
        .current_dir(d.path())
        .args(["bundle", "check", "--no-config"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
    assert!(
        stdout(&o).contains("Sandbox:  off in the setup"),
        "{}",
        stdout(&o)
    );
    // a model the setup names, not installed: not ready
    let o = filia()
        .current_dir(d.path())
        .args([
            "bundle",
            "check",
            "--no-config",
            "--set",
            "bundle.models=[\"trustmark-decoder-q\"]",
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1), "{}{}", stdout(&o), stderr(&o));
    assert!(stdout(&o).contains("trustmark-decoder-q"), "{}", stdout(&o));
    assert!(stdout(&o).contains("not installed"), "{}", stdout(&o));
    // prepare: nothing selected is an error; --dry-run lists the plan
    let o = filia()
        .current_dir(d.path())
        .args([
            "bundle",
            "prepare",
            "--no-config",
            "--set",
            "inspect.enabled=false",
        ])
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("selects nothing to install"),
        "{}",
        stderr(&o)
    );
    let o = filia()
        .current_dir(d.path())
        .args([
            "bundle",
            "prepare",
            "--no-config",
            "--dry-run",
            "--set",
            "sandbox.enabled=true",
            "--set",
            "sandbox.engine=vm",
            "--set",
            "sandbox.guests=[\"android\"]",
            "--set",
            "sandbox.watermark=onnx",
        ])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    let out = stdout(&o);
    assert!(out.contains("sub-bundles linux, android"), "{out}");
    assert!(
        out.contains("trustmark-decoder-q") && out.contains("(sandbox.watermark)"),
        "{out}"
    );
}

/// `scan --json-lines` prints exactly what the deprecated `inspect --json` printed, byte for
/// byte: paths as given (relative stays relative), one file or folders, in argument order.
#[test]
fn scan_json_lines_are_the_lines_of_inspect_json() {
    let t = tree();
    let root = t.path();
    std::fs::create_dir_all(root.join("a/deep")).unwrap();
    std::fs::write(root.join("a/deep/x.jpg"), b"GIF89a").unwrap();
    std::fs::write(root.join("b/s.txt"), b"hi").unwrap();
    std::fs::write(root.join("b/y.png"), b"GIF89a").unwrap();
    let abs_a = root.join("a").to_string_lossy().into_owned();
    let abs_jpg = root.join("a/invoice.jpg").to_string_lossy().into_owned();
    let cases: Vec<Vec<String>> = vec![
        vec!["a".into()],
        vec!["a/".into()],
        vec!["./b".into()],
        vec!["b".into(), "a".into()],
        vec![".".into()],
        vec!["a/invoice.jpg".into()],
        vec!["a/deep/x.jpg".into()],
        vec![abs_a],
        vec![abs_jpg],
    ];
    for args in &cases {
        let run = |cmd: &[&str]| {
            let o = filia()
                .current_dir(root)
                .args(cmd)
                .args(args)
                .output()
                .unwrap();
            assert!(o.status.success(), "{cmd:?} {args:?}: {}", stderr(&o));
            o.stdout
        };
        let new = run(&["scan", "--no-config", "-q", "--json-lines"]);
        let old = run(&["inspect", "--no-config", "--json"]);
        assert!(!new.is_empty(), "{args:?}: no lines");
        assert_eq!(
            String::from_utf8_lossy(&new),
            String::from_utf8_lossy(&old),
            "{args:?}"
        );
        // the paths as given: relative arguments, relative lines
        if !Path::new(&args[0]).is_absolute() {
            for l in String::from_utf8_lossy(&new).lines() {
                let v: Value = serde_json::from_str(l).unwrap();
                assert!(!Path::new(v["path"].as_str().unwrap()).is_absolute(), "{l}");
            }
        }
    }
    // no result file was written by any of them
    assert!(!root.join("filia-report.filia").exists());
}

#[test]
fn the_old_functions_have_new_homes() {
    let t = tree();
    let work = tempfile::tempdir().unwrap();
    // inspect --json lines: scan --json-lines, the same lines, no result file by default
    let o = filia()
        .current_dir(work.path())
        .args(["scan", "--no-config", "-q", "--json-lines"])
        .arg(t.path())
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(!work.path().join("filia-report.filia").exists());
    let o = filia()
        .args(["inspect", "--no-config", "--json"])
        .arg(t.path())
        .output()
        .unwrap();
    assert!(
        stderr(&o).contains("use `filia scan --json-lines"),
        "{}",
        stderr(&o)
    );
    // sandbox run --dry-run: scan --update RESULT --dry-run
    let db = work.path().join("r.filia");
    let o = filia()
        .args(["scan", "--no-config", "-q", "-o"])
        .arg(&db)
        .arg(t.path())
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    let o = filia()
        .args([
            "scan",
            "--no-config",
            "--dry-run",
            "--set",
            "sandbox.select=all",
            "--update",
        ])
        .arg(&db)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("Phase 5 would open 2 file(s)"),
        "{}",
        stderr(&o)
    );
    assert_eq!(stdout(&o).lines().count(), 2, "{}", stdout(&o));
    let o = filia()
        .args(["scan", "--no-config", "--dry-run"])
        .arg(t.path())
        .output()
        .unwrap();
    assert!(!o.status.success());
    // bundle baseline, dev sandbox-run, bundle clean --models exist
    for args in [
        &["bundle", "baseline", "--help"][..],
        &["dev", "sandbox-run", "--help"][..],
        &["bundle", "clean", "--help"][..],
    ] {
        let o = filia().args(args).output().unwrap();
        assert!(o.status.success(), "{args:?}: {}", stderr(&o));
    }
    let models = work.path().join("models");
    let o = filia()
        .args(["bundle", "clean", "--no-config", "--models", "--model-dir"])
        .arg(&models)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stdout(&o).contains("0 removed"), "{}", stdout(&o));
}
