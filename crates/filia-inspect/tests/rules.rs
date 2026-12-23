//! The bundled rules (submodule `detect/`) and loading rules from a checkout.

use filia_inspect::cases::run_cases;
use filia_inspect::rules::Ruleset;
use filia_inspect::vocab;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn detect() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../detect")
}

/// A copy of the rules repository to change in a test.
fn checkout(dir: &Path) -> PathBuf {
    fn copy(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for e in fs::read_dir(from).unwrap() {
            let p = e.unwrap().path();
            let name = p.file_name().unwrap();
            if name == ".git" {
                continue;
            }
            if p.is_dir() {
                copy(&p, &to.join(name));
            } else {
                fs::copy(&p, to.join(name)).unwrap();
            }
        }
    }
    let to = dir.join("filia-detect");
    copy(&detect(), &to);
    to
}

fn edit(p: &Path, from: &str, to: &str) {
    // git on Windows may check the rules out with CRLF line endings
    let s = fs::read_to_string(p).unwrap().replace("\r\n", "\n");
    assert!(s.contains(from), "{from:?} not in {}", p.display());
    fs::write(p, s.replacen(from, to, 1)).unwrap();
}

fn err(paths: &[PathBuf]) -> String {
    Ruleset::load(paths).unwrap_err().to_string()
}

#[test]
fn bundled_rules_pass_every_test_case() {
    let rules = Ruleset::bundled();
    assert!(rules.names.iter().any(|n| n.starts_with("filia-media@")));
    assert!(rules.rules.len() >= 24, "{}", rules.rules.len());
    let report = run_cases(&rules, &detect()).unwrap();
    assert!(report.ok(), "{:#?}", report.problems);
    assert!(report.run >= 51, "only {} cases ran", report.run);
    assert_eq!(report.run, report.passed);
}

#[test]
fn vocabulary_matches_the_rules_repository() {
    let src = fs::read_to_string(detect().join("schema/vocabulary.toml")).unwrap();
    let doc: toml::Table = toml::from_str(&src).unwrap();
    let ids = |kind: &str| -> BTreeSet<String> {
        doc[kind]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["id"].as_str().unwrap().to_string())
            .collect()
    };
    let ours = |v: &[&str]| -> BTreeSet<String> { v.iter().map(|s| s.to_string()).collect() };
    assert_eq!(ids("signal"), ours(vocab::SIGNALS), "signals");
    assert_eq!(ids("region"), ours(vocab::REGIONS), "regions");
    assert_eq!(ids("type"), ours(vocab::TYPES), "types");
}

#[test]
fn a_checkout_replaces_the_bundled_ruleset() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = checkout(tmp.path());
    let meta = repo.join("rulesets/media/ruleset.toml");
    let bundled = Ruleset::bundled();
    let version = bundled.names[0].split('@').nth(1).unwrap().to_string();
    edit(
        &meta,
        &format!("version = \"{version}\""),
        "version = \"2099.01.1\"",
    );
    edit(
        &repo.join("rulesets/media/filenames.toml"),
        "title = \"Shell characters in the file name\"",
        "title = \"Changed in the checkout\"",
    );
    // the repository, its rulesets/ folder and the ruleset folder all work
    for p in [
        repo.clone(),
        repo.join("rulesets"),
        repo.join("rulesets/media"),
    ] {
        let rules = Ruleset::load(&[p]).unwrap();
        assert!(rules.names.contains(&"filia-media@2099.01.1".to_string()));
        assert_eq!(rules.names.len(), bundled.names.len());
        assert_eq!(rules.rules.len(), bundled.rules.len());
        assert!(
            rules
                .notes
                .iter()
                .any(|n| n.contains("replaces the bundled filia-media@")),
            "{:?}",
            rules.notes
        );
        let r = rules.rules.iter().find(|r| r.info.id == "FM-050").unwrap();
        assert_eq!(r.info.title, "Changed in the checkout");
    }
    // the same ruleset twice
    assert!(err(&[repo.clone(), repo.join("rulesets/media")]).contains("loaded twice"));
}

#[test]
fn single_file_rulesets_load_next_to_the_bundled_ones() {
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("mine.toml");
    fs::write(
        &f,
        r#"
[ruleset]
name = "my-rules"
version = "1"

[[rule]]
id = "MY-001"
severity = "low"
title = "Holiday photos"
description = "Names with holiday"
text = '(?i)holiday'
regions = ["name"]
"#,
    )
    .unwrap();
    for p in [f.clone(), tmp.path().to_path_buf()] {
        let rules = Ruleset::load(&[p]).unwrap();
        assert_eq!(rules.names.len(), Ruleset::bundled().names.len() + 1);
        assert!(rules.notes.is_empty());
        assert!(rules.rules.iter().any(|r| r.info.id == "MY-001"));
    }
}

#[test]
fn mistakes_in_a_checkout_are_reported_clearly() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = checkout(tmp.path());
    let media = repo.join("rulesets/media");
    let case = |file: &str, from: &str, to: &str, expect: &str| {
        let p = media.join(file);
        let before = fs::read_to_string(&p).unwrap();
        edit(&p, from, to);
        let e = err(std::slice::from_ref(&repo));
        assert!(e.contains(expect), "{file}: {e}");
        fs::write(&p, before).unwrap();
    };
    case(
        "ruleset.toml",
        "min_filia = \"0.2.0\"",
        "min_filia = \"99.0.0\"",
        "needs FILia 99.0.0 or newer",
    );
    case(
        "structure.toml",
        "signals = [\"crc\"]",
        "signals = [\"crcc\"]",
        "unknown signal \"crcc\"",
    );
    case(
        "structure.toml",
        "signals = [\"crc\"]",
        "signals = [\"crc\"]\ntypes = [\"jpg\"]",
        "unknown type \"jpg\"",
    );
    case(
        "embedded.toml",
        "id = \"FM-031\"",
        "id = \"FM-041\"",
        "outside the category range FM-030..FM-039",
    );
    case(
        "embedded.toml",
        "id = \"FM-031\"",
        "id = \"XX-031\"",
        "must start with FM-",
    );
    case(
        "code.toml",
        "id = \"code\"",
        "id = \"kode\"",
        "must be the file name",
    );
    case(
        "code.toml",
        "id = \"FM-044\"",
        "id = \"FM-043\"",
        "used twice",
    );
    case(
        "ruleset.toml",
        "[ruleset]",
        "[[rule]]\nid = \"FM-099\"\nseverity = \"low\"\ntitle = \"t\"\ndescription = \"d\"\nsignals = [\"crc\"]\n\n[ruleset]",
        "rules belong in the category files",
    );
}

#[test]
fn failing_and_missing_test_cases_are_reported() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = checkout(tmp.path());
    let rules = Ruleset::load(std::slice::from_ref(&repo)).unwrap();
    edit(
        &repo.join("tests/media/code.toml"),
        "text = \"fresh -cut flowers; curly hair | shiny\"",
        "text = \"bash -c ls\"",
    );
    // remove every case of FM-024
    edit(
        &repo.join("tests/media/structure.toml"),
        "rule = \"FM-024\"\nfires = true\nsignals = [\"limit\"]",
        "rule = \"FM-023\"\nfires = true\nsignals = [\"truncated\"]",
    );
    let r = run_cases(&rules, &repo).unwrap();
    assert!(!r.ok());
    let all = r.problems.join("\n");
    assert!(
        all.contains("(FM-040): expected the rule to stay silent, it fired"),
        "{all}"
    );
    assert!(all.contains("FM-024: no test case where it fires"), "{all}");
}
