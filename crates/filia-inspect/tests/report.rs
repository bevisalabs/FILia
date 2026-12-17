//! The add-on on a real scan: findings in the report, reuse on rescans.

use filia_core::{NoProgress, ScanOptions, Severity};
use filia_inspect::{Ruleset, inspect_report};
use filia_testkit::Tree;
use std::time::Duration;

const DJVU: &[u8] = b"AT&TFORM\0\0\x01\0DJVUINFO\0\0\0\x0a\0\x01\0\x01\x18\0\x2c\x01\x16\x01ANTa\0\0\0\x20(metadata \"\\c${system('id')};\")";

fn clean_jpeg(seed: u8) -> Vec<u8> {
    let mut v = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x02\x00\x00\x01\x00\x01\x00\x00\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00".to_vec();
    v.extend((0..5000u32).map(|i| ((i * 7 + u32::from(seed)) % 250) as u8));
    v.extend_from_slice(b"\xff\xd9");
    v
}

fn ids(r: &filia_core::ScanReport, t: &Tree) -> Vec<(String, String)> {
    let i = r.inspection.as_ref().unwrap();
    i.findings
        .iter()
        .map(|f| (t.rel(&r.files[f.file].path), f.rule.clone()))
        .collect()
}

#[test]
fn findings_are_stored_in_the_report_and_reused_on_rescans() {
    let t = Tree::new();
    t.write("Photos/a.jpg", &clean_jpeg(1));
    t.write("Photos/b.jpg", &clean_jpeg(2));
    t.write("Photos/invoice.jpg", DJVU);
    t.write(
        "Docs/readme.txt",
        b"$(rm -rf /) is not checked: only the name of other files is",
    );
    t.age_all(Duration::from_secs(3600));
    let rules = Ruleset::bundled();
    let o = ScanOptions::default();
    let mut first = filia_core::scan(&[t.root().to_path_buf()], &o).unwrap();
    inspect_report(&mut first, &rules, None, &NoProgress);
    let i = first.inspection.as_ref().unwrap();
    assert_eq!(
        i.inspected, 4,
        "photos and videos by content, other files by name"
    );
    // the rulesets, then the settings that change findings
    assert_eq!(i.rulesets[..rules.names.len()], rules.names[..]);
    assert_eq!(
        i.rulesets[rules.names.len()..],
        filia_inspect::settings_tags()[..]
    );
    assert_eq!(
        ids(&first, &t),
        [
            ("Photos/invoice.jpg".to_string(), "FM-001".to_string()),
            ("Photos/invoice.jpg".into(), "FM-041".into())
        ]
    );
    assert!(i.findings.iter().all(|f| f.severity == Severity::High));
    assert_eq!(
        i.rules.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
        ["FM-001", "FM-041"]
    );

    // a rescan: unchanged files keep their findings without being read again
    t.write(
        "Photos/new.gif",
        b"GIF89a\x01\0\x01\0\0\0\0\x2c\0\0\0\0\x01\0\x01\0\0\x02\x02\x4c\x01\0;<?php echo 1; ?>",
    );
    let mut second = filia_core::rescan(&[t.root().to_path_buf()], &o, &first).unwrap();
    inspect_report(&mut second, &rules, Some(&first), &NoProgress);
    let j = second.inspection.as_ref().unwrap();
    assert_eq!(j.inspected, 5);
    assert_eq!(j.reused, 4);
    let found = ids(&second, &t);
    assert!(
        found.contains(&("Photos/invoice.jpg".into(), "FM-001".into())),
        "{found:?}"
    );
    assert!(
        found.contains(&("Photos/new.gif".into(), "FM-042".into())),
        "{found:?}"
    );

    // other settings (a time limit): nothing is reused
    filia_inspect::source::set_time_limit(Some(Duration::from_secs(7)));
    let mut other = filia_core::rescan(&[t.root().to_path_buf()], &o, &second).unwrap();
    inspect_report(&mut other, &rules, Some(&second), &NoProgress);
    filia_inspect::source::set_time_limit(Some(filia_inspect::source::DEFAULT_TIME_LIMIT));
    assert_eq!(other.inspection.as_ref().unwrap().reused, 0);

    // other rules: nothing is reused
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("extra.toml"),
        "[ruleset]\nname = \"mine\"\nversion = \"1\"\n[[rule]]\nid = \"X-1\"\nseverity = \"low\"\ntitle = \"t\"\ndescription = \"d\"\nsignals = [\"mismatch\"]\n",
    )
    .unwrap();
    let more = Ruleset::load(&[dir.path().to_path_buf()]).unwrap();
    assert_eq!(more.names.len(), rules.names.len() + 1);
    let mut third = filia_core::rescan(&[t.root().to_path_buf()], &o, &second).unwrap();
    inspect_report(&mut third, &more, Some(&second), &NoProgress);
    assert_eq!(third.inspection.as_ref().unwrap().reused, 0);
}

#[test]
fn invalid_rule_files_are_reported_clearly() {
    let dir = tempfile::tempdir().unwrap();
    let load = |src: &str| {
        std::fs::write(dir.path().join("r.toml"), src).unwrap();
        Ruleset::load(&[dir.path().to_path_buf()])
            .unwrap_err()
            .to_string()
    };
    let head = "[ruleset]\nname = \"x\"\nversion = \"1\"\n[[rule]]\nid = \"R\"\ntitle = \"t\"\ndescription = \"d\"\n";
    assert!(
        load(&format!(
            "{head}severity = \"huge\"\nsignals=[\"bounds\"]\n"
        ))
        .contains("severity")
    );
    assert!(load(&format!("{head}severity = \"low\"\n")).contains("needs `signals` or `text`"));
    assert!(load(&format!("{head}severity = \"low\"\ntext = \"(unclosed\"\n")).contains("rule R"));
    assert!(
        load(&format!(
            "{head}severity = \"low\"\nsignals=[\"crc\"]\nregions=[\"pixels\"]\n"
        ))
        .contains("unknown region")
    );
    // an id of the bundled rules
    let dup = format!("{head}severity = \"low\"\nsignals=[\"crc\"]\n")
        .replace("id = \"R\"", "id = \"FM-001\"");
    assert!(load(&dup).contains("rule id FM-001 is also used by filia-media@"));
    // a ruleset without rules (a file named like the bundled set would replace it)
    assert!(
        load("[ruleset]\nname = \"filia-media\"\nversion = \"2026.12.1\"\n")
            .contains("has no rules")
    );
}
