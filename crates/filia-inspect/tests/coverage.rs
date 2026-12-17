//! Scope by content (`inspect.scope = "content"`, the default of the
//! configuration file) and coverage: a photo, PDF or archive is checked
//! completely whatever it is called, and every file says how far it was
//! looked at, so that "no findings" means something.
//!
//! Opening archives is a global switch: everything that depends on it runs
//! in one test, one step after the other.

use filia_core::{CoverageLevel, NoProgress, ScanOptions};
use filia_inspect::{Parallelism, Ruleset, Scope, containers, inspect_covered};
use filia_testkit::Tree;
use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;

/// A small but structurally complete JPEG (8x8 gray, Pillow, quality 50).
fn jpeg() -> Vec<u8> {
    let s: String = [
        "ffd8ffe000104a46494600010200000100010000",
        "ffdb004300100b0c0e0c0a100e0d0e1211101318281a181616183123251d283a333d3c3933383740485c4e4044574537",
        "38506d51575f626768673e4d71797064785c656763ffc0000b080008000801011100ffc4001f00000105010101010101",
        "00000000000000000102030405060708090a0bffc400b5100002010303020403050504040000017d0102030004110512",
        "2131410613516107227114328191a1082342b1c11552d1f02433627282090a161718191a25262728292a343536373839",
        "3a434445464748494a535455565758595a636465666768696a737475767778797a838485868788898a92939495969798",
        "999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9ea",
        "f1f2f3f4f5f6f7f8f9faffda0008010100003f002bffd9",
    ]
    .concat();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// A DjVu file with a command in its annotations (CVE-2021-22204), the
/// classic payload of a disguised photo.
const DJVU: &[u8] = b"AT&TFORM\0\0\x01\0DJVUINFO\0\0\0\x0a\0\x01\0\x01\x18\0\x2c\x01\x16\x01ANTa\0\0\0\x20(metadata \"\\c${system('id')};\")";

fn zip_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, data) in files {
        w.start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn ids(rules: &Ruleset, out: &filia_inspect::Outcome) -> BTreeSet<String> {
    out.hits
        .iter()
        .map(|h| rules.rules[h.rule].info.id.clone())
        .collect()
}

fn inspect(p: &Path, rules: &Ruleset) -> filia_inspect::Outcome {
    inspect_covered(p, rules, Scope::Content)
}

/// Inspects a scan report in the scope by content.
fn inspect_report(
    report: &mut filia_core::ScanReport,
    rules: &Ruleset,
    previous: Option<&filia_core::ScanReport>,
) {
    filia_inspect::inspect_report_scoped(
        report,
        rules,
        previous,
        &NoProgress,
        Parallelism::default(),
        Scope::Content,
    )
    .unwrap();
}

#[test]
fn misnamed_photos_and_archives_are_inspected_by_content() {
    let rules = Ruleset::bundled();
    let t = Tree::new();
    // a JPEG with a ZIP appended (a polyglot), named like a data file
    let mut polyglot = jpeg();
    polyglot.extend(zip_of(&[("scan.jpg", DJVU)]));
    let poly = t.write("notes.dat", &polyglot);
    // a ZIP named like something else
    let arch = t.write("holiday.bin", &zip_of(&[("scan.jpg", DJVU)]));

    // archives closed (the default): the content is checked, the archive
    // is reported, and the coverage says what was left out
    assert!(!containers::open());
    let o = inspect(&poly, &rules);
    assert!(ids(&rules, &o).contains("FM-012"), "{:?}", ids(&rules, &o));
    assert_eq!(o.coverage.level, CoverageLevel::Partial, "{:?}", o.coverage);
    assert_eq!(o.coverage.content.as_deref(), Some("jpeg"));
    assert!(o.coverage.stages.iter().any(|s| s == "walk"));
    assert!(
        o.coverage.reasons[0].starts_with("data after the end of the JPEG image: ")
            && o.coverage.reasons[0].contains("inspect.open_archives"),
        "{:?}",
        o.coverage.reasons
    );
    let o = inspect(&arch, &rules);
    assert_eq!(
        ids(&rules, &o),
        BTreeSet::from(["FM-060".into(), "FM-066".into()])
    );
    assert_eq!(o.coverage.level, CoverageLevel::Partial);
    assert_eq!(o.coverage.content.as_deref(), Some("zip"));
    // inspect.scope = "media" goes by the extension only: name only, and
    // the coverage says how to get the content checked
    for p in [&poly, &arch] {
        let o = inspect_covered(p, &rules, Scope::Media);
        assert_eq!(
            o.coverage.level,
            CoverageLevel::NameOnly,
            "{:?}",
            o.coverage
        );
        assert_eq!(o.coverage.content, None);
        assert!(
            o.coverage.reasons[0].contains("inspect.scope = \"content\""),
            "{:?}",
            o.coverage.reasons
        );
    }

    // archives opened: the payload inside is found, and the files count as
    // fully inspected because the archives were opened (`unpack:opened`)
    containers::set_open(true);
    let o = inspect(&poly, &rules);
    assert!(ids(&rules, &o).contains("FM-001"), "{:?}", ids(&rules, &o));
    assert_eq!(o.coverage.level, CoverageLevel::Full, "{:?}", o.coverage);
    // the appended ZIP and the file inside it
    assert_eq!(o.coverage.inside, 2);
    let o = inspect(&arch, &rules);
    assert!(ids(&rules, &o).contains("FM-001"), "{:?}", ids(&rules, &o));
    assert_eq!(o.coverage.level, CoverageLevel::Full, "{:?}", o.coverage);
    assert_eq!(o.coverage.inside, 1);
    // an opened archive without findings is a clean archive, not an unread one
    let clean = t.write("photos.zip", &zip_of(&[("a.jpg", &jpeg())]));
    let o = inspect(&clean, &rules);
    assert!(
        o.hits
            .iter()
            .all(|h| rules.rules[h.rule].info.severity <= filia_core::Severity::Low),
        "{:?}",
        ids(&rules, &o)
    );
    assert_eq!(o.coverage.level, CoverageLevel::Full);
    // an archive with an encrypted member: opened, but not all of it checked
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    w.start_file(
        "secret.jpg",
        zip::write::SimpleFileOptions::default().with_aes_encryption(zip::AesMode::Aes256, "pw"),
    )
    .unwrap();
    w.write_all(DJVU).unwrap();
    let enc = t.write("locked.zip", &w.finish().unwrap().into_inner());
    let o = inspect(&enc, &rules);
    assert_eq!(o.coverage.level, CoverageLevel::Partial, "{:?}", o.coverage);
    assert!(
        o.coverage.reasons[0].contains("encrypted"),
        "{:?}",
        o.coverage
    );
    containers::set_open(false);

    // the same in a scan report: coverage per file, counts, JSON, reuse
    let t = Tree::new();
    t.write("a/notes.dat", &polyglot);
    t.write("a/holiday.bin", &zip_of(&[("scan.jpg", DJVU)]));
    t.write("a/photo.jpg", &jpeg());
    t.write("a/readme.txt", b"just text");
    t.write("a/empty.jpg", b"");
    t.age_all(std::time::Duration::from_secs(3600));
    let o = ScanOptions::default();
    let mut first = filia_core::scan(&[t.root().to_path_buf()], &o).unwrap();
    inspect_report(&mut first, &rules, None);
    let i = first.inspection.as_ref().unwrap();
    let level = |r: &filia_core::ScanReport, name: &str| {
        let i = r.inspection.as_ref().unwrap();
        let c = i
            .coverage
            .iter()
            .find(|c| r.files[c.file].path.ends_with(name))
            .unwrap_or_else(|| panic!("no coverage for {name}"));
        c.coverage.level
    };
    assert_eq!(i.coverage.len() as u64, i.inspected);
    assert_eq!(level(&first, "notes.dat"), CoverageLevel::Partial);
    assert_eq!(level(&first, "holiday.bin"), CoverageLevel::Partial);
    assert_eq!(level(&first, "photo.jpg"), CoverageLevel::Full);
    assert_eq!(level(&first, "empty.jpg"), CoverageLevel::Full);
    assert_eq!(level(&first, "readme.txt"), CoverageLevel::NameOnly);
    assert_eq!(
        (
            i.covered.full,
            i.covered.partial,
            i.covered.name_only,
            i.covered.none
        ),
        (2, 2, 1, 0)
    );
    assert_eq!(
        i.covered.line(),
        "2 files fully inspected, 2 partly, 1 by name only, 0 not inspected"
    );
    // the mis-named files got their content checked
    let rules_of = |name: &str| -> BTreeSet<&str> {
        i.findings
            .iter()
            .filter(|f| first.files[f.file].path.ends_with(name))
            .map(|f| f.rule.as_str())
            .collect()
    };
    assert!(rules_of("notes.dat").contains("FM-012"));
    assert!(rules_of("holiday.bin").contains("FM-066"));
    // in the JSON report
    let j = serde_json::to_value(&first).unwrap();
    let cov = &j["inspection"]["coverage"];
    let poly_json = cov
        .as_array()
        .unwrap()
        .iter()
        .find(|c| {
            first.files[c["file"].as_u64().unwrap() as usize]
                .path
                .ends_with("notes.dat")
        })
        .unwrap();
    assert_eq!(poly_json["level"], "partial");
    assert_eq!(poly_json["content"], "jpeg");
    assert_eq!(
        poly_json["stages"],
        serde_json::json!(["name", "identify", "walk", "rules"])
    );
    assert!(poly_json["reasons"][0].as_str().unwrap().contains("ZIP"));
    assert_eq!(
        j["inspection"]["covered"],
        serde_json::json!({"full": 2, "partial": 2, "name_only": 1, "none": 0})
    );

    // a rescan reuses the coverage of unchanged files with their findings
    let mut second = filia_core::rescan(&[t.root().to_path_buf()], &o, &first).unwrap();
    inspect_report(&mut second, &rules, Some(&first));
    let k = second.inspection.as_ref().unwrap();
    assert_eq!(k.reused, 5);
    assert_eq!(k.covered, i.covered);
    assert_eq!(level(&second, "notes.dat"), CoverageLevel::Partial);

    // ... nor by another scope: it reads other files
    let mut other = filia_core::rescan(&[t.root().to_path_buf()], &o, &first).unwrap();
    filia_inspect::inspect_report_scoped(
        &mut other,
        &rules,
        Some(&first),
        &NoProgress,
        Parallelism::default(),
        Scope::Media,
    )
    .unwrap();
    let k = other.inspection.as_ref().unwrap();
    assert_eq!(k.reused, 0);
    assert_eq!(level(&other, "notes.dat"), CoverageLevel::NameOnly);

    // ... and not after archives are opened: the settings differ
    containers::set_open(true);
    let mut third = filia_core::rescan(&[t.root().to_path_buf()], &o, &first).unwrap();
    inspect_report(&mut third, &rules, Some(&first));
    containers::set_open(false);
    let k = third.inspection.as_ref().unwrap();
    assert_eq!(k.reused, 0);
    assert_eq!(level(&third, "notes.dat"), CoverageLevel::Full);
    assert_eq!(level(&third, "holiday.bin"), CoverageLevel::Full);
}

#[test]
fn other_files_are_checked_by_name_and_say_so() {
    let rules = Ruleset::bundled();
    let t = Tree::new();
    let txt = t.write("notes.txt", b"$(rm -rf /) in a text file is not looked at");
    let o = inspect(&txt, &rules);
    assert!(o.hits.is_empty());
    assert_eq!(o.coverage.level, CoverageLevel::NameOnly);
    assert_eq!(o.coverage.stages, ["name", "identify", "rules"]);
    assert!(o.coverage.reasons[0].contains("only the name was checked"));
    // ... the name is still checked
    let named = t.write("x $(id).txt", b"text");
    assert!(!inspect(&named, &rules).hits.is_empty());
    // with inspect.scope = "all" every file is checked by content
    let o = inspect_covered(&txt, &rules, Scope::All);
    assert_eq!(o.coverage.level, CoverageLevel::Full);
    // an archive format FILia cannot open, named like anything: not silent
    let mut cab = b"MSCF\0\0\0\0".to_vec();
    cab.resize(200, 0);
    let cab = t.write("setup.dat", &cab);
    let o = inspect(&cab, &rules);
    assert_eq!(o.coverage.level, CoverageLevel::Partial, "{:?}", o.coverage);
    assert!(
        o.coverage.reasons[0].contains("cannot open"),
        "{:?}",
        o.coverage.reasons
    );
    // a file that cannot be read: its name is checked, nothing else
    let gone = t.path("gone $(id).jpg");
    let o = inspect(&gone, &rules);
    assert_eq!(o.coverage.level, CoverageLevel::None);
    assert!(o.coverage.reasons[0].contains("could not be read"));
    assert!(!o.hits.is_empty(), "the name is checked even so");
}

/// Deciding the scope by content reads the start of a file only: a huge
/// file that is not a photo, video, PDF or archive costs one small read.
#[test]
fn scope_by_content_reads_only_the_head() {
    let rules = Ruleset::bundled();
    let t = Tree::new();
    let p = t.write("huge.log", b"2026-01-01 started\n");
    // sparse on Unix: 64 GiB that take no space. NTFS reserves the space of
    // a file extended with set_len, so Windows gets 2 GiB; the time check
    // below is meant for the Unix case.
    let size: u64 = if cfg!(windows) { 2 << 30 } else { 64 << 30 };
    std::fs::OpenOptions::new()
        .write(true)
        .open(&p)
        .unwrap()
        .set_len(size)
        .unwrap();
    let start = std::time::Instant::now();
    let o = inspect(&p, &rules);
    assert_eq!(o.coverage.level, CoverageLevel::NameOnly);
    assert!(start.elapsed() < std::time::Duration::from_secs(5));
}
