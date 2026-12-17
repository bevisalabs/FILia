//! No size limit, but time is guarded: a decompression bomb is reported and
//! still unpacked, and a check that runs past the time limit says so.
//! (Own test binary: the time limit is a process-wide setting.)

use filia_inspect::{Ruleset, inspect_path, source};
use std::io::Write;
use std::time::Duration;

/// gzip members of 1 MiB of zeros each, `n` times: unpacks to `n` MiB.
fn zeros_gz(n: usize) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    e.write_all(&vec![0u8; 1 << 20]).unwrap();
    e.finish().unwrap().repeat(n)
}

fn rule_ids(name: &str, bytes: &[u8]) -> Vec<(String, String)> {
    filia_inspect::containers::set_open(true);
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join(name);
    std::fs::write(&p, bytes).unwrap();
    let rules = Ruleset::bundled();
    let (_, hits) = inspect_path(&p, &rules).unwrap();
    hits.into_iter()
        .map(|h| (rules.rules[h.rule].info.id.clone(), h.detail))
        .collect()
}

/// A PDF whose object stream unpacks to 300 MiB of zeros from about 300 KiB:
/// the parser would unpack it whole in memory, so it must not run.
#[test]
fn a_pdf_stream_bomb_is_reported_and_not_parsed() {
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    let zeros = vec![0u8; 1 << 20];
    for _ in 0..300 {
        e.write_all(&zeros).unwrap();
    }
    let z = e.finish().unwrap();
    let mut v = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /OpenAction << /S /JavaScript /JS (x) >> >>\nendobj\n".to_vec();
    v.extend_from_slice(
        format!(
            "2 0 obj\n<< /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /Length {} >>\nstream\n",
            z.len()
        )
        .as_bytes(),
    );
    v.extend_from_slice(&z);
    v.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
    let f = rule_ids("bomb.pdf", &v);
    let ids: Vec<&str> = f.iter().map(|(i, _)| i.as_str()).collect();
    for want in ["FM-062", "FM-066", "FM-070"] {
        assert!(ids.contains(&want), "{want} missing in {f:?}");
    }
}

#[test]
fn bombs_and_time_limits() {
    // 300 MiB from about 300 KiB: reported, and unpacked through a temporary file
    let f = rule_ids("disk.img.gz", &zeros_gz(300));
    let bomb = f
        .iter()
        .find(|(i, _)| i == "FM-062")
        .unwrap_or_else(|| panic!("{f:?}"));
    assert!(bomb.1.contains("314572800 bytes"), "{}", bomb.1);
    assert!(!f.iter().any(|(i, _)| i == "FM-024"), "{f:?}");

    // the same with a time limit far too short: stopped, and said so
    source::set_time_limit(Some(Duration::from_millis(1)));
    let f = rule_ids("disk.img.gz", &zeros_gz(300));
    source::set_time_limit(Some(source::DEFAULT_TIME_LIMIT));
    let stop = f
        .iter()
        .find(|(i, _)| i == "FM-024")
        .unwrap_or_else(|| panic!("{f:?}"));
    assert!(stop.1.contains("time limit"), "{}", stop.1);

    // temporary disk space: 300 MiB unpacked, 64 MiB allowed
    source::set_temp_limit(Some(64 << 20));
    let f = rule_ids("disk.img.gz", &zeros_gz(300));
    source::set_temp_limit(Some(source::DEFAULT_TEMP_LIMIT));
    let stop = f
        .iter()
        .find(|(i, _)| i == "FM-024")
        .unwrap_or_else(|| panic!("{f:?}"));
    assert!(stop.1.contains("temporary files"), "{}", stop.1);
}
