//! End-to-end tests: run the real `filia` binary on generated data and check
//! the JSON report it writes.

use filia_testkit::{KIB, Rng, Tree, content, generate_library};
use serde_json::Value;
use std::path::Path;
use std::process::{Command, Output};

fn filia() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_filia"));
    // no container engine for phase 5, whatever this machine has: the
    // sandbox itself is tested in filia-sandbox (tests/engine.rs)
    c.env("FILIA_SANDBOX_ENGINE", "filia-test-no-engine");
    c
}

fn scan_to(root: &Path, out: &Path, extra: &[&str]) -> Output {
    filia()
        .arg("scan")
        .arg(root)
        .arg("-o")
        .arg(out)
        .args(extra)
        .output()
        .expect("run filia")
}

fn read_report(p: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(p).expect("report exists")).expect("valid JSON")
}

#[test]
fn scan_writes_a_complete_report() {
    let lib = generate_library(3, 1);
    let out_dir = tempfile::tempdir().unwrap();
    let out = out_dir.path().join("report.json");

    let o = scan_to(lib.tree.root(), &out, &[]);
    assert!(
        o.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(stderr.contains("Full duplicates"), "{stderr}");
    assert!(stderr.contains("Report written to"), "{stderr}");

    let r = read_report(&out);
    assert_eq!(r["schema_version"], 2);
    assert_eq!(r["hasher"], "md5");
    assert_eq!(r["prefix_size"], 51200);
    for key in [
        "files",
        "folders",
        "groups",
        "folder_pairs",
        "empty_files",
        "errors",
    ] {
        assert!(r[key].is_array(), "{key} missing");
    }
    let stats = &r["stats"];
    assert!(stats["full_groups"].as_u64().unwrap() >= 4);
    assert!(stats["partial_groups"].as_u64().unwrap() >= 3);
    assert!(stats["folder_pairs"].as_u64().unwrap() >= 4);
    assert_eq!(stats["errors"], 0);

    // the report agrees with the brute-force oracle on the set of duplicate files
    let oracle = filia_testkit::oracle(lib.tree.root(), filia_testkit::PREFIX);
    let full: std::collections::BTreeSet<String> = r["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["full_dup"] == true)
        .map(|f| f["path"].as_str().unwrap().to_string())
        .collect();
    let want: std::collections::BTreeSet<String> = oracle
        .full_dup
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    assert_eq!(full, want);

    // every folder pair carries a readable suggestion pointing to one of its folders
    for p in r["folder_pairs"].as_array().unwrap() {
        assert!(!p["reason"].as_str().unwrap().is_empty());
        assert!(p["keep_folder"] == p["a"] || p["keep_folder"] == p["b"]);
    }
}

#[test]
fn digests_in_report_are_md5_hex() {
    let t = Tree::new();
    t.write("a/hello.txt", b"abc");
    t.write("b/hello.txt", b"abc");
    let out_dir = tempfile::tempdir().unwrap();
    let out = out_dir.path().join("report.json");
    let o = scan_to(t.root(), &out, &["-q"]);
    assert!(o.status.success());
    let r = read_report(&out);
    // RFC 1321: md5("abc")
    assert_eq!(
        r["groups"][0]["full_digest"],
        "900150983cd24fb0d6963f7d28e17f72"
    );
    assert_eq!(r["groups"][0]["kind"], "full");
}

#[test]
fn stdout_output_and_options() {
    let t = Tree::new();
    let mut rng = Rng::new(1);
    t.write("a/movie.mp4", &content::mp4(&mut rng, 300 * KIB));
    t.truncated_copy("a/movie.mp4", "b/movie.mp4", 100 * KIB);
    t.write("a/tiny.txt", b"x");
    t.write("b/tiny.txt", b"x");

    let o = filia()
        .arg("scan")
        .arg(t.root())
        .args(["-o", "-", "--quiet"])
        .output()
        .unwrap();
    assert!(o.status.success());
    assert!(o.stderr.is_empty(), "--quiet prints nothing");
    let r: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(r["stats"]["partial_groups"], 1);
    assert_eq!(r["stats"]["truncated_files"], 1);
    assert_eq!(r["stats"]["full_groups"], 1);
    let variants = &r["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["kind"] == "partial")
        .unwrap()["variants"];
    assert_eq!(
        variants[0]["prefix_of"][0], 1,
        "the shorter variant is a beginning of the longer"
    );

    let o = filia()
        .arg("scan")
        .arg(t.root())
        .args([
            "-o",
            "-",
            "-q",
            "--set",
            "scan.min_size=1KiB",
            "--set",
            "performance.threads=2",
        ])
        .output()
        .unwrap();
    assert!(o.status.success());
    let r: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(r["stats"]["files"], 2);
    assert_eq!(r["stats"]["partial_groups"], 1);
    assert_eq!(r["stats"]["full_groups"], 0);
}

#[test]
fn existing_report_is_not_overwritten_without_force() {
    let t = Tree::new();
    t.write("a.txt", b"data");
    let out = t.write("report.json", b"keep me");
    let o = scan_to(t.root(), &out, &[]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("--force"));
    assert_eq!(std::fs::read(&out).unwrap(), b"keep me");

    let o = scan_to(t.root(), &out, &["--force", "-q"]);
    assert!(o.status.success());
    assert_eq!(read_report(&out)["schema_version"], 2);
}

#[test]
fn invalid_input_fails_cleanly() {
    let t = Tree::new();
    let o = scan_to(&t.path("missing"), &t.path("r.json"), &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("does not exist"), "{}", stderr(&o));
    assert!(!t.path("r.json").exists(), "no report on failure");

    let o = scan_to(
        t.root(),
        &t.path("r.json"),
        &["--set", "scan.prefix_size=lots"],
    );
    assert!(!o.status.success());
    assert!(stderr(&o).contains("scan.prefix_size"), "{}", stderr(&o));
    let o = scan_to(
        t.root(),
        &t.path("r.json"),
        &["--set", "scan.prefix_size=0"],
    );
    assert!(!o.status.success());
    // the old flags are gone
    let o = scan_to(t.root(), &t.path("r.json"), &["--min-size", "1"]);
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn filia_result_file_exports_to_identical_json_and_to_html() {
    let lib = generate_library(8, 1);
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("r.filia");
    let json_direct = dir.path().join("direct.json");
    assert!(scan_to(lib.tree.root(), &db, &["-q"]).status.success());
    assert!(
        scan_to(lib.tree.root(), &json_direct, &["-q"])
            .status
            .success()
    );

    let json_export = dir.path().join("exported.json");
    let html = dir.path().join("report.html");
    let o = filia()
        .arg("export")
        .arg(&db)
        .arg("--json")
        .arg(&json_export)
        .arg("--html")
        .arg(&html)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    // two separate scans: only their times and output files differ
    let without_start = |mut v: serde_json::Value| {
        v["started_ns"] = serde_json::Value::Null;
        v["finished_ns"] = serde_json::Value::Null;
        assert_eq!(v["config"]["sha256"].as_str().map(str::len), Some(64));
        v["config"]["toml"] = serde_json::Value::Null;
        v
    };
    assert_eq!(
        without_start(read_report(&json_export)),
        without_start(read_report(&json_direct)),
        "JSON via SQLite equals direct JSON"
    );
    let page = std::fs::read_to_string(&html).unwrap();
    assert!(page.contains("id=\"filia-data\""));
    assert!(page.contains("connect-src 'none'"));

    // no overwrite without --force; exporting a JSON report is refused clearly
    let o = filia()
        .arg("export")
        .arg(&db)
        .arg("--html")
        .arg(&html)
        .output()
        .unwrap();
    assert!(!o.status.success());
    let o = filia()
        .arg("export")
        .arg(&json_direct)
        .arg("--html")
        .arg(dir.path().join("x.html"))
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("JSON report"));
    // a format is required
    assert!(
        !filia()
            .arg("export")
            .arg(&db)
            .output()
            .unwrap()
            .status
            .success()
    );
}

#[test]
fn serve_prints_a_login_url_and_answers_requests() {
    use std::io::{BufRead, BufReader, Read, Write};
    let lib = generate_library(9, 1);
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("r.filia");
    assert!(scan_to(lib.tree.root(), &db, &["-q"]).status.success());

    let mut child = filia()
        .arg("serve")
        .arg(&db)
        .arg("--no-open")
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    let url = loop {
        let l = lines.next().expect("serve exited early").unwrap();
        if let Some(u) = l.strip_prefix("Open: ") {
            break u.to_string();
        }
    };
    let rest = url.strip_prefix("http://").unwrap();
    let (host, path) = rest.split_once('/').unwrap();
    assert!(host.starts_with("127.0.0.1:"));

    let request = |path: &str, cookie: Option<&str>| -> String {
        let mut s = std::net::TcpStream::connect(host).unwrap();
        let cookie = cookie
            .map(|c| format!("Cookie: {c}\r\n"))
            .unwrap_or_default();
        write!(
            s,
            "GET /{path} HTTP/1.1\r\nHost: {host}\r\n{cookie}Connection: close\r\n\r\n"
        )
        .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    };
    let login = request(path, None);
    assert!(login.starts_with("HTTP/1.1 303"), "{login}");
    let cookie = login
        .lines()
        .find_map(|l| l.strip_prefix("set-cookie: "))
        .and_then(|c| c.split(';').next())
        .unwrap()
        .to_string();
    let api = request("api/overview", Some(&cookie));
    assert!(api.starts_with("HTTP/1.1 200"), "{api}");
    assert!(api.contains("\"stats\""));
    assert!(request("api/overview", None).starts_with("HTTP/1.1 401"));

    child.kill().unwrap();
    child.wait().unwrap();
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn update_rescans_with_the_previous_configuration() {
    let lib = generate_library(31, 1);
    let t = &lib.tree;
    t.age_all(std::time::Duration::from_secs(3600));
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("first.filia");
    let o = scan_to(
        t.root(),
        &first,
        &["-q", "--set", r#"scan.exclude=["*.log"]"#],
    );
    assert!(o.status.success(), "{}", stderr(&o));

    t.rename("Downloads/setup (1).exe", "Downloads/setup-renamed.exe");
    t.remove("Desktop/todo.txt");
    t.write("Desktop/new.txt", b"new");

    // no configuration: the one stored in the previous result (folders, excludes)
    let second = dir.path().join("second.json");
    let o = filia()
        .args(["scan", "--update"])
        .arg(&first)
        .arg("-o")
        .arg(&second)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    let err = stderr(&o);
    assert!(
        err.contains("Changes since the previous scan:")
            && err.contains("1 new, 1 moved, 1 removed"),
        "{err}"
    );
    assert!(err.contains("reused without reading them"), "{err}");
    let r = read_report(&second);
    assert_eq!(r["exclude"], serde_json::json!(["*.log"]));
    assert!(
        r["files"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| !f["path"].as_str().unwrap().ends_with(".log"))
    );
    let c = &r["changes"];
    assert_eq!(
        c["moved"][0]["how"],
        if cfg!(unix) { "same_volume" } else { "content" }
    );
    assert!(
        c["removed"][0]["path"]
            .as_str()
            .unwrap()
            .ends_with("todo.txt")
    );
    assert_eq!(c["fallback"], Value::Null);

    // --rehash reads everything, the result is the same
    let third = dir.path().join("third.json");
    let o = filia()
        .args(["scan", "--rehash", "-q", "--update"])
        .arg(&first)
        .arg("-o")
        .arg(&third)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    let r3 = read_report(&third);
    assert_eq!(r3["groups"], r["groups"]);
    assert_eq!(r3["stats"]["reused_files"], 0);
}

#[test]
fn update_refuses_json_baselines_and_rehash_needs_update() {
    let t = Tree::new();
    t.write("a.txt", b"x");
    let dir = tempfile::tempdir().unwrap();
    let json = dir.path().join("r.json");
    assert!(scan_to(t.root(), &json, &["-q"]).status.success());
    let o = filia()
        .args(["scan", "--update"])
        .arg(&json)
        .arg("-o")
        .arg(dir.path().join("x.filia"))
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(stderr(&o).contains("JSON report"), "{}", stderr(&o));

    let o = filia()
        .arg("scan")
        .arg(t.root())
        .arg("--rehash")
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(stderr(&o).contains("--update"), "{}", stderr(&o));
    let o = filia()
        .args(["scan", "--rescan", "-o", "-"])
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("needs a .filia result"),
        "{}",
        stderr(&o)
    );
}

#[test]
fn exclude_from_file_and_invalid_patterns() {
    let t = Tree::new();
    t.write("keep/a.bin", b"same");
    t.write("cache/a.bin", b"same");
    t.write("x.tmp", b"same");
    let dir = tempfile::tempdir().unwrap();
    let list = dir.path().join("exclude.txt");
    std::fs::write(&list, "# caches\ncache\n*.tmp\n").unwrap();
    let out = dir.path().join("r.json");
    let o = filia()
        .arg("scan")
        .arg(t.root())
        .arg("--set")
        .arg(format!("scan.exclude_from=[{:?}]", list.to_str().unwrap()))
        .arg("-o")
        .arg(&out)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("Excluded 2 files/folders"),
        "{}",
        stderr(&o)
    );
    let r = read_report(&out);
    assert_eq!(r["files"].as_array().unwrap().len(), 1);

    let o = scan_to(
        t.root(),
        &dir.path().join("bad.json"),
        &["--set", "scan.exclude=[\"a[b\"]"],
    );
    assert!(!o.status.success());
    assert!(stderr(&o).contains("a[b"), "{}", stderr(&o));
}

const DJVU_JPG: &[u8] = b"AT&TFORM\0\0\x01\0DJVUINFO\0\0\0\x0a(metadata \"\\c${system('id')};\")";

#[test]
fn inspect_and_rules_commands() {
    let t = Tree::new();
    t.write("Photos/invoice.jpg", DJVU_JPG);
    t.write("Photos/ok.txt", b"not a photo");
    let o = filia().arg("inspect").arg(t.root()).output().unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        out.contains("invoice.jpg") && out.contains("FM-001") && out.contains("DjVu"),
        "{out}"
    );
    assert!(stderr(&o).contains("Checked 2 files"), "{}", stderr(&o));
    assert!(
        stderr(&o).contains(
            "Coverage: 1 files fully inspected, 0 partly, 1 by name only, 0 not inspected."
        ),
        "{}",
        stderr(&o)
    );
    // a ZIP named like a data file: by name only in the built-in scope
    // "media" (by extension) ...
    let t3 = Tree::new();
    t3.write(
        "x/holiday.bin",
        b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
    );
    let o = filia().arg("inspect").arg(t3.root()).output().unwrap();
    assert!(
        stderr(&o).contains("0 files fully inspected, 0 partly, 1 by name only"),
        "{}",
        stderr(&o)
    );
    // ... and checked as an archive with inspect.scope = "content" (the
    // default of `config init`); one that was not opened is shown as checked
    // in part, with the reason
    let o = filia()
        .arg("inspect")
        .arg(t3.root())
        .args(["--set", "inspect.scope=content"])
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        out.contains("holiday.bin") && out.contains("FM-060") && out.contains("PARTLY"),
        "{out}"
    );
    assert!(
        stderr(&o).contains("0 files fully inspected, 1 partly"),
        "{}",
        stderr(&o)
    );
    // the JSON lines carry the coverage too
    let o = filia()
        .arg("inspect")
        .arg(t3.root())
        .args(["--set", "inspect.scope=content", "--json"])
        .output()
        .unwrap();
    let line: Value = serde_json::from_str(String::from_utf8_lossy(&o.stdout).trim()).unwrap();
    assert_eq!(line["coverage"]["level"], "partial", "{line}");
    // --fail-on for scripts, --min to hide lower findings
    let o = filia()
        .arg("inspect")
        .arg(t.root())
        .args(["--fail-on", "high"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    let o = filia()
        .arg("inspect")
        .arg(t.path("Photos/ok.txt"))
        .args(["--set", "inspect.scope=all", "--fail-on", "low"])
        .output()
        .unwrap();
    assert!(o.status.success(), "a text file is no anomaly");

    // any thread setting prints the same, in the same order
    {
        let t2 = Tree::new();
        for i in 0..40 {
            t2.write(format!("p/{i:02}.jpg"), DJVU_JPG);
            t2.write(format!("p/{i:02} $(id).txt"), b"x");
        }
        let run = |extra: &[&str]| {
            let o = filia()
                .arg("inspect")
                .arg(t2.root())
                .args(extra)
                .output()
                .unwrap();
            assert!(o.status.success(), "{}", stderr(&o));
            String::from_utf8_lossy(&o.stdout).into_owned()
        };
        let one = run(&["--set", "performance.threads=1"]);
        assert!(one.matches("FM-001").count() == 40, "{one}");
        assert_eq!(
            run(&[
                "--set",
                "performance.threads=7",
                "--set",
                "performance.split_rules=true"
            ]),
            one
        );
        let json = run(&["--json"]);
        assert_eq!(
            json.lines().filter(|l| l.contains("FM-001")).count(),
            40,
            "{json}"
        );
        let line: Value = serde_json::from_str(json.lines().next().unwrap()).unwrap();
        assert!(line["findings"].is_array(), "{line}");
        // the benchmark checks every setting against the first pass
        let o = filia()
            .arg("bench")
            .arg(t2.root())
            .args(["--rounds", "1"])
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", stderr(&o));
        let b = String::from_utf8_lossy(&o.stdout).into_owned();
        assert!(
            b.contains("Benchmark: 80 files") && b.contains("Recommended"),
            "{b}"
        );
        assert!(b.contains("All ") && b.contains("found the same"), "{b}");
    }

    let o = filia().args(["rules", "list"]).output().unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        out.contains("filia-media@") && out.contains("FM-050"),
        "{out}"
    );
    // a broken extra rules folder is rejected with the file named
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("bad.toml"), "[ruleset]\nname='x'\n").unwrap();
    let o = filia()
        .args(["rules", "list", "--set"])
        .arg(format!(
            "inspect.rules=[{:?}]",
            dir.path().to_str().unwrap()
        ))
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(stderr(&o).contains("bad.toml"), "{}", stderr(&o));
}

#[test]
fn scan_with_the_inspection_add_on() {
    let lib = generate_library(61, 1);
    lib.tree.write("Downloads/invoice.jpg", DJVU_JPG);
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("r.json");
    // inspect.enabled = false (the "duplicates" profile): no inspection at all
    let o = scan_to(
        lib.tree.root(),
        &out,
        &["-q", "--set", "inspect.enabled=false"],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(read_report(&out).get("inspection").is_none());
    // without a setup: the static profile, every static check
    let o = scan_to(lib.tree.root(), &out, &["--force"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let err = stderr(&o);
    assert!(
        err.contains("Inspected ") && err.contains("HIGH") && err.contains("invoice.jpg"),
        "{err}"
    );
    assert!(
        err.contains("Coverage: ") && err.contains("by name only"),
        "{err}"
    );
    let r = read_report(&out);
    let i = &r["inspection"];
    assert!(i["inspected"].as_u64().unwrap() > 10);
    // one coverage entry per inspected file, and their counts
    assert_eq!(
        i["coverage"].as_array().unwrap().len() as u64,
        i["inspected"].as_u64().unwrap()
    );
    let c = &i["covered"];
    assert_eq!(
        ["full", "partial", "name_only", "none"]
            .iter()
            .map(|k| c[k].as_u64().unwrap())
            .sum::<u64>(),
        i["inspected"].as_u64().unwrap()
    );
    assert!(
        i["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule"] == "FM-001")
    );
    // missing extra rules stop the scan before it starts
    let o = scan_to(
        lib.tree.root(),
        &out,
        &["--set", "inspect.rules=[\"/no/such/rules\"]", "--force"],
    );
    assert!(!o.status.success());
    assert!(stderr(&o).contains("inspect.rules"), "{}", stderr(&o));
}

/// A tar file (ustar) with one file.
fn tar_with(name: &str, data: &[u8]) -> Vec<u8> {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..108].copy_from_slice(b"0000644\0");
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(b"0000000\0");
    h[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
    h[136..148].copy_from_slice(b"00000000000\0");
    h[148..156].copy_from_slice(b"        ");
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut t = h.to_vec();
    t.extend_from_slice(data);
    t.resize(t.len().div_ceil(512) * 512 + 1024, 0);
    t
}

#[test]
fn temp_limit_is_a_configuration_key_and_features_streams_members_first() {
    let lib = generate_library(63, 1);
    lib.tree
        .write("Downloads/photos.tar", &tar_with("a/invoice.jpg", DJVU_JPG));
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("r.json");
    // no flag any more: the configuration key
    let o = scan_to(lib.tree.root(), &out, &["--temp-limit", "2"]);
    assert!(!o.status.success());
    let o = scan_to(
        lib.tree.root(),
        &out,
        &[
            "-q",
            "--set",
            "inspect.enabled=true",
            "--set",
            "inspect.open_archives=true",
            "--set",
            "inspect.temp_limit=\"2GiB\"",
        ],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    let r = read_report(&out);
    let sets = r["inspection"]["rulesets"].to_string();
    assert!(sets.contains("setting:temp-limit=2048MiB"), "{sets}");
    assert!(
        r["config"]["toml"]
            .as_str()
            .unwrap()
            .contains("temp_limit = 2147483648"),
        "{}",
        r["config"]["toml"]
    );
    // the finding inside the archive says where it is
    assert!(
        r["inspection"]["findings"]
            .to_string()
            .contains("invoice.jpg")
    );
    // a bare number is bytes: refused as surely meant otherwise
    let o = scan_to(
        lib.tree.root(),
        &out,
        &["--force", "--set", "inspect.temp_limit=64"],
    );
    assert!(!o.status.success());
    assert!(stderr(&o).contains("inspect.temp_limit"), "{}", stderr(&o));

    // features: the lines of the files inside come before the file's own
    let o = filia()
        .args([
            "features",
            "--no-config",
            "--set",
            "inspect.open_archives=true",
        ])
        .arg(lib.tree.path("Downloads/photos.tar"))
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    let lines: Vec<Value> = stdout(&o)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2, "{}", stdout(&o));
    assert_eq!(lines[0]["inside"][0], "a/invoice.jpg");
    assert_eq!(lines[1]["inside"].as_array().unwrap().len(), 0);
    // and fails when anything could not be read
    let o = filia()
        .args(["features", "--no-config"])
        .arg(lib.tree.path("Downloads/photos.tar"))
        .arg(lib.tree.path("no-such-file"))
        .output()
        .unwrap();
    assert!(!o.status.success());
}

// ---------------------------------------------------------------------------
// scan configuration files

fn in_dir(dir: &Path, args: &[&str]) -> Output {
    filia().current_dir(dir).args(args).output().unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn config_init_writes_the_documented_example() {
    let dir = tempfile::tempdir().unwrap();
    // --full: every key explained, the documented example
    let o = in_dir(dir.path(), &["config", "init", "--full"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let written = std::fs::read_to_string(dir.path().join("filia.toml")).unwrap();
    let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/filia.example.toml");
    assert_eq!(
        written.replace("\r\n", "\n"),
        std::fs::read_to_string(docs).unwrap().replace("\r\n", "\n"),
        "docs/filia.example.toml is `filia config init --full`"
    );
    // never silently replaced
    let o = in_dir(dir.path(), &["config", "init", "--preset", "thorough"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("--force"), "{}", stderr(&o));
    let o = in_dir(
        dir.path(),
        &["config", "init", "--preset", "thorough", "-o", "-"],
    );
    assert!(stdout(&o).contains("scope = \"all\""), "{}", stdout(&o));
    // without a terminal: the short file with the suggestions: the analysis
    // profile, and how to get the sandbox ready
    let o = in_dir(dir.path(), &["config", "init", "-o", "i.toml"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("Next: filia scan -c i.toml FOLDER"),
        "{}",
        stderr(&o)
    );
    assert!(stderr(&o).contains("filia bundle check"), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("filia bundle install"),
        "{}",
        stderr(&o)
    );
    let shown = stdout(&in_dir(dir.path(), &["config", "show", "i.toml"]));
    let mut args = vec!["config", "show", "--no-config"];
    for set in [
        "inspect.enabled=true",
        "inspect.scope=content",
        "inspect.open_archives=true",
        "sandbox.enabled=true",
        "sandbox.select=in-scope",
        "sandbox.max_time=8h",
        "sandbox.engine=vm",
        "sandbox.watermark=onnx",
        "sandbox.analyses=[\"auto\"]",
    ] {
        args.extend(["--set", set]);
    }
    let want = stdout(&in_dir(dir.path(), &args));
    let body = |s: &str| -> String {
        s.lines()
            .filter(|l| !l.starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert_eq!(body(&shown), body(&want));
    // folders on the command line
    std::fs::create_dir(dir.path().join("pics")).unwrap();
    let o = in_dir(
        dir.path(),
        &[
            "config",
            "init",
            "pics",
            "--preset",
            "duplicates",
            "-o",
            "d.toml",
        ],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    let o = in_dir(dir.path(), &["config", "check", "d.toml"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(
        !stdout(&o).contains("scan.paths is empty"),
        "{}",
        stdout(&o)
    );
}

/// `filia config init` answered through a pipe, with `home` as the home folder.
fn init_answering(dir: &Path, home: &Path, answers: &str) -> Output {
    use std::io::Write;
    let mut child = filia()
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .args(["config", "init", "--interactive"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(answers.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn config_init_asks_with_suggestions_enter_takes_them() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    std::fs::create_dir(h.join("Pictures")).unwrap();
    // Enter everywhere: the picture folder and the analysis profile
    let o = init_answering(h, h, "\n\n\n\n");
    assert!(o.status.success(), "{}", stderr(&o));
    let e = stderr(&o);
    assert!(e.contains("Folder [~/Pictures]"), "{e}");
    assert!(e.contains("(recommended)"), "{e}");
    assert!(
        e.contains("Next: filia scan   (or filia scan --serve to follow it in the browser)"),
        "{e}"
    );
    let text = std::fs::read_to_string(h.join("filia.toml")).unwrap();
    assert!(text.contains("paths = [\"~/Pictures\"]"), "{text}");
    assert!(text.contains("enabled = true "), "{text}");
    assert!(text.contains("(profile analysis)"), "{text}");
    assert!(text.contains("select = \"in-scope\""), "{text}");
    let o = filia()
        .current_dir(h)
        .env("HOME", h)
        .env("USERPROFILE", h)
        .args(["config", "check"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    // the file is there: asked before it is replaced
    let o = init_answering(h, h, "\n");
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stderr(&o).contains("Kept filia.toml"), "{}", stderr(&o));
    assert_eq!(std::fs::read_to_string(h.join("filia.toml")).unwrap(), text);
    // other answers
    std::fs::create_dir(h.join("Backup")).unwrap();
    let o = init_answering(h, h, "y\nBackup\nPictures\n\n1\nphotos\ny\n");
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stderr(&o).contains("Next: filia scan\n"), "{}", stderr(&o));
    let text = std::fs::read_to_string(h.join("filia.toml")).unwrap();
    assert!(
        text.contains("paths = [\"~/Backup\", \"~/Pictures\"]"),
        "{text}"
    );
    assert!(text.contains("file = \"photos.filia\""), "{text}");
    let o = in_dir(h, &["config", "show"]);
    let shown = stdout(&o);
    assert!(shown.contains("[inspect]\nenabled = false"), "{shown}");
    assert!(shown.contains("[serve]\nenabled = true"), "{shown}");
}

#[test]
fn first_steps_without_a_configuration() {
    let dir = tempfile::tempdir().unwrap();
    // bare `filia`: how to start, not an error
    let o = in_dir(dir.path(), &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stdout(&o).contains("filia config init"), "{}", stdout(&o));
    assert!(
        stdout(&o).contains("filia scan ~/Pictures"),
        "{}",
        stdout(&o)
    );
    // `filia scan` with nothing to scan
    let o = in_dir(dir.path(), &["scan"]);
    assert!(!o.status.success());
    let e = stderr(&o);
    assert!(e.contains("no folders to scan"), "{e}");
    assert!(e.contains("filia config init"), "{e}");
    assert!(!e.contains("built-in defaults"), "{e}");
    // a second scan to the same result says how to go on
    std::fs::create_dir(dir.path().join("pics")).unwrap();
    std::fs::write(dir.path().join("pics/a"), b"same").unwrap();
    let o = in_dir(dir.path(), &["scan", "pics", "-q"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let o = in_dir(dir.path(), &["scan", "pics", "-q"]);
    assert!(!o.status.success());
    let e = stderr(&o);
    assert!(e.contains("--force") && e.contains("--rescan"), "{e}");
}

#[test]
fn config_check_reports_problems_with_file_line_and_key() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    std::fs::write(d.join("bad.toml"), "version = 1\n[scan]\nexlude = []\n").unwrap();
    let o = in_dir(d, &["config", "check", "bad.toml"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(
        stderr(&o)
            .contains("bad.toml:3:1: unknown key `scan.exlude` (did you mean `scan.exclude`?)"),
        "{}",
        stderr(&o)
    );
    std::fs::write(
        d.join("bad2.toml"),
        "version = 1\n[scan]\npaths = [\"nowhere\"]\nexclude = [\"a[b\"]\n[inspect]\ntime_limit = \"5 minutes\"\n",
    )
    .unwrap();
    let o = in_dir(d, &["config", "check", "bad2.toml"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("bad2.toml:6:"), "{}", stderr(&o));
    assert!(stderr(&o).contains("inspect.time_limit"), "{}", stderr(&o));
    std::fs::write(
        d.join("bad3.toml"),
        "version = 1\n[scan]\npaths = [\"nowhere\"]\nexclude = [\"a[b\"]\n[inspect.magika]\nenabled = true\n",
    )
    .unwrap();
    let o = in_dir(d, &["config", "check", "bad3.toml"]);
    assert_eq!(o.status.code(), Some(1));
    let e = stderr(&o);
    // every problem at once
    assert!(e.contains("nowhere does not exist"), "{e}");
    assert!(e.contains("scan.exclude:"), "{e}");
    assert!(e.contains("inspect.magika.enabled is not available"), "{e}");
    std::fs::write(d.join("v2.toml"), "version = 2\n").unwrap();
    let o = in_dir(d, &["config", "check", "v2.toml"]);
    assert!(stderr(&o).contains("needs a newer FILia"), "{}", stderr(&o));
    // no file named and none here
    let o = in_dir(d, &["config", "check"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("filia config init"), "{}", stderr(&o));
    std::fs::write(d.join("filia.toml"), "version = 1\n").unwrap();
    let o = in_dir(d, &["config", "check"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stdout(&o).contains("OK"));
}

#[test]
fn config_is_discovered_in_the_current_folder() {
    let t = Tree::new();
    t.write("lib/a.txt", b"same");
    t.write("lib/b.txt", b"same");
    t.write("lib/c.tmp", b"same");
    let dir = tempfile::tempdir().unwrap();
    // the folder as the process sees it (macOS: /private/var/…); Windows
    // would add a \\?\ prefix, and its temp folder has no symlinks
    let d = &if cfg!(windows) {
        dir.path().to_path_buf()
    } else {
        dir.path().canonicalize().unwrap()
    };
    let lib = t.path("lib");
    std::fs::write(
        d.join("filia.toml"),
        format!(
            "version = 1\n[scan]\npaths = [{:?}]\nexclude = [\"*.tmp\"]\n[output]\nfile = \"found.json\"\n",
            lib.to_str().unwrap()
        ),
    )
    .unwrap();
    // used automatically, and said so on stderr
    let o = in_dir(d, &["scan"]);
    assert!(o.status.success(), "{}", stderr(&o));
    // the path as the process sees its folder (macOS: /private/var/…)
    let shown = stderr(&o)
        .lines()
        .find_map(|l| l.strip_prefix("Configuration: ").map(str::to_owned))
        .unwrap_or_else(|| panic!("{}", stderr(&o)));
    assert_eq!(
        Path::new(&shown).canonicalize().unwrap(),
        d.join("filia.toml").canonicalize().unwrap()
    );
    let r = read_report(&d.join("found.json"));
    assert_eq!(r["stats"]["files"], 2);
    assert_eq!(r["config"]["source"]["kind"], "file");
    assert_eq!(r["config"]["sha256"].as_str().unwrap().len(), 64);
    assert!(r["config"]["toml"].as_str().unwrap().contains("*.tmp"));
    // -q: silent
    let o = in_dir(d, &["scan", "-q", "--force"]);
    assert!(o.status.success() && o.stderr.is_empty(), "{}", stderr(&o));
    // config show says where it comes from
    let o = in_dir(d, &["config", "show"]);
    assert!(
        stdout(&o).contains(&format!("# Source: {}", d.join("filia.toml").display())),
        "{}",
        stdout(&o)
    );
    let o = in_dir(d, &["config", "show", "--no-config"]);
    assert!(
        stdout(&o).contains("# Source: built-in defaults"),
        "{}",
        stdout(&o)
    );
    // --no-config ignores it: no paths, so nothing to scan
    let o = in_dir(d, &["scan", "--no-config"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("no folders to scan"), "{}", stderr(&o));
    // -c wins over the discovered file
    std::fs::write(
        d.join("other.toml"),
        "version = 1\n[output]\nfile = \"other.json\"\n",
    )
    .unwrap();
    let o = in_dir(
        d,
        &["scan", "-c", "other.toml", lib.to_str().unwrap(), "-q"],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(read_report(&d.join("other.json"))["stats"]["files"], 3);
}

#[test]
fn precedence_defaults_file_set_and_arguments() {
    let t = Tree::new();
    t.write("one/a.bin", &[1u8; 3000]);
    t.write("one/b.bin", &[1u8; 3000]);
    t.write("one/small.bin", b"x");
    t.write("two/c.bin", &[2u8; 3000]);
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    std::fs::write(
        d.join("c.toml"),
        format!(
            "version = 1\n[scan]\npaths = [{:?}]\nmin_size = \"2KiB\"\n[output]\nfile = \"from-file.json\"\n",
            t.path("one").to_str().unwrap()
        ),
    )
    .unwrap();
    let show = |extra: &[&str]| {
        let mut args = vec!["config", "show", "c.toml"];
        args.extend_from_slice(extra);
        stdout(&in_dir(d, &args))
    };
    // file over defaults
    assert!(show(&[]).contains("min_size = 2048"));
    assert!(show(&[]).contains("prefix_size = 51200"));
    // --set over the file
    assert!(show(&["--set", "scan.min_size=0"]).contains("min_size = 0"));
    // paths and -o over both
    let o = in_dir(
        d,
        &[
            "scan",
            "-c",
            "c.toml",
            "--set",
            "scan.min_size=0",
            "-o",
            "cli.json",
            "-q",
            t.path("two").to_str().unwrap(),
        ],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(!d.join("from-file.json").exists());
    let r = read_report(&d.join("cli.json"));
    assert_eq!(r["stats"]["files"], 1, "PATHS replace scan.paths");
    let toml = r["config"]["toml"].as_str().unwrap();
    assert!(toml.contains("min_size = 0"), "{toml}");
    assert_eq!(
        r["config"]["source"]["overrides"],
        serde_json::json!(["scan.min_size=0"])
    );
    // the file alone
    let o = in_dir(d, &["scan", "-c", "c.toml", "-q"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(read_report(&d.join("from-file.json"))["stats"]["files"], 2);
}

#[test]
fn update_repeats_the_stored_configuration_and_show_from_round_trips() {
    let t = Tree::new();
    t.write("p/invoice.jpg", DJVU_JPG);
    t.write("p/copy.jpg", DJVU_JPG);
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let first = d.join("first.filia");
    let o = scan_to(
        t.root(),
        &first,
        &[
            "-q",
            "--no-config",
            "--set",
            "inspect.enabled=true",
            "--set",
            "scan.min_size=1",
        ],
    );
    assert!(o.status.success(), "{}", stderr(&o));

    // no -c, no paths: everything as before, inspection included
    let second = d.join("second.json");
    let o = filia()
        .current_dir(d)
        .args(["scan", "--update"])
        .arg(&first)
        .arg("-o")
        .arg(&second)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("Configuration: the configuration stored in"),
        "{}",
        stderr(&o)
    );
    let r = read_report(&second);
    assert!(r["inspection"].is_object(), "inspection repeated");
    assert_eq!(
        r["inspection"]["reused"], 2,
        "unchanged files keep their findings"
    );
    assert_eq!(r["config"]["source"]["kind"], "result");
    let r1 = filia()
        .args(["export"])
        .arg(&first)
        .arg("--json")
        .arg(d.join("first.json"))
        .output()
        .unwrap();
    assert!(r1.status.success());
    let r1 = read_report(&d.join("first.json"));
    assert_eq!(r["config"]["sha256"], r1["config"]["sha256"]);
    assert!(r1["finished_ns"].as_i64() >= r1["started_ns"].as_i64());

    // changing open_archives re-inspects the unchanged files
    let third = d.join("third.json");
    let o = filia()
        .current_dir(d)
        .args(["scan", "--set", "inspect.open_archives=true", "--update"])
        .arg(&first)
        .arg("-o")
        .arg(&third)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("settings changed since"),
        "{}",
        stderr(&o)
    );
    let r3 = read_report(&third);
    assert_eq!(r3["inspection"]["reused"], 0);
    assert_ne!(r3["config"]["sha256"], r1["config"]["sha256"]);

    // config show --from reproduces the scan
    let o = in_dir(d, &["config", "show", "--from", first.to_str().unwrap()]);
    assert!(o.status.success(), "{}", stderr(&o));
    std::fs::write(d.join("again.toml"), stdout(&o)).unwrap();
    let again = d.join("again.json");
    let o = filia()
        .current_dir(d)
        .args(["scan", "-q", "-c", "again.toml", "-o"])
        .arg(&again)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(
        read_report(&again)["config"]["sha256"],
        r1["config"]["sha256"]
    );
}

#[test]
fn rescan_replaces_in_place_keeps_copies_and_locks() {
    let t = Tree::new();
    t.write("a/x.txt", b"same");
    t.write("b/x.txt", b"same");
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    std::fs::write(
        d.join("filia.toml"),
        format!(
            "version = 1\n[scan]\npaths = [{:?}]\n[output]\nfile = \"r.filia\"\nkeep = 3\n",
            t.root().to_str().unwrap()
        ),
    )
    .unwrap();
    // the first run is a full scan
    let o = in_dir(d, &["scan", "--rescan", "-q"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(d.join("r.filia").exists());
    for i in 0..4 {
        t.write(format!("a/new{i}.txt"), b"new");
        let o = in_dir(d, &["scan", "--rescan"]);
        assert!(o.status.success(), "{}", stderr(&o));
        assert!(stderr(&o).contains("1 new"), "{}", stderr(&o));
    }
    let mut names: Vec<String> = std::fs::read_dir(d)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".filia"))
        .collect();
    names.sort();
    assert_eq!(names.len(), 3, "current + 2 copies: {names:?}");
    assert!(names.contains(&"r.filia".to_string()));
    assert!(!d.join("r.filia-partial").exists());

    // a second run while one holds the lock: busy
    let lock = std::fs::File::create(d.join("r.filia.lock")).unwrap();
    lock.try_lock().unwrap();
    let o = in_dir(d, &["scan", "--rescan", "-q"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("busy"), "{}", stderr(&o));
    // unlock explicitly: a process another test forks at this moment holds a copy of the
    // descriptor until it execs, and dropping ours alone would leave the lock held
    lock.unlock().unwrap();
    drop(lock);
    let o = in_dir(d, &["scan", "--rescan", "-q"]);
    assert!(o.status.success(), "{}", stderr(&o));
}

// ---------------------------------------------------------------------------
// phase 5 (sandbox) and the live page of `scan --serve`

#[test]
fn scan_with_the_sandbox_phase_records_the_selection() {
    let lib = generate_library(62, 1);
    lib.tree.write("Downloads/invoice.jpg", DJVU_JPG);
    lib.tree.write(
        "Downloads/bundle.zip",
        b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
    );
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("r.json");

    // "suspicious" needs the static findings
    let o = scan_to(
        lib.tree.root(),
        &out,
        &[
            "--set",
            "sandbox.enabled=true",
            "--set",
            "inspect.enabled=false",
        ],
    );
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("needs the static findings"),
        "{}",
        stderr(&o)
    );

    // no container engine: the selection is still recorded
    let o = filia()
        .env("FILIA_SANDBOX_ENGINE", "filia-no-such-engine")
        .arg("scan")
        .arg(lib.tree.root())
        .arg("-o")
        .arg(&out)
        .args([
            "--set",
            "inspect.enabled=true",
            "--set",
            "sandbox.enabled=true",
            "--set",
            "sandbox.min_severity=high",
        ])
        .output()
        .unwrap();
    // no container engine: the static result is written, the exit status is 1
    assert!(!o.status.success(), "{}", stderr(&o));
    let err = stderr(&o);
    assert!(err.contains("the sandbox (phase 5) will not run"), "{err}");
    assert!(
        err.contains("Sandbox (phase 5): 2 files selected (suspicious"),
        "{err}"
    );
    assert!(
        err.contains("the sandbox (phase 5) did not run (not-run)"),
        "{err}"
    );
    let r = read_report(&out);
    assert!(
        r["inspection"]["findings"]
            .as_array()
            .is_some_and(|f| !f.is_empty())
    );
    let p = &r["sandbox"];
    assert_eq!(p["status"], "not-run");
    assert!(
        p["message"]
            .as_str()
            .unwrap()
            .contains(if cfg!(target_os = "linux") {
                "no container engine found"
            } else {
                "runs on Linux only"
            }),
        "{p}"
    );
    assert_eq!(p["select"], "suspicious");
    let files = p["files"].as_array().unwrap();
    assert_eq!(files.len(), 2, "{p}");
    // the most severe first
    assert_eq!(files[0]["reason"], "FM-001 (high)");
    // an archive that was not opened (FM-066, medium; by its signal unpack:closed)
    assert_eq!(files[1]["reason"], "FM-066 (medium)");
    let path = |f: &Value| r["files"][f["file"].as_u64().unwrap() as usize]["path"].clone();
    assert!(path(&files[0]).as_str().unwrap().ends_with("invoice.jpg"));
    // the settings are recorded with the result
    let toml = r["config"]["toml"].as_str().unwrap();
    assert!(toml.contains("[sandbox]\nenabled = true"), "{toml}");

    // every archive, PDF and media file in scope, not fully inspected first
    let o = scan_to(
        lib.tree.root(),
        &out,
        &[
            "--force",
            "-q",
            "--set",
            "inspect.enabled=true",
            "--set",
            "sandbox.enabled=true",
            "--set",
            "sandbox.select=in-scope",
        ],
    );
    assert!(!o.status.success());
    let r = read_report(&out);
    let files = r["sandbox"]["files"].as_array().unwrap();
    assert!(files.len() > 3, "{files:?}");
    assert!(
        files[0]["reason"]
            .as_str()
            .unwrap()
            .starts_with("not fully inspected: FM-066"),
        "{files:?}"
    );

    // off: no phase 5
    let o = scan_to(lib.tree.root(), &out, &["--force", "-q"]);
    assert!(o.status.success());
    assert!(read_report(&out).get("sandbox").is_none());

    // in a .filia file too
    let db = dir.path().join("r.filia");
    let o = scan_to(
        lib.tree.root(),
        &db,
        &[
            "-q",
            "--set",
            "sandbox.enabled=true",
            "--set",
            "sandbox.select=containers",
        ],
    );
    assert!(!o.status.success(), "{}", stderr(&o));
    assert!(db.exists(), "the static result is written");
    let json = dir.path().join("back.json");
    assert!(
        filia()
            .args(["export"])
            .arg(&db)
            .arg("--json")
            .arg(&json)
            .output()
            .unwrap()
            .status
            .success()
    );
    let p = &read_report(&json)["sandbox"];
    assert_eq!(p["select"], "containers");
    let reasons: Vec<&str> = p["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["reason"].as_str().unwrap())
        .collect();
    assert!(reasons.contains(&"zip archive"), "{reasons:?}");
    assert!(
        reasons
            .iter()
            .all(|r| ["zip archive", "PDF", "gzip file", "tar archive"].contains(r)),
        "{reasons:?}"
    );
}

#[test]
fn config_show_lists_the_sandbox_and_serve_tables() {
    let dir = tempfile::tempdir().unwrap();
    let o = in_dir(
        dir.path(),
        &["config", "show", "--set", "sandbox.select=all"],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    let out = stdout(&o);
    for want in [
        "[sandbox]",
        "select = \"all\"",
        "min_severity = \"medium\"",
        "runtime = \"auto\"",
        "[serve]",
        "bind = \"127.0.0.1\"",
    ] {
        assert!(out.contains(want), "{want}: {out}");
    }
    let o = in_dir(
        dir.path(),
        &["config", "show", "--set", "sandbox.tools=[\"winrar\"]"],
    );
    assert!(!o.status.success());
    assert!(stderr(&o).contains("sandbox.tools"), "{}", stderr(&o));
}

#[test]
fn scan_serve_refuses_json_and_other_addresses() {
    let lib = generate_library(63, 1);
    let dir = tempfile::tempdir().unwrap();
    let o = scan_to(lib.tree.root(), &dir.path().join("r.json"), &["--serve"]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("--serve needs a .filia result file"),
        "{}",
        stderr(&o)
    );
    let o = scan_to(
        lib.tree.root(),
        &dir.path().join("r.filia"),
        &["--serve", "--set", "serve.bind=\"0.0.0.0\""],
    );
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("not a loopback address"),
        "{}",
        stderr(&o)
    );
    assert!(!dir.path().join("r.filia").exists());
}

#[cfg(unix)]
#[test]
fn scan_serve_shows_the_scan_then_serves_the_result_until_interrupted() {
    use std::io::{BufRead, BufReader, Read, Write};
    let lib = generate_library(64, 1);
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("r.filia");
    let mut child = filia()
        .arg("scan")
        .arg(lib.tree.root())
        .arg("-o")
        .arg(&db)
        .args(["--serve", "-q", "--set", "serve.open=false"])
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    let mut next = || lines.next().expect("scan exited early").unwrap();
    // the URL with its token, at the start, also with -q
    let url = loop {
        if let Some(u) = next().strip_prefix("Open: ") {
            break u.to_string();
        }
    };
    // then the result, served until Ctrl+C
    loop {
        if next().starts_with("Scan done. Serving the result at ") {
            break;
        }
    }
    assert!(db.exists());
    let rest = url.strip_prefix("http://").unwrap();
    let (host, path) = rest.split_once('/').unwrap();
    assert!(host.starts_with("127.0.0.1:"));
    let request = |path: &str, cookie: Option<&str>| -> String {
        let mut s = std::net::TcpStream::connect(host).unwrap();
        let cookie = cookie
            .map(|c| format!("Cookie: {c}\r\n"))
            .unwrap_or_default();
        write!(
            s,
            "GET /{path} HTTP/1.1\r\nHost: {host}\r\n{cookie}Connection: close\r\n\r\n"
        )
        .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    };
    let login = request(path, None);
    assert!(login.starts_with("HTTP/1.1 303"), "{login}");
    let cookie = login
        .lines()
        .find_map(|l| l.strip_prefix("set-cookie: "))
        .and_then(|c| c.split(';').next())
        .unwrap()
        .to_string();
    assert!(request("api/live", None).starts_with("HTTP/1.1 401"));
    let live = request("api/live", Some(&cookie));
    assert!(live.starts_with("HTTP/1.1 200"), "{live}");
    assert!(live.contains("\"state\":\"done\""), "{live}");
    let api = request("api/overview", Some(&cookie));
    assert!(api.starts_with("HTTP/1.1 200"), "{api}");
    assert!(api.contains("\"stats\""));

    // Ctrl+C ends it cleanly
    let kill = Command::new("kill")
        .arg("-INT")
        .arg(child.id().to_string())
        .status()
        .unwrap();
    assert!(kill.success());
    let status = child.wait().unwrap();
    assert!(status.success(), "{status}");
    assert!(lines.any(|l| l.is_ok_and(|l| l == "Stopped.")));
}

/// A tar archive (ustar) of `files`, for tests that open archives.
fn tar_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data) in files {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..108].copy_from_slice(b"0000644\0");
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        h[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        h[136..148].copy_from_slice(b"00000000000\0");
        h[148..156].copy_from_slice(b"        ");
        h[156] = b'0';
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        out.extend_from_slice(&h);
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }
    out.resize(out.len() + 1024, 0);
    out
}

#[test]
fn features_lines_sum_up_the_files_inside() {
    let t = Tree::new();
    let jpg: &[u8] = b"\xFF\xD8\xFF\xE0\0\x10JFIF\0\x01\x01\0\0\x01\0\x01\0\0\xFF\xD9";
    t.write("ok.jpg", jpg);
    t.write(
        "a.tar",
        &tar_of(&[("p/ok.jpg", jpg), ("p/invoice.jpg", DJVU_JPG)]),
    );
    let o = filia()
        .args([
            "features",
            "--no-config",
            "--set",
            "inspect.open_archives=true",
        ])
        .arg(t.path("ok.jpg"))
        .arg(t.path("a.tar"))
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    let lines: Vec<Value> = String::from_utf8_lossy(&o.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let top = |name: &str| {
        lines
            .iter()
            .find(|l| {
                l["path"].as_str().unwrap().ends_with(name)
                    && l["inside"].as_array().unwrap().is_empty()
            })
            .unwrap()
    };
    let ok = top("ok.jpg");
    assert_eq!(ok["schema"], 2);
    assert_eq!(ok["severity"], Value::Null);
    assert_eq!(ok["values"]["bytes.jpeg.soi"], 1.0);
    assert_eq!(ok["values"]["bytes.jpeg.eoi.from_end"], 2.0);
    let tar = top("a.tar");
    assert_eq!(tar["values"]["inner.files"], 2.0);
    assert_eq!(tar["values"]["inner.signal.disguised:djvu"], 1.0);
    // the member's rule is on the member's line, with its severity
    let bad = lines
        .iter()
        .find(|l| l["inside"].as_array().unwrap().len() == 1 && l["severity"] == "high")
        .expect("the DjVu member fires a high rule");
    assert!(
        bad["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "FM-001"),
        "{bad}"
    );
    // every line has the same columns
    let cols = |l: &Value| {
        l["values"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>()
    };
    assert!(lines.iter().all(|l| cols(l) == cols(ok)));
}

/// A GIF with PHP after its end: the static engines report it.
fn crafted_gif(dir: &Path) -> std::path::PathBuf {
    let p = dir.join("avatar.gif");
    let mut b = vec![
        0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
    ];
    b.extend_from_slice(b"<?php system($_GET['c']); ?>");
    std::fs::write(&p, b).unwrap();
    p
}

#[test]
fn check_runs_every_engine_on_one_file_and_is_honest_about_the_rest() {
    let dir = tempfile::tempdir().unwrap();
    let gif = crafted_gif(dir.path());
    let before = std::fs::read(&gif).unwrap();
    let out = dir.path().join("check.filia");
    let o = filia()
        .args(["check", "--no-config", "--json", "-o"])
        .arg(&out)
        .arg(&gif)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let r: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(
        r["files"].as_array().unwrap().len(),
        1,
        "a result with one file"
    );
    let c = &r["check"];
    assert_eq!(c["name"], "avatar.gif");
    assert_eq!(c["verdict"], "high");
    assert_eq!(c["content"], "gif");
    assert_eq!(c["extension"], "gif");
    assert_eq!(c["sha256"].as_str().unwrap().len(), 64);
    let state = |key: &str| -> String {
        c["engines"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["key"] == key)
            .unwrap_or_else(|| panic!("no row {key}: {c}"))["state"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(state("names"), "clean");
    assert_eq!(state("structure"), "findings");
    assert_eq!(state("bitstream"), "not-applicable");
    assert!(
        ["not-installed", "not-available"].contains(&state("yara").as_str()),
        "{}",
        state("yara")
    );
    assert_eq!(state("models"), "not-available");
    assert_eq!(state("clamav"), "planned");
    // no container engine here: the sandbox was asked for but could not run
    assert_eq!(state("sandbox"), "not-available");
    assert_eq!(state("sandbox-vm"), "not-available");
    assert_eq!(state("android"), "planned");
    // only engines that ran are counted as clean
    let rows = c["engines"].as_array().unwrap();
    let clean = rows.iter().filter(|e| e["state"] == "clean").count();
    assert_eq!(c["counts"]["clean"], clean as u64);
    assert_eq!(c["counts"]["findings"], 1);
    assert_eq!(
        c["counts"]["total"],
        rows.iter().filter(|e| e["state"] != "planned").count() as u64
    );
    // the file is read, never changed; the result opens like a scan's
    assert_eq!(std::fs::read(&gif).unwrap(), before);
    let o = filia_store::Store::open(&out).unwrap().overview().unwrap();
    let oc = o.check.expect("the engine overview is stored");
    assert_eq!(oc.engines.len(), rows.len());
    assert_eq!(o.stats.files, 1);

    // without the sandbox: it is "off", never "clean"
    let o = filia()
        .args(["check", "--no-config", "--json", "--no-sandbox"])
        .arg(&gif)
        .output()
        .unwrap();
    let r: Value = serde_json::from_slice(&o.stdout).unwrap();
    let sb = r["check"]["engines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["key"] == "sandbox")
        .unwrap()
        .clone();
    assert_eq!(sb["state"], "off");

    // the table for people
    let o = filia()
        .args(["check", "--no-config"])
        .arg(&gif)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(text.contains("Verdict: high"), "{text}");
    assert!(text.contains("FM-042"), "{text}");
    assert!(text.contains("never counted as clean"), "{text}");
}

#[test]
fn check_refuses_folders_and_a_work_folder_in_a_scanned_tree() {
    let dir = tempfile::tempdir().unwrap();
    let o = filia()
        .args(["check", "--no-config"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("is not a file"));
    let gif = crafted_gif(dir.path());
    let inside = dir.path().join("work");
    let o = filia()
        .args(["check", "--no-config", "--set"])
        .arg(format!("scan.paths=[{:?}]", dir.path().to_string_lossy()))
        .arg("--set")
        .arg(format!("serve.check_dir={:?}", inside.to_string_lossy()))
        .arg(&gif)
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("never writes into a scanned tree"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// Audio is checked by default (owner, 23 Dec 2026): `filia inspect` and
/// `filia check` on a small generated set of clean and hidden-data files.
#[test]
fn audio_files_are_checked_by_default() {
    use filia_testkit::audio::*;
    let t = Tree::new();
    t.write("clean/tone.wav", &wav_clean(1.0));
    t.write("clean/song.mp3", &mp3_clean(30));
    t.write("clean/song.flac", &flac_clean(3));
    t.write("clean/voice.opus", &ogg_clean());
    t.write("clean/song.m4a", &m4a(b"Song"));
    let payload: Vec<u8> = (0..9000u32).map(|i| (i * 7 + 3) as u8 ^ 0x5A).collect();
    t.write(
        "bad/ringtone.wav",
        &wav_with_data(1, 44_100, 16, &base64(&payload)),
    );
    t.write(
        "bad/appended.mp3",
        &[mp3_clean(10), b"<?php system($_GET['c']); ?>".to_vec()].concat(),
    );
    t.write(
        "bad/padding.flac",
        &flac_with(
            2,
            &[],
            &(0..400u32)
                .map(|i| (i * 131 % 251) as u8)
                .collect::<Vec<_>>(),
        ),
    );
    let mut lsb = Vec::new();
    for (i, s) in tone16(70_000, 1, 44_100, 2).iter().enumerate() {
        let b = s.to_le_bytes();
        lsb.extend_from_slice(&[(i * 7 / 3 % 2) as u8, b[0], b[1]]);
    }
    t.write("bad/lsb.wav", &wav_with_data(1, 44_100, 24, &lsb));
    let a = opus_stream(1, 3, &opus_tags("TITLE=a", &[]));
    let b = opus_stream(2, 3, &opus_tags("TITLE=b", &[]));
    let mut pages = vec![a[0].clone(), b[0].clone()];
    pages.extend(a[1..].iter().cloned());
    pages.extend(b[1..].iter().cloned());
    t.write("bad/two.ogg", &pages.concat());

    let o = filia()
        .arg("inspect")
        .arg(t.root())
        .arg("--json")
        .output()
        .unwrap();
    let mut found: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for l in String::from_utf8_lossy(&o.stdout).lines() {
        let v: Value = serde_json::from_str(l).unwrap();
        let p = v["path"].as_str().unwrap().replace('\\', "/");
        let name = p.rsplit("/").take(2).collect::<Vec<_>>();
        let key = format!("{}/{}", name[1], name[0]);
        assert_eq!(v["coverage"]["level"], "full", "{l}");
        let ids = v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["rule"].as_str().unwrap().to_string())
            .collect();
        found.insert(key, ids);
    }
    for f in [
        "tone.wav",
        "song.mp3",
        "song.flac",
        "voice.opus",
        "song.m4a",
    ] {
        // files without findings are not listed
        assert!(
            found
                .get(&format!("clean/{f}"))
                .is_none_or(|v| v.is_empty()),
            "{f}: {found:?}"
        );
    }
    let has = |f: &str, id: &str| {
        found
            .get(&format!("bad/{f}"))
            .is_some_and(|v| v.iter().any(|x| x == id))
    };
    assert!(has("ringtone.wav", "FM-140"), "{found:?}");
    assert!(has("appended.mp3", "FM-011"), "{found:?}");
    assert!(has("padding.flac", "FM-144"), "{found:?}");
    assert!(has("lsb.wav", "FM-143"), "{found:?}");
    assert!(has("two.ogg", "FM-146"), "{found:?}");

    // the single-file check: the samples count in the bitstream row
    let o = filia()
        .args(["check", "--no-config", "--json", "--no-sandbox"])
        .arg(t.path("bad/ringtone.wav"))
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    let r: Value = serde_json::from_slice(&o.stdout).unwrap();
    let c = &r["check"];
    assert_eq!(c["content"], "wav");
    assert_eq!(c["verdict"], "high");
    let row = c["engines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["key"] == "bitstream")
        .unwrap()
        .clone();
    assert_eq!(row["state"], "findings", "{row}");
}

/// `filia sandbox baseline --android` without a folder (the documented default folder) gets
/// past the argument parser: it was refused with "a value is required" (22 Dec 2026). Here it
/// stops at the missing sub-bundles of an empty data folder, as it should.
#[test]
fn sandbox_baseline_android_takes_no_folder() {
    let home = tempfile::tempdir().unwrap();
    for args in [&["--android"][..], &["--android", "."][..]] {
        let o = filia()
            .env("FILIA_HOME", home.path())
            .args([
                "sandbox",
                "baseline",
                "--no-config",
                "--set",
                "sandbox.engine=\"vm\"",
            ])
            .args(args)
            .output()
            .unwrap();
        let e = stderr(&o);
        assert!(!o.status.success());
        assert!(!e.contains("a value is required"), "{e}");
        assert!(!e.contains("unexpected argument"), "{e}");
    }
}
