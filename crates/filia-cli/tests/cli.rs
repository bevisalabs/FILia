//! End-to-end tests: run the real `filia` binary on generated data and check
//! the JSON report it writes.

use filia_testkit::{KIB, Rng, Tree, content, generate_library};
use serde_json::Value;
use std::path::Path;
use std::process::{Command, Output};

fn filia() -> Command {
    Command::new(env!("CARGO_BIN_EXE_filia"))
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
        .args(["-o", "-", "-q", "--min-size", "1KiB", "--threads", "2"])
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
    assert!(String::from_utf8_lossy(&o.stderr).contains("not accessible"));
    assert!(!t.path("r.json").exists(), "no report on failure");

    let o = scan_to(t.root(), &t.path("r.json"), &["--prefix-size", "lots"]);
    assert!(!o.status.success());
    let o = scan_to(t.root(), &t.path("r.json"), &["--prefix-size", "0"]);
    assert!(!o.status.success());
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
    // two separate scans: only their start times differ
    let without_start = |mut v: serde_json::Value| {
        v["started_ns"] = serde_json::Value::Null;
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
fn update_rescans_with_the_previous_folders_and_excludes() {
    let lib = generate_library(31, 1);
    let t = &lib.tree;
    t.age_all(std::time::Duration::from_secs(3600));
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("first.filia");
    let o = scan_to(t.root(), &first, &["-q", "--exclude", "*.log"]);
    assert!(o.status.success(), "{}", stderr(&o));

    t.rename("Downloads/setup (1).exe", "Downloads/setup-renamed.exe");
    t.remove("Desktop/todo.txt");
    t.write("Desktop/new.txt", b"new");

    // no paths: same roots and exclude patterns as the previous scan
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
        .arg("--exclude-from")
        .arg(&list)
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
        &["--exclude", "a[b"],
    );
    assert!(!o.status.success());
    assert!(stderr(&o).contains("a[b"), "{}", stderr(&o));
}

fn watch_cmd(home: &Path, args: &[&str]) -> Output {
    filia()
        .arg("watch")
        .args(args)
        .arg("--home")
        .arg(home)
        .output()
        .unwrap()
}

#[test]
fn watches_are_added_listed_run_and_removed() {
    let lib = generate_library(51, 1);
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let root = lib.tree.root().to_str().unwrap();

    let o = watch_cmd(&home, &["add", "lib", root, "--every", "6h", "-x", "*.log"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let toml = std::fs::read_to_string(home.join("watches/lib.toml")).unwrap();
    assert!(
        toml.contains("every = \"6h\"") && toml.contains("\"*.log\""),
        "{toml}"
    );
    let o = watch_cmd(&home, &["add", "lib", root]);
    assert!(!o.status.success(), "no silent replacement");
    assert!(stderr(&o).contains("--force"));
    let o = watch_cmd(&home, &["add", "bad name", root]);
    assert!(!o.status.success());
    let o = watch_cmd(&home, &["add", "x", root, "--every", "5s"]);
    assert!(
        stderr(&o).contains("shorter than one minute"),
        "{}",
        stderr(&o)
    );

    let o = watch_cmd(&home, &["list"]);
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        out.contains("lib  (every 6h)") && out.contains("not scanned yet"),
        "{out}"
    );

    let o = watch_cmd(&home, &["run", "lib", "-q"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stderr(&o).contains("identical groups"), "{}", stderr(&o));
    let o = watch_cmd(&home, &["run", "--all", "-q"]);
    assert!(
        stderr(&o).contains("changes: 0 new"),
        "second run is a rescan: {}",
        stderr(&o)
    );

    let out = String::from_utf8_lossy(&watch_cmd(&home, &["list"]).stdout).into_owned();
    assert!(
        out.contains("last scan:") && out.contains("result: "),
        "{out}"
    );
    let result = out
        .lines()
        .find_map(|l| l.trim().strip_prefix("result: "))
        .unwrap();
    // the result is a normal result file
    let json = dir.path().join("r.json");
    let o = filia()
        .args(["export", result, "--json"])
        .arg(&json)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(read_report(&json)["stats"]["files"].as_u64().unwrap() > 10);

    let o = watch_cmd(&home, &["remove", "lib"]);
    assert!(o.status.success());
    assert!(home.join("results/lib").exists(), "results are kept");
    let o = watch_cmd(&home, &["run", "lib"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("does not exist"), "{}", stderr(&o));
}

#[test]
fn manager_scans_due_watches_and_serves_them_read_only() {
    use std::io::{BufRead, BufReader, Read, Write};
    let lib = generate_library(52, 1);
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let o = watch_cmd(
        &home,
        &[
            "add",
            "lib",
            lib.tree.root().to_str().unwrap(),
            "--every",
            "1h",
        ],
    );
    assert!(o.status.success(), "{}", stderr(&o));

    let mut child = filia()
        .args([
            "manager",
            "--port",
            "0",
            "--no-open",
            "--poll",
            "1",
            "--home",
        ])
        .arg(&home)
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    let url = loop {
        let l = lines.next().expect("manager exited early").unwrap();
        if let Some(u) = l.strip_prefix("Open: ") {
            break u.to_string();
        }
    };
    // keep draining the log so the manager never blocks on a full pipe
    std::thread::spawn(move || for _ in lines {});
    let rest = url.strip_prefix("http://").unwrap();
    let (host, path) = rest.split_once('/').unwrap();
    let host = host.to_string();
    let request = |path: &str, cookie: Option<&str>| -> String {
        let mut s = std::net::TcpStream::connect(&host).unwrap();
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
    let cookie = login
        .lines()
        .find_map(|l| l.strip_prefix("set-cookie: "))
        .and_then(|c| c.split(';').next())
        .unwrap()
        .to_string();
    assert!(request("api/manager", None).starts_with("HTTP/1.1 401"));

    // the first scan is due at once
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let st = request("api/manager", Some(&cookie));
        if st.contains("\"has_report\":true") {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "no scan: {st}");
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    let ov = request("api/overview?w=lib", Some(&cookie));
    assert!(
        ov.starts_with("HTTP/1.1 200") && ov.contains("\"full_groups\""),
        "{ov}"
    );
    assert!(request("api/overview?w=nope", Some(&cookie)).starts_with("HTTP/1.1 404"));
    assert!(request("api/overview", Some(&cookie)).starts_with("HTTP/1.1 404"));

    // the token is kept: the same URL works after a restart
    let token = std::fs::read_to_string(home.join("manager.token")).unwrap();
    assert!(url.ends_with(token.trim()));
    child.kill().unwrap();
    let _ = child.wait();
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
        .args(["--all-files", "--fail-on", "low"])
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
        let one = run(&["--threads", "1"]);
        assert!(one.matches("FM-001").count() == 40, "{one}");
        assert_eq!(run(&["--threads", "7", "--split-rules"]), one);
        // the benchmark checks every setting against the first pass
        let b = run(&["--benchmark", "--rounds", "1"]);
        assert!(
            b.contains("Benchmark: 80 files") && b.contains("Recommended"),
            "{b}"
        );
        assert!(b.contains("All ") && b.contains("found the same"), "{b}");
    }

    let o = filia().arg("rules").output().unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        out.contains("filia-media@") && out.contains("FM-050"),
        "{out}"
    );
    // a broken extra rules folder is rejected with the file named
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("bad.toml"), "[ruleset]\nname='x'\n").unwrap();
    let o = filia()
        .arg("rules")
        .arg("--rules")
        .arg(dir.path())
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
    // without --inspect: no inspection at all
    assert!(scan_to(lib.tree.root(), &out, &["-q"]).status.success());
    assert!(read_report(&out).get("inspection").is_none());
    let o = scan_to(lib.tree.root(), &out, &["--inspect", "--force"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let err = stderr(&o);
    assert!(
        err.contains("Inspected ") && err.contains("HIGH") && err.contains("invoice.jpg"),
        "{err}"
    );
    let r = read_report(&out);
    let i = &r["inspection"];
    assert!(i["inspected"].as_u64().unwrap() > 10);
    assert!(
        i["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule"] == "FM-001")
    );
    // --rules needs --inspect
    let o = scan_to(lib.tree.root(), &out, &["--rules", "x", "--force"]);
    assert!(!o.status.success());
}

#[test]
fn watches_can_inspect() {
    let t = Tree::new();
    t.write("p/invoice.jpg", DJVU_JPG);
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let o = watch_cmd(
        &home,
        &["add", "w", t.root().to_str().unwrap(), "--inspect"],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    let toml = std::fs::read_to_string(home.join("watches/w.toml")).unwrap();
    assert!(toml.contains("inspect = true"), "{toml}");
    let o = watch_cmd(&home, &["run", "w", "-q"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let hist = std::fs::read_to_string(home.join("results/w/history.jsonl")).unwrap();
    assert!(hist.contains("\"findings\":2"), "{hist}");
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
        .args(["features", "--jsonl", "--open-archives"])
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
