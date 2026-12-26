//! `filia models`: bundle on an "online" machine (a local HTTP server stands
//! in for the original source), install offline, and use the installed YARA
//! rule set in `filia inspect`.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output};

const RULE: &str =
    r#"rule filia_test_marker { strings: $a = "FILIA-YARA-TEST-MARKER" condition: $a }"#;

fn filia(models: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_filia"));
    c.env("FILIA_MODELS", models);
    for k in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        c.env_remove(k);
    }
    c
}

fn ok(o: &Output) -> String {
    let out = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(o.status.success(), "{out}");
    out
}

/// Serves `files` (path, body) over plain HTTP on localhost.
fn serve(files: Vec<(&'static str, Vec<u8>)>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
            let resp = match files.iter().find(|(p, _)| *p == path) {
                Some((_, b)) => {
                    let mut r = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        b.len()
                    )
                    .into_bytes();
                    r.extend_from_slice(b);
                    r
                }
                None => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_vec(),
            };
            let _ = s.write_all(&resp);
        }
    });
    format!("http://{addr}")
}

#[test]
fn bundle_install_and_use_a_yara_rule_set() {
    let dir = tempfile::tempdir().unwrap();
    let rule = RULE.as_bytes().to_vec();
    let (sha, n) = filia_models::sha256_of(&mut rule.as_slice()).unwrap();
    let base = serve(vec![
        ("/sets/test.yar", rule),
        (
            "/LICENSE",
            b"Permission is hereby granted, free of charge".to_vec(),
        ),
    ]);
    let manifest = dir.path().join("models.toml");
    std::fs::write(
        &manifest,
        format!(
            "[[model]]\nid = \"test-rules\"\nrole = \"yara-rules\"\nurl = \"{base}/sets/test.yar\"\nsha256 = \"{sha}\"\nbytes = {n}\nlicence = \"MIT\"\nlicence_url = \"{base}/LICENSE\"\n"
        ),
    )
    .unwrap();
    let online = dir.path().join("online-models");
    let offline = dir.path().join("offline-models");
    let tar = dir.path().join("bundle.tar");

    // without accepting the licence (no terminal): refused
    let o = filia(&online)
        .args(["models", "bundle", "--manifest"])
        .arg(&manifest)
        .arg("--out")
        .arg(&tar)
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("--accept-licences test-rules"));

    let out = ok(&filia(&online)
        .args([
            "models",
            "bundle",
            "--accept-licences",
            "test-rules",
            "--manifest",
        ])
        .arg(&manifest)
        .arg("--out")
        .arg(&tar)
        .output()
        .unwrap());
    assert!(out.contains("added (SHA-256 checked)"), "{out}");

    // the offline machine: checked against the same manifest
    let out = ok(&filia(&offline)
        .args(["models", "install"])
        .arg(&tar)
        .arg("--manifest")
        .arg(&manifest)
        .output()
        .unwrap());
    assert!(out.contains("installed test-rules"), "{out}");
    assert!(offline.join("test-rules/LICENCE.txt").is_file());
    assert!(
        std::fs::read_to_string(offline.join("acceptance.log"))
            .unwrap()
            .contains("accepted by --accept-licences")
    );
    let out = ok(&filia(&offline).args(["models", "list"]).output().unwrap());
    assert!(
        out.contains("test-rules") && out.contains("installed"),
        "{out}"
    );

    // the bundle against FILia's own manifest (which doesn't list it): refused
    let o = filia(&dir.path().join("third"))
        .args(["models", "install"])
        .arg(&tar)
        .output()
        .unwrap();
    assert!(!o.status.success());

    // inspect uses the installed set
    let photos = dir.path().join("photos");
    std::fs::create_dir(&photos).unwrap();
    let mut jpg = b"\xFF\xD8\xFF\xFE\x00\x20FILIA-YARA-TEST-MARKER in a comment".to_vec();
    jpg.extend_from_slice(b"\xFF\xD9");
    std::fs::write(photos.join("a.jpg"), &jpg).unwrap();
    std::fs::write(photos.join("b.jpg"), b"\xFF\xD8\xFF\xD9").unwrap();
    let o = filia(&offline)
        .arg("inspect")
        .arg(&photos)
        .output()
        .unwrap();
    let out = ok(&o);
    if cfg!(feature = "yara") {
        assert!(out.contains("FM-080"), "{out}");
        assert!(
            out.contains("YARA rule filia_test_marker from the rule set test-rules"),
            "{out}"
        );
        assert_eq!(out.matches("FM-080").count(), 1, "{out}");
        assert!(out.contains("yara:test-rules"), "{out}");
    }
    let inspect_with = |set: &str| {
        filia(&offline)
            .args(["inspect", "--no-config", "--set", set])
            .arg(&photos)
            .output()
            .unwrap()
    };
    // [inspect.yara]: off, or only the named sets
    let out = ok(&inspect_with("inspect.yara.enabled=false"));
    assert!(!out.contains("FM-080"), "{out}");
    let o = inspect_with("inspect.yara.rulesets=[\"test-rules\"]");
    if cfg!(feature = "yara") {
        let out = ok(&o);
        assert!(out.contains("FM-080"), "{out}");
    } else {
        assert!(!o.status.success());
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains("built without the YARA engine"), "{err}");
    }
    // a named set that is not installed stops before anything is read
    let o = inspect_with("inspect.yara.rulesets=[\"nope\"]");
    assert!(!o.status.success());
    if cfg!(feature = "yara") {
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(
            err.contains("inspect.yara.rulesets: nope is not installed"),
            "{err}"
        );
    }

    // the bundle used directly, on a machine where nothing is installed
    let empty = dir.path().join("nothing-installed");
    let o = filia(&empty)
        .arg("inspect")
        .arg(&photos)
        .arg("--set")
        .arg(format!("inspect.models={}", toml_path(&tar)))
        .arg("--set")
        .arg(format!("inspect.models_manifest={}", toml_path(&manifest)))
        .output()
        .unwrap();
    let out = ok(&o);
    assert!(out.contains("(not installed)"), "{out}");
    if cfg!(feature = "yara") {
        assert_eq!(out.matches("FM-080").count(), 1, "{out}");
    }
    assert!(
        !empty.exists(),
        "nothing may be written to the model folder"
    );
    // ... and refused against FILia's own manifest, which does not list it
    let o = filia(&empty)
        .arg("inspect")
        .arg(&photos)
        .arg("--set")
        .arg(format!("inspect.models={}", toml_path(&tar)))
        .output()
        .unwrap();
    assert!(!o.status.success());

    // a changed file is not used
    std::fs::write(
        offline.join("test-rules/test.yar"),
        "rule x { condition: true }",
    )
    .unwrap();
    let out = ok(&filia(&offline)
        .arg("inspect")
        .arg(&photos)
        .output()
        .unwrap());
    assert!(!out.contains("FM-080"), "{out}");
    if cfg!(feature = "yara") {
        let o = inspect_with("inspect.yara.rulesets=[\"test-rules\"]");
        assert!(!o.status.success());
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(
            err.contains("test-rules changed since it was installed"),
            "{err}"
        );
    }
}

/// A path as a TOML string for `--set` (a literal string: Windows backslashes
/// stay as they are).
fn toml_path(p: &std::path::Path) -> String {
    format!("'{}'", p.display())
}

#[test]
fn bundle_only_the_chosen_types() {
    let dir = tempfile::tempdir().unwrap();
    let a = b"decoder weights".to_vec();
    let b = b"non-commercial weights".to_vec();
    let c = b"rule x { condition: false }".to_vec();
    let h = |v: &Vec<u8>| filia_models::sha256_of(&mut v.as_slice()).unwrap();
    let ((ha, na), (hb, nb), (hc, nc)) = (h(&a), h(&b), h(&c));
    let base = serve(vec![
        ("/a.onnx", a),
        ("/b.pt", b),
        ("/c.yar", c),
        ("/LICENSE", b"licence text".to_vec()),
    ]);
    let entry = |id: &str, file: &str, sha: &str, n: u64, extra: &str| {
        format!(
            "[[model]]\nid = \"{id}\"\nrole = \"r-{id}\"\nurl = \"{base}/{file}\"\nsha256 = \"{sha}\"\nbytes = {n}\nlicence = \"L\"\nlicence_url = \"{base}/LICENSE\"\n{extra}\n"
        )
    };
    let manifest = dir.path().join("models.toml");
    std::fs::write(
        &manifest,
        [
            entry(
                "wm-a",
                "a.onnx",
                &ha,
                na,
                "category = \"watermark-decoder\"",
            ),
            entry(
                "wm-nc",
                "b.pt",
                &hb,
                nb,
                "category = \"watermark-decoder\"\nlicence_class = \"non-commercial\"",
            ),
            entry("rules", "c.yar", &hc, nc, "category = \"yara-rules\""),
        ]
        .concat(),
    )
    .unwrap();
    let models = dir.path().join("m");
    let tar = dir.path().join("wm.tar");
    let bundle = |types: &str| {
        filia(&models)
            .args([
                "models",
                "bundle",
                "--accept-licences",
                "all",
                "--types",
                types,
                "--manifest",
            ])
            .arg(&manifest)
            .arg("--out")
            .arg(&tar)
            .output()
            .unwrap()
    };
    let out = ok(&bundle("watermark-decoder"));
    assert!(out.contains("2 item(s)"), "{out}");
    assert!(out.contains("wm-nc: non-commercial"), "{out}");
    assert!(
        out.contains("never use it in a paid or hosted service"),
        "{out}"
    );
    assert!(!out.contains("rules  ("), "{out}");
    let out = ok(&filia(&models)
        .args(["models", "install"])
        .arg(&tar)
        .arg("--manifest")
        .arg(&manifest)
        .output()
        .unwrap());
    assert!(
        out.contains("installed wm-a") && out.contains("installed wm-nc"),
        "{out}"
    );
    assert!(!out.contains("installed rules"), "{out}");
    let out = ok(&filia(&models)
        .args(["models", "list", "--manifest"])
        .arg(&manifest)
        .output()
        .unwrap());
    assert!(
        out.lines().any(|l| l.contains("wm-nc")
            && l.contains("watermark-decoder")
            && l.contains("non-commercial")),
        "{out}"
    );

    // an unknown type names the known ones
    let o = bundle("audio");
    assert!(!o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("no type \"audio\"") && err.contains("yara-rules"),
        "{err}"
    );
}

/// The owner's own model next to a manifest (models/m6/manifest.toml, the
/// template of this repository): fill in the hash, bundle without any
/// network, install offline (owner, 21 Dec 2026).
#[test]
fn bundle_and_install_a_local_model_from_the_m6_template() {
    let dir = tempfile::tempdir().unwrap();
    let m6 = dir.path().join("m6");
    std::fs::create_dir(&m6).unwrap();
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../models/m6");
    for f in ["manifest.toml", "LICENCE.txt"] {
        std::fs::copy(repo.join(f), m6.join(f)).unwrap();
    }
    let manifest = m6.join("manifest.toml");
    let models = dir.path().join("installed");
    // the template before the model is there: fill says which file is missing
    let o = filia(&models)
        .args(["models", "fill"])
        .arg(&manifest)
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("model.onnx"));
    std::fs::write(m6.join("model.onnx"), b"not really an onnx file").unwrap();
    let out = ok(&filia(&models)
        .args(["models", "fill"])
        .arg(&manifest)
        .output()
        .unwrap());
    let (sha, n) = filia_models::sha256_file(&m6.join("model.onnx")).unwrap();
    assert!(out.contains(&sha) && out.contains("m6-v2"), "{out}");
    // (a CRLF checkout on Windows keeps its line endings)
    let text = std::fs::read_to_string(&manifest)
        .unwrap()
        .replace("\r\n", "\n");
    assert!(text.contains(&format!("sha256 = \"{sha}\"\nbytes = {n}\n")));
    assert!(text.starts_with("# FILia's own M6"), "comments are kept");
    // bundle: no server, no proxy; the licence text comes from the folder
    let tar = dir.path().join("m6.tar");
    let out = ok(&filia(&models)
        .args(["models", "bundle", "--manifest"])
        .arg(&manifest)
        .args([
            "--types",
            "steganalysis",
            "--accept-licences",
            "all",
            "--out",
        ])
        .arg(&tar)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap());
    assert!(
        out.contains("local file") && out.contains("1 item(s)"),
        "{out}"
    );
    assert!(
        out.contains("filia models install") && out.contains(" --manifest "),
        "{out}"
    );
    // install offline, checked against the same manifest
    let out = ok(&filia(&models)
        .args(["models", "install"])
        .arg(&tar)
        .arg("--manifest")
        .arg(&manifest)
        .output()
        .unwrap());
    assert!(out.contains("installed m6-v2"), "{out}");
    assert!(models.join("m6-v2/model.onnx").is_file());
    let lic = std::fs::read_to_string(models.join("m6-v2/LICENCE.txt")).unwrap();
    assert!(lic.contains("CC BY 2.0") && lic.contains("UNCALIBRATED"));
    let inst = std::fs::read_to_string(models.join("installed.toml")).unwrap();
    assert!(
        inst.contains("url = \"file:model.onnx\"") && inst.contains("category = \"steganalysis\"")
    );
    let out = ok(&filia(&models)
        .args(["models", "list", "--manifest"])
        .arg(&manifest)
        .output()
        .unwrap());
    assert!(
        out.lines().any(|l| l.starts_with("m6-v2")
            && l.contains("steganalysis")
            && l.ends_with("installed")),
        "{out}"
    );
    // a different model.onnx: refused, with the hint to fill in again
    std::fs::write(m6.join("model.onnx"), b"another export").unwrap();
    let o = filia(&models)
        .args(["models", "bundle", "--manifest"])
        .arg(&manifest)
        .args(["--accept-licences", "all", "--out"])
        .arg(dir.path().join("x.tar"))
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("filia models fill"));
}
