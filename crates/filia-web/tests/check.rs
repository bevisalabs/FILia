//! The single-file check of the page: the one endpoint that writes,
//! `POST /api/check`, and its safeguards (loopback, session cookie plus
//! `X-Filia-Token`, matching `Origin`, one raw file), the streaming of a large
//! upload, and the result with its engine rows read through the result API.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use filia_core::{CheckSummary, EngineCounts, EngineRow, EngineState};
use filia_store::write_report;
use filia_web::{CheckHost, CheckJob, CheckLive, CheckSetup, Checker, Checks, HostEngine};
use http_body_util::BodyExt;
use serde_json::Value;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tower::ServiceExt;

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const HOST: &str = "127.0.0.1:4321";
const ORIGIN: &str = "http://127.0.0.1:4321";

/// Stands in for the CLI: scans the upload's folder, records what it got
/// (size and SHA-256 of the stored file) and writes a result with engine rows,
/// among them engines that did not run.
struct Fake {
    /// Hold every check until this is set.
    release: Arc<AtomicBool>,
}

fn sha256_hex(p: &Path) -> String {
    use sha2::Digest;
    let mut f = std::fs::File::open(p).unwrap();
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

impl Checker for Fake {
    fn host(&self) -> CheckHost {
        let na = HostEngine {
            state: EngineState::NotAvailable,
            note: "no engine".into(),
        };
        CheckHost {
            sandbox: na.clone(),
            sandbox_vm: na.clone(),
            yara: HostEngine {
                state: EngineState::NotInstalled,
                note: "none".into(),
            },
            rulesets: vec!["fake@1".into()],
        }
    }

    fn run(&self, job: &CheckJob, live: &CheckLive) -> Result<(), String> {
        live.plan(&[("names", "static", "Name checks")]);
        while !self.release.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
        let root = job.file.parent().unwrap().to_path_buf();
        let mut r = filia_core::scan(&[root], &filia_core::ScanOptions::default())
            .map_err(|e| e.to_string())?;
        assert_eq!(
            r.files.len(),
            1,
            "the upload's folder holds only the upload"
        );
        let rows = vec![
            EngineRow::new("names", "static", "Name checks", EngineState::Clean),
            EngineRow::new("yara", "static", "YARA", EngineState::NotInstalled),
            EngineRow::new("sandbox", "sandbox", "Sandbox", EngineState::NotAvailable),
            EngineRow::new("android", "planned", "Android", EngineState::Planned),
        ];
        for row in &rows {
            live.done(row);
        }
        r.check = Some(CheckSummary {
            name: job.name.clone(),
            file: 0,
            size: std::fs::metadata(&job.file).unwrap().len(),
            sha256: sha256_hex(&job.file),
            content: None,
            extension: None,
            verdict: None,
            counts: EngineCounts::of(&rows),
            engines: rows,
            upload: job.upload.clone(),
            ms: 1,
        });
        write_report(&r, &job.result).map_err(|e| e.to_string())
    }
}

struct Env {
    _dir: tempfile::TempDir,
    work: std::path::PathBuf,
    release: Arc<AtomicBool>,
}

fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().join("work");
    Env {
        _dir: dir,
        work,
        release: Arc::new(AtomicBool::new(true)),
    }
}

fn setup(e: &Env, reserve: u64) -> CheckSetup {
    CheckSetup {
        checker: Arc::new(Fake {
            release: Arc::clone(&e.release),
        }),
        dir: e.work.clone(),
        reserve,
        keep: false,
    }
}

fn app_with(e: &Env, hosts: &[&str], reserve: u64) -> (Router, Arc<Checks>) {
    filia_web::server::router_checks(
        None,
        setup(e, reserve),
        TOKEN.into(),
        hosts.iter().map(|h| h.to_string()).collect(),
    )
    .unwrap()
}

fn app(e: &Env) -> (Router, Arc<Checks>) {
    app_with(e, &[HOST], 0)
}

struct Req<'a> {
    method: &'a str,
    uri: &'a str,
    host: &'a str,
    cookie: bool,
    token: Option<&'a str>,
    origin: Option<&'a str>,
    content_type: Option<&'a str>,
    body: Vec<u8>,
}

impl<'a> Req<'a> {
    fn get(uri: &'a str) -> Self {
        Self {
            method: "GET",
            uri,
            host: HOST,
            cookie: true,
            token: None,
            origin: None,
            content_type: None,
            body: Vec::new(),
        }
    }
    fn upload(uri: &'a str, token: &'a str, body: &[u8]) -> Self {
        Self {
            method: "POST",
            uri,
            host: HOST,
            cookie: true,
            token: Some(token),
            origin: Some(ORIGIN),
            content_type: Some("application/octet-stream"),
            body: body.to_vec(),
        }
    }
}

async fn send(app: &Router, r: Req<'_>) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut b = Request::builder()
        .method(r.method)
        .uri(r.uri)
        .header(header::HOST, r.host);
    if r.cookie {
        b = b.header(header::COOKIE, format!("filia_session={TOKEN}"));
    }
    if let Some(t) = r.token {
        b = b.header("x-filia-token", t);
    }
    if let Some(o) = r.origin {
        b = b.header(header::ORIGIN, o);
    }
    if let Some(c) = r.content_type {
        b = b.header(header::CONTENT_TYPE, c);
    }
    let res = app
        .clone()
        .oneshot(b.body(Body::from(r.body)).unwrap())
        .await
        .unwrap();
    let (parts, body) = res.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes().to_vec();
    (parts.status, parts.headers, bytes)
}

async fn json(app: &Router, uri: &str) -> Value {
    let (s, _, b) = send(app, Req::get(uri)).await;
    assert_eq!(s, StatusCode::OK, "{uri}: {}", String::from_utf8_lossy(&b));
    serde_json::from_slice(&b).unwrap()
}

/// The upload token, as the page reads it.
async fn upload_token(app: &Router) -> String {
    let info = json(app, "/api/check").await;
    assert_eq!(info["upload"], true);
    info["token"].as_str().unwrap().to_string()
}

async fn wait_done(app: &Router, id: &str) -> Value {
    for _ in 0..500 {
        let s = json(app, &format!("/api/check/{id}")).await;
        match s["state"].as_str() {
            Some("done") => return s,
            Some("failed") => panic!("check failed: {s}"),
            _ => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
    panic!("check did not finish");
}

#[tokio::test]
async fn upload_needs_the_token_header() {
    let e = env();
    let (app, checks) = app(&e);
    let token = upload_token(&app).await;
    assert_ne!(token, TOKEN, "the upload token is not the session token");
    // no header
    let mut r = Req::upload("/api/check?name=a.jpg", "", b"x");
    r.token = None;
    let (s, _, b) = send(&app, r).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&b));
    // a wrong one, and the session token in its place
    for t in ["0".repeat(64).as_str(), TOKEN] {
        let (s, _, _) = send(&app, Req::upload("/api/check?name=a.jpg", t, b"x")).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{t}");
    }
    // without the session cookie
    let mut r = Req::upload("/api/check?name=a.jpg", &token, b"x");
    r.cookie = false;
    let (s, _, _) = send(&app, r).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // nothing was stored
    assert!(
        json(&app, "/api/check").await["checks"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(!e.work.exists() || std::fs::read_dir(&e.work).unwrap().next().is_none());
    drop(checks);
}

#[tokio::test]
async fn upload_needs_the_page_origin() {
    let e = env();
    let (app, _c) = app(&e);
    let token = upload_token(&app).await;
    for origin in [
        None,
        Some("http://evil.example"),
        Some("null"),
        Some("http://127.0.0.1:9999"),
        Some("https://127.0.0.1:4321"),
    ] {
        let mut r = Req::upload("/api/check?name=a.jpg", &token, b"x");
        r.origin = origin;
        let (s, _, _) = send(&app, r).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{origin:?}");
    }
}

#[tokio::test]
async fn upload_only_on_a_loopback_host() {
    let e = env();
    // a server bound to a LAN address accepts that Host for viewing
    let lan = "192.168.1.5:8080";
    let (lan_app, _c) = app_with(&e, &[lan], 0);
    let mut r = Req::get("/api/check");
    r.host = lan;
    let (s, _, b) = send(&lan_app, r).await;
    assert_eq!(s, StatusCode::OK);
    let info: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(info["upload"], false);
    assert!(info["token"].is_null(), "no token off loopback");
    let mut r = Req::upload("/api/check?name=a.jpg", "whatever", b"x");
    r.host = lan;
    r.origin = Some("http://192.168.1.5:8080");
    let (s, _, b) = send(&lan_app, r).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&b).contains("loopback"));
    // and an unknown Host is refused before anything else
    let (app, _c) = app(&e);
    let token = upload_token(&app).await;
    let mut r = Req::upload("/api/check?name=a.jpg", &token, b"x");
    r.host = "evil.example:4321";
    let (s, _, _) = send(&app, r).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn upload_is_one_raw_file() {
    let e = env();
    let (app, _c) = app(&e);
    let token = upload_token(&app).await;
    let mut r = Req::upload("/api/check?name=a.jpg", &token, b"--x\r\n");
    r.content_type = Some("multipart/form-data; boundary=x");
    let (s, _, _) = send(&app, r).await;
    assert_eq!(s, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let (s, _, _) = send(&app, Req::upload("/api/check?name=", &token, b"x")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // the other endpoints stay GET only
    let mut r = Req::upload("/api/groups", &token, b"x");
    r.method = "POST";
    let (s, _, _) = send(&app, r).await;
    assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);
    let mut r = Req::upload("/api/check", &token, b"x");
    r.method = "PUT";
    let (s, _, _) = send(&app, r).await;
    assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn a_checked_upload_is_a_result_with_engine_rows() {
    let e = env();
    let (app, checks) = app(&e);
    let token = upload_token(&app).await;
    let name = "../evil\u{202e}gpj.exe";
    let uri = format!(
        "/api/check?name={}&sandbox=0",
        name.bytes()
            .map(|b| format!("%{b:02X}"))
            .collect::<String>()
    );
    let (s, _, b) = send(&app, Req::upload(&uri, &token, b"hello, world")).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{}", String::from_utf8_lossy(&b));
    let started: Value = serde_json::from_slice(&b).unwrap();
    let id = started["id"].as_str().unwrap().to_string();
    assert_eq!(started["size"], 12);
    let st = wait_done(&app, &id).await;
    assert_eq!(st["name"], name, "the name as given");
    assert_eq!(st["sandbox"], false);
    // the result, through the same queries as a scan
    let o = json(&app, &format!("/api/check/{id}/r/overview")).await;
    let c = &o["check"];
    assert_eq!(c["name"], name);
    assert_eq!(c["size"], 12);
    assert_eq!(
        c["sha256"],
        "09ca7e4eaa6e8ae9c7d261167129184883644d07dfba7cbfbc4c8a2e08360d5b"
    );
    let rows = c["engines"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[1]["state"], "not-installed");
    // not-installed, not-available and planned engines are never counted as clean
    assert_eq!(c["counts"]["clean"], 1);
    assert_eq!(c["counts"]["not_run"], 2);
    assert_eq!(c["counts"]["total"], 3);
    assert_eq!(o["stats"]["files"], 1);
    // the stored name never leaves its folder
    let (s, _, _) = send(&app, Req::get(&format!("/api/check/{id}/r/issues"))).await;
    assert_eq!(s, StatusCode::OK);
    // the uploaded file is gone after the check; the result can be downloaded
    let dir = e.work.join(&id);
    assert!(!dir.join("file").exists(), "upload deleted after the check");
    assert!(dir.join("result.filia").is_file());
    let (s, h, body) = send(&app, Req::get(&format!("/api/check/{id}/result.filia"))).await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        h[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .starts_with("attachment;")
    );
    assert!(body.starts_with(b"SQLite format 3\0"));
    // unknown checks and results that do not exist yet
    let (s, _, _) = send(&app, Req::get("/api/check/nope")).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = send(&app, Req::get("/api/check/nope/r/overview")).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // the work folder goes with the server
    drop(app);
    drop(checks);
    assert!(!dir.exists(), "check folder removed when the server stops");
}

#[tokio::test]
async fn one_check_at_a_time_and_no_result_before_it_is_done() {
    let e = env();
    e.release.store(false, Ordering::SeqCst);
    let (app, _c) = app(&e);
    let token = upload_token(&app).await;
    let (s, _, b) = send(&app, Req::upload("/api/check?name=a.bin", &token, b"a")).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let id = serde_json::from_slice::<Value>(&b).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (s, _, _) = send(&app, Req::upload("/api/check?name=b.bin", &token, b"b")).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _, _) = send(&app, Req::get(&format!("/api/check/{id}/r/overview"))).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    let (s, _, _) = send(&app, Req::get(&format!("/api/check/{id}/result.filia"))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    e.release.store(true, Ordering::SeqCst);
    wait_done(&app, &id).await;
    let (s, _, _) = send(&app, Req::upload("/api/check?name=b.bin", &token, b"b")).await;
    assert_eq!(s, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn the_temp_space_guard_stops_an_upload_and_says_so() {
    let e = env();
    // no disk has this much free: the guard stops at once
    let (app, _c) = app_with(&e, &[HOST], u64::MAX / 2);
    let token = upload_token(&app).await;
    let (s, _, b) = send(
        &app,
        Req::upload("/api/check?name=big.iso", &token, &[7u8; 5000]),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let id = serde_json::from_slice::<Value>(&b).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let st = wait_done(&app, &id).await;
    assert_eq!(st["upload"]["sent"], 5000);
    assert_eq!(st["upload"]["stored"], 0);
    assert!(
        st["upload"]["stopped"]
            .as_str()
            .unwrap()
            .contains("serve.check_reserve")
    );
    let o = json(&app, &format!("/api/check/{id}/r/overview")).await;
    assert!(o["check"]["upload"]["stopped"].is_string());
}

/// A real server on a loopback port, and a 96 MiB upload sent in chunks
/// (HTTP/1.1 chunked transfer): stored complete, byte for byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_large_upload_is_streamed_without_truncation() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let e = env();
    let opts = filia_web::ServeOptions {
        check: Some(setup(&e, 0)),
        token: Some(TOKEN.into()),
        ..Default::default()
    };
    let server = filia_web::Server::bind_checks(&opts).await.unwrap();
    let addr = server.addr();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let run = tokio::spawn(server.run(async {
        let _ = stopped.await;
    }));
    let host = addr.to_string();
    let cookie = format!("filia_session={TOKEN}");
    let raw_get = |path: String| {
        let (host, cookie) = (host.clone(), cookie.clone());
        async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(
                format!(
                    "GET {path} HTTP/1.1\r\nHost: {host}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            let text = String::from_utf8_lossy(&out).into_owned();
            let body = text
                .split_once("\r\n\r\n")
                .map(|x| x.1)
                .unwrap_or("")
                .to_string();
            (text, body)
        }
    };
    let (_, info) = raw_get("/api/check".into()).await;
    let info: Value = serde_json::from_str(&info).unwrap();
    let token = info["token"].as_str().unwrap().to_string();

    // 96 MiB of generated bytes, sent in 1 MiB chunks
    const CHUNK: usize = 1 << 20;
    const CHUNKS: usize = 96;
    use sha2::Digest;
    let mut expect = sha2::Sha256::new();
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(
        format!(
            "POST /api/check?name=big.bin&sandbox=0 HTTP/1.1\r\nHost: {host}\r\nCookie: {cookie}\r\nX-Filia-Token: {token}\r\nOrigin: http://{host}\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut chunk = vec![0u8; CHUNK];
    for _ in 0..CHUNKS {
        for w in chunk.as_chunks_mut::<8>().0 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *w = x.to_le_bytes();
        }
        expect.update(&chunk);
        s.write_all(format!("{CHUNK:x}\r\n").as_bytes())
            .await
            .unwrap();
        s.write_all(&chunk).await.unwrap();
        s.write_all(b"\r\n").await.unwrap();
    }
    s.write_all(b"0\r\n\r\n").await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out);
    assert!(text.starts_with("HTTP/1.1 202"), "{text}");
    let body: Value = serde_json::from_str(text.split_once("\r\n\r\n").unwrap().1).unwrap();
    let want: String = expect
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let total = (CHUNK * CHUNKS) as u64;
    assert_eq!(body["size"], total);
    assert_eq!(body["sha256"], want.as_str());
    let id = body["id"].as_str().unwrap().to_string();
    // the checker saw the whole file
    let mut done = None;
    for _ in 0..1000 {
        let (_, st) = raw_get(format!("/api/check/{id}")).await;
        let st: Value = serde_json::from_str(&st).unwrap();
        if st["state"] == "done" {
            done = Some(st);
            break;
        }
        assert_ne!(st["state"], "failed", "{st}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(done.is_some(), "the check finished");
    let (_, o) = raw_get(format!("/api/check/{id}/r/overview")).await;
    let o: Value = serde_json::from_str(&o).unwrap();
    assert_eq!(o["check"]["size"], total);
    assert_eq!(o["check"]["sha256"], want.as_str());
    assert_eq!(o["check"]["upload"]["stored"], total);
    assert!(o["check"]["upload"]["stopped"].is_null());
    let _ = stop.send(());
    run.await.unwrap().unwrap();
    assert!(
        !e.work.join(&id).exists(),
        "cleaned up when the server stopped"
    );
}

#[tokio::test]
async fn the_page_keeps_form_action_none() {
    let e = env();
    let (app, _c) = app(&e);
    let mut r = Req::get("/");
    r.cookie = false;
    let (s, h, _) = send(&app, r).await;
    assert_eq!(s, StatusCode::OK);
    let csp = h[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
    assert!(csp.contains("form-action 'none'"), "{csp}");
    assert!(csp.contains("connect-src 'self'"), "{csp}");
}
