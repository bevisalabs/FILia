use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use filia_core::ScanOptions;
use filia_store::{Store, write_report};
use filia_testkit::generate_library;
use http_body_util::BodyExt;
use tower::ServiceExt;

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const HOST: &str = "127.0.0.1:4321";

struct Fixture {
    _lib: filia_testkit::Library,
    _dir: tempfile::TempDir,
    path: std::path::PathBuf,
}

fn fixture() -> Fixture {
    let lib = generate_library(21, 1);
    let r = filia_core::scan(&[lib.tree.root().to_path_buf()], &ScanOptions::default()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("r.filia");
    write_report(&r, &path).unwrap();
    Fixture {
        _lib: lib,
        _dir: dir,
        path,
    }
}

fn app(f: &Fixture) -> Router {
    filia_web::server::router(
        Store::open(&f.path).unwrap(),
        TOKEN.into(),
        vec![HOST.into()],
    )
}

async fn send(
    app: &Router,
    method: &str,
    uri: &str,
    host: Option<&str>,
    cookie: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(h) = host {
        b = b.header(header::HOST, h);
    }
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    let res = app
        .clone()
        .oneshot(b.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let (parts, body) = res.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    (
        parts.status,
        parts.headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

fn session() -> String {
    format!("other=1; filia_session={TOKEN}")
}

#[tokio::test]
async fn index_is_served_with_strict_headers() {
    let f = fixture();
    let (s, h, body) = send(&app(&f), "GET", "/", Some(HOST), None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("<div id=\"app\">"));
    let csp = h[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
    assert!(csp.contains("default-src 'none'"), "{csp}");
    assert!(csp.contains("script-src 'sha256-"), "{csp}");
    let script_src = csp
        .split(';')
        .find(|d| d.trim().starts_with("script-src"))
        .unwrap();
    assert!(
        !script_src.contains("unsafe"),
        "no unsafe-inline/eval for scripts: {script_src}"
    );
    assert!(csp.contains("frame-ancestors 'none'"));
    assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(h[header::REFERRER_POLICY], "no-referrer");
    assert_eq!(h[header::CACHE_CONTROL], "no-store");
    // nothing is loaded from elsewhere
    assert!(!body.contains("src=\"http") && !body.contains("href=\"http"));
}

#[tokio::test]
async fn api_requires_the_session_cookie() {
    let f = fixture();
    let app = app(&f);
    assert_eq!(
        send(&app, "GET", "/api/overview", Some(HOST), None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let wrong = format!("filia_session={}", "f".repeat(64));
    assert_eq!(
        send(&app, "GET", "/api/overview", Some(HOST), Some(&wrong))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let (s, h, body) = send(&app, "GET", "/api/overview", Some(HOST), Some(&session())).await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        h[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("application/json")
    );
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(v["stats"]["files"].as_u64().unwrap() > 10);
}

#[tokio::test]
async fn auth_sets_a_strict_http_only_cookie() {
    let f = fixture();
    let app = app(&f);
    let (s, _, _) = send(&app, "GET", "/auth?token=nope", Some(HOST), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, h, _) = send(
        &app,
        "GET",
        &format!("/auth?token={TOKEN}"),
        Some(HOST),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_eq!(h[header::LOCATION], "/");
    let c = h[header::SET_COOKIE].to_str().unwrap();
    assert!(
        c.contains("HttpOnly") && c.contains("SameSite=Strict") && c.starts_with("filia_session="),
        "{c}"
    );
}

#[tokio::test]
async fn foreign_host_headers_are_rejected() {
    let f = fixture();
    let app = app(&f);
    for host in [Some("evil.example:4321"), Some("127.0.0.1:9999"), None] {
        let (s, _, _) = send(&app, "GET", "/api/overview", host, Some(&session())).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{host:?}");
        assert_eq!(
            send(&app, "GET", "/", host, None).await.0,
            StatusCode::FORBIDDEN
        );
    }
}

#[tokio::test]
async fn only_reads_are_possible() {
    let f = fixture();
    let app = app(&f);
    for m in ["POST", "PUT", "DELETE", "PATCH"] {
        let (s, _, _) = send(&app, m, "/api/groups", Some(HOST), Some(&session())).await;
        assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED, "{m}");
    }
}

#[tokio::test]
async fn query_endpoints_and_errors() {
    let f = fixture();
    let app = app(&f);
    let c = session();
    let get = |uri: &'static str| {
        let (app, c) = (app.clone(), c.clone());
        async move { send(&app, "GET", uri, Some(HOST), Some(&c)).await }
    };
    let (s, _, b) = get("/api/groups?kind=partial&sort=size&limit=5").await;
    assert_eq!(s, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&b).unwrap();
    assert!(
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|g| g["kind"] == "partial")
    );
    let first = v["items"][0]["id"].as_u64().unwrap();

    let (s, _, b) = send(
        &app,
        "GET",
        &format!("/api/groups/{first}"),
        Some(HOST),
        Some(&c),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(b.contains("\"variants\""));

    assert_eq!(
        get("/api/groups?sort=evil").await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        get("/api/groups?limit=abc").await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(get("/api/groups/abc").await.0, StatusCode::BAD_REQUEST);
    assert_eq!(get("/api/groups/999999").await.0, StatusCode::NOT_FOUND);
    assert_eq!(get("/api/pairs?relation=contains").await.0, StatusCode::OK);
    assert_eq!(get("/api/pairs/0").await.0, StatusCode::OK);
    assert_eq!(get("/api/pairs/999999").await.0, StatusCode::NOT_FOUND);
    assert_eq!(get("/api/issues").await.0, StatusCode::OK);
    let (s, _, b) = get("/api/changes?kind=moved&q=x").await;
    assert_eq!(s, StatusCode::OK);
    assert!(b.contains("\"total\":0"), "not a rescan: no changes");
    assert_eq!(
        get("/api/changes?kind=evil").await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(get("/api/nothing").await.0, StatusCode::NOT_FOUND);
}

#[cfg(unix)]
#[test]
fn export_is_self_contained_and_escapes_file_names() {
    // `<` is not allowed in Windows file names
    let t = filia_testkit::Tree::new();
    // names that would break out of a <script> element if not escaped
    let evil = "x<!--<script>alert(1)<script>.txt";
    t.write(format!("a/{evil}"), b"same content");
    t.write(format!("b/{evil}"), b"same content");
    let r = filia_core::scan(&[t.root().to_path_buf()], &ScanOptions::default()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("r.filia");
    write_report(&r, &path).unwrap();
    let html = filia_web::export_html(&Store::open(&path).unwrap().snapshot().unwrap());

    assert!(
        !html.contains("<script>alert"),
        "file name must not appear as markup"
    );
    let start = html
        .find("<script id=\"filia-data\" type=\"application/json\">")
        .unwrap();
    let body_start = start + html[start..].find('>').unwrap() + 1;
    let body = &html[body_start..body_start + html[body_start..].find("</script>").unwrap()];
    assert!(!body.contains('<'), "no raw '<' inside the data script");
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert!(
        v["groups"][0]["members"][0]["path"]
            .as_str()
            .unwrap()
            .ends_with(evil)
    );

    let csp_start = html.find("Content-Security-Policy").unwrap();
    let csp = &html[csp_start..csp_start + html[csp_start..].find("/>").unwrap()];
    assert!(
        csp.contains("connect-src 'none'"),
        "export never touches the network: {csp}"
    );
    assert!(!html.contains("src=\"http"));
}

#[tokio::test]
async fn real_server_binds_to_loopback_and_shuts_down() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let f = fixture();
    let server = filia_web::Server::bind(&f.path, &filia_web::ServeOptions::default())
        .await
        .unwrap();
    let addr = server.addr();
    assert!(addr.ip().is_loopback());
    let url = server.login_url();
    assert!(url.starts_with(&format!("http://{addr}/auth?token=")));
    assert_eq!(url.rsplit('=').next().unwrap().len(), 64);
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(server.run(async {
        rx.await.ok();
    }));

    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(
        format!("GET /api/overview HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 401"), "{out}");

    tx.send(()).unwrap();
    handle.await.unwrap().unwrap();
}

fn config_record(toml: &str) -> filia_core::ConfigRecord {
    filia_core::ConfigRecord {
        toml: toml.into(),
        sha256: "a".repeat(64),
        inspect_sha256: "b".repeat(64),
        source: filia_core::ConfigSource {
            kind: "file".into(),
            path: Some("/etc/filia/photos.toml".into()),
            sha256: Some("c".repeat(64)),
            overrides: vec!["inspect.open_archives=true".into()],
        },
    }
}

/// The Overview carries what the scan was told to do (the stored
/// configuration) and when it ran; results without a stored configuration
/// (FILia 0.1) still open, with `config: null`.
#[tokio::test]
async fn overview_shows_the_scan_parameters_and_times() {
    let lib = generate_library(22, 1);
    let mut r =
        filia_core::scan(&[lib.tree.root().to_path_buf()], &ScanOptions::default()).unwrap();
    assert!(r.finished_ns >= r.started_ns);
    r.config = Some(config_record(
        "version = 1\n[scan]\npaths = [\"/photos\"]\nexclude = [\"*.tmp\"]\n[inspect]\nenabled = true\ntime_limit = 300\nopen_archives = true\n",
    ));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("r.filia");
    write_report(&r, &path).unwrap();
    let app =
        filia_web::server::router(Store::open(&path).unwrap(), TOKEN.into(), vec![HOST.into()]);
    let (s, _, b) = send(&app, "GET", "/api/overview", Some(HOST), Some(&session())).await;
    assert_eq!(s, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&b).unwrap();
    assert_eq!(v["started_ns"], serde_json::json!(r.started_ns));
    assert_eq!(v["finished_ns"], serde_json::json!(r.finished_ns));
    let c = &v["config"];
    assert_eq!(c["values"]["scan"]["exclude"][0], "*.tmp");
    assert_eq!(c["values"]["inspect"]["open_archives"], true);
    assert_eq!(c["values"]["inspect"]["time_limit"], 300);
    assert_eq!(c["source"]["path"], "/etc/filia/photos.toml");
    assert_eq!(c["source"]["overrides"][0], "inspect.open_archives=true");
    assert!(c["toml"].as_str().unwrap().contains("[inspect]"));
    // the offline export has the same overview
    let html = filia_web::export_html(&Store::open(&path).unwrap().snapshot().unwrap());
    assert!(
        html.contains("open_archives"),
        "the export carries the configuration"
    );

    // a result without a stored configuration
    let f = fixture();
    let (s, _, b) = send(
        &app_single(&f),
        "GET",
        "/api/overview",
        Some(HOST),
        Some(&session()),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&b).unwrap();
    assert_eq!(v["config"], serde_json::Value::Null);
}

/// A rescan replaces the result file; `filia serve` opens the new one.
#[tokio::test]
async fn a_replaced_result_file_is_reopened() {
    let t = filia_testkit::Tree::new();
    t.write("one/x.txt", b"same");
    t.write("two/x.txt", b"same");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("r.filia");
    let scan = || filia_core::scan(&[t.root().to_path_buf()], &ScanOptions::default()).unwrap();
    write_report(&scan(), &path).unwrap();
    let app = filia_web::server::router_with(
        filia_web::SingleReport::open(&path).unwrap(),
        TOKEN.into(),
        vec![HOST.into()],
    );
    let files =
        |b: &str| serde_json::from_str::<serde_json::Value>(b).unwrap()["stats"]["files"].clone();
    let (_, _, b) = send(&app, "GET", "/api/overview", Some(HOST), Some(&session())).await;
    assert_eq!(files(&b), 2);
    t.write("three/x.txt", b"same");
    // written next to it and renamed over it, as a rescan does
    write_report(&scan(), &path).unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (_, _, b) = send(&app, "GET", "/api/overview", Some(HOST), Some(&session())).await;
    assert_eq!(files(&b), 3);
}

fn app_single(f: &Fixture) -> Router {
    app(f)
}

/// The byte comparison reads only files of the report; it finds where a
/// truncated copy ends, and pages through the bytes.
#[tokio::test]
async fn hexdiff_compares_two_files_of_the_report() {
    let f = fixture();
    let store = Store::open(&f.path).unwrap();
    let r = store.load_report().unwrap();
    let id = |suffix: &str| {
        r.files
            .iter()
            .find(|x| x.path.ends_with(suffix))
            .unwrap()
            .id
    };
    let (movie, part) = (
        id("Downloads/holiday.mp4"),
        id("Downloads/holiday.mp4.part"),
    );
    let part_size = r.files[part].size;
    let group = r
        .groups
        .iter()
        .find(|g| g.members.contains(&part) && g.kind == filia_core::MatchKind::Partial)
        .unwrap()
        .id;
    let app = app(&f);
    let c = session();
    let get = |uri: String| {
        let app = app.clone();
        let c = c.clone();
        async move { send(&app, "GET", &uri, Some(HOST), Some(&c)).await }
    };

    let (s, _, body) = get(format!("/api/hexdiff?a={movie}&b={part}")).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["diff"], part_size, "the copy ends there");
    assert_eq!(v["at_end_of_shorter"], true);
    assert_eq!(v["a"]["changed"], false);
    let start = v["start"].as_u64().unwrap();
    assert!(start <= part_size && part_size - start < 80 && start.is_multiple_of(16));
    // B has fewer bytes in the window: it ends inside it
    assert!(v["a_hex"].as_str().unwrap().len() > v["b_hex"].as_str().unwrap().len());

    // a window anywhere, and no further difference after the end
    let (_, _, body) = get(format!("/api/hexdiff?a={movie}&b={part}&at=0&len=32")).await;
    let w: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(w["a_hex"], w["b_hex"]);
    assert_eq!(w["a_hex"].as_str().unwrap().len(), 64);
    let (_, _, body) = get(format!("/api/hexdiff?a={movie}&b={movie}")).await;
    let same: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(same["identical_to_end"], true);

    // only ids of the report; nothing else can be named
    assert_eq!(
        get(format!("/api/hexdiff?a={movie}&b=99999999")).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get("/api/hexdiff?a=../../etc/passwd&b=1".into()).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send(
            &app,
            "GET",
            &format!("/api/hexdiff?a={movie}&b={part}"),
            Some(HOST),
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );

    // which blocks differ: none within the part the copy has
    let (s, _, body) = get(format!("/api/blockdiff?a={movie}&b={part}&block=65536")).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let bd: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(bd["diff_blocks"], serde_json::json!([]));
    assert_eq!(bd["compared_to"], part_size);
    assert_eq!(
        get(format!("/api/blockdiff?a={movie}&b={part}&block=1000"))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );

    // the group as tile maps: its members are always among the tiles
    let (s, _, body) = get(format!("/api/groups/{group}/set")).await;
    assert_eq!(s, StatusCode::OK);
    let gs: serde_json::Value = serde_json::from_str(&body).unwrap();
    let tiles: Vec<u64> = gs["folders"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|f| {
            f["files"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| t["id"].as_u64().unwrap())
        })
        .collect();
    assert!(tiles.contains(&(movie as u64)) && tiles.contains(&(part as u64)));
}

#[tokio::test]
async fn findings_endpoint() {
    let t = filia_testkit::Tree::new();
    t.write(
        "a/invoice.jpg",
        b"AT&TFORM\0\0\x01\0DJVU(metadata \"\\c${system('id')};\")",
    );
    let mut r = filia_core::scan(&[t.root().to_path_buf()], &ScanOptions::default()).unwrap();
    filia_inspect::inspect_report(
        &mut r,
        &filia_inspect::Ruleset::bundled(),
        None,
        &filia_core::NoProgress,
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("r.filia");
    write_report(&r, &path).unwrap();
    let app =
        filia_web::server::router(Store::open(&path).unwrap(), TOKEN.into(), vec![HOST.into()]);
    let c = session();
    let (s, _, body) = send(
        &app,
        "GET",
        "/api/findings?severity=high",
        Some(HOST),
        Some(&c),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["total"], 2);
    assert_eq!(v["items"][0]["rule"], "FM-001");
    let (_, _, ov) = send(&app, "GET", "/api/overview", Some(HOST), Some(&c)).await;
    assert!(ov.contains("\"inspection\":{"));
    assert_eq!(
        send(
            &app,
            "GET",
            "/api/findings?severity=bad",
            Some(HOST),
            Some(&c)
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send(&app, "GET", "/api/findings", Some(HOST), None).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn finding_evidence_shows_the_bytes_behind_a_finding() {
    let t = filia_testkit::Tree::new();
    // a JPEG with PHP in its comment, and a DjVu file named .jpg
    let php = b"<?php system($_GET['c']); ?>";
    let mut jpeg = b"\xFF\xD8\xFF\xFE".to_vec();
    jpeg.extend_from_slice(&((php.len() + 2) as u16).to_be_bytes());
    jpeg.extend_from_slice(php);
    jpeg.extend_from_slice(b"\xFF\xD9");
    t.write("a/comment.jpg", &jpeg);
    t.write(
        "a/invoice.jpg",
        b"AT&TFORM\0\0\x01\0DJVU(metadata \"\\c${system('id')};\")",
    );
    let mut r = filia_core::scan(&[t.root().to_path_buf()], &ScanOptions::default()).unwrap();
    filia_inspect::inspect_report(
        &mut r,
        &filia_inspect::Ruleset::bundled(),
        None,
        &filia_core::NoProgress,
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("r.filia");
    write_report(&r, &path).unwrap();
    let app =
        filia_web::server::router(Store::open(&path).unwrap(), TOKEN.into(), vec![HOST.into()]);
    let c = session();
    let get = |u: String| {
        let (app, c) = (app.clone(), c.clone());
        async move { send(&app, "GET", &u, Some(HOST), Some(&c)).await }
    };
    let (_, _, body) = get("/api/findings?limit=500".into()).await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let items = v["items"].as_array().unwrap();
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();

    let php_hit = items
        .iter()
        .find(|f| f["path"].as_str().unwrap().ends_with("comment.jpg") && f["has_evidence"] == true)
        .unwrap_or_else(|| panic!("no finding with evidence in comment.jpg: {body}"));
    let (s, _, body) = get(format!("/api/findings/{}/evidence", php_hit["id"])).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let e: serde_json::Value = serde_json::from_str(&body).unwrap();
    let ev = &e["evidence"];
    assert_eq!(ev["location"], "JPEG comment");
    // the stored bytes are the whole comment, a copy of the file at offset 6
    assert_eq!(ev["offset"], 6);
    assert_eq!(ev["hex"], hex(php));
    let (start, len) = (ev["start"].as_u64().unwrap(), ev["len"].as_u64().unwrap());
    assert!(len > 0 && start + len <= php.len() as u64);
    // the live window holds the file; the mark points at the match in it
    assert_eq!(e["window"]["start"], 0);
    assert_eq!(e["window"]["hex"], hex(&jpeg));
    assert_eq!(e["mark"], serde_json::json!([6 + start, len]));
    assert_eq!(e["file"]["changed"], false);
    // paging through the file stays bounded
    let (_, _, body) = get(format!(
        "/api/findings/{}/evidence?at=16&len=999999",
        php_hit["id"]
    ))
    .await;
    let e: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(e["window"]["start"], 16);
    assert_eq!(e["window"]["hex"], hex(&jpeg[16..]));

    // the disguised file: its content is the evidence
    let djvu = items
        .iter()
        .find(|f| f["path"].as_str().unwrap().ends_with("invoice.jpg") && f["has_evidence"] == true)
        .unwrap_or_else(|| panic!("no finding with evidence in invoice.jpg: {body}"));
    let (_, _, body) = get(format!("/api/findings/{}/evidence", djvu["id"])).await;
    let e: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(
        e["evidence"]["hex"]
            .as_str()
            .unwrap()
            .starts_with(&hex(b"AT&TFORM")),
        "{body}"
    );

    // a finding that does not exist, and no session
    assert_eq!(
        get("/api/findings/999999/evidence".into()).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(
            &app,
            "GET",
            &format!("/api/findings/{}/evidence", djvu["id"]),
            Some(HOST),
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn live_scan_page_then_its_result() {
    use filia_core::Progress;
    let f = fixture();
    let live = filia_web::Live::new(filia_web::LiveInfo {
        output: f.path.clone(),
        roots: vec!["/data".into()],
        inspect: true,
        sandbox: false,
        config: "built-in defaults".into(),
    });
    let app = filia_web::server::router_live(live.clone(), TOKEN.into(), vec![HOST.into()]);
    // the same session and Host rules as `filia serve`
    let (s, _, _) = send(&app, "GET", "/api/live", Some(HOST), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = send(
        &app,
        "GET",
        "/api/live",
        Some("evil.example:80"),
        Some(&session()),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    live.event(filia_core::Event::PhaseStarted {
        phase: filia_core::Phase::Walk,
        total: 0,
        total_bytes: 0,
    });
    live.event(filia_core::Event::Advanced {
        phase: filia_core::Phase::Walk,
        bytes: 123,
    });
    let (s, _, body) = send(&app, "GET", "/api/live", Some(HOST), Some(&session())).await;
    assert_eq!(s, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["state"], "scanning");
    assert_eq!(v["found_files"], 1);
    assert_eq!(v["found_bytes"], 123);
    assert_eq!(v["roots"][0], "/data");
    assert_eq!(v["phases"][0]["state"], "running");
    assert_eq!(v["phases"].as_array().unwrap().len(), 5);
    assert!(v["duplicates"].is_null());
    // nothing written yet: the result queries wait for it
    for uri in ["/api/overview", "/api/groups", "/api/findings"] {
        let (s, _, _) = send(&app, "GET", uri, Some(HOST), Some(&session())).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{uri}");
    }

    let report = Store::open(&f.path).unwrap().load_report().unwrap();
    live.duplicates(&report);
    live.finding(
        std::path::Path::new("/data/a.gif"),
        &filia_core::Finding {
            file: 0,
            rule: "FM-011".into(),
            severity: filia_core::Severity::High,
            detail: "php".into(),
            offset: None,
            evidence: None,
        },
    );
    let (_, _, body) = send(&app, "GET", "/api/live", Some(HOST), Some(&session())).await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["duplicates"]["full_groups"], report.stats.full_groups);
    assert!(!v["duplicates"]["top"].as_array().unwrap().is_empty());
    assert_eq!(v["findings"]["total"], 1);
    assert_eq!(v["findings"]["by_severity"]["high"], 1);
    assert_eq!(v["findings"]["items"][0]["path"], "/data/a.gif");

    live.writing();
    live.finish(&f.path).unwrap();
    let (_, _, body) = send(&app, "GET", "/api/live", Some(HOST), Some(&session())).await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["state"], "done");
    assert_eq!(v["overall"], 1.0);
    let (s, _, body) = send(&app, "GET", "/api/overview", Some(HOST), Some(&session())).await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("\"stats\""));
}

#[tokio::test]
async fn serve_has_no_live_scan() {
    let f = fixture();
    let (s, _, body) = send(&app(&f), "GET", "/api/live", Some(HOST), Some(&session())).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body, "null");
}

/// A result with phase 5: one spectrogram of the first file (id 1).
fn fixture_with_spectrogram() -> (Fixture, Vec<u8>) {
    use filia_core::{SandboxArtifact, SandboxFile, SandboxPhase};
    let lib = generate_library(22, 1);
    let mut r =
        filia_core::scan(&[lib.tree.root().to_path_buf()], &ScanOptions::default()).unwrap();
    let png = [b"\x89PNG\r\n\x1a\n".as_slice(), &[0, 1, 2, 255, 0x3c]].concat();
    r.sandbox = Some(SandboxPhase {
        select: "in-scope".into(),
        selection: "audio".into(),
        status: "done".into(),
        message: "1 file opened".into(),
        matched: 1,
        files: vec![SandboxFile {
            file: 0,
            reason: "audio".into(),
            outcome: "opened".into(),
            runs: Vec::new(),
            artifacts: vec![SandboxArtifact::png(
                "audio-spectrogram-0.png".into(),
                "audio".into(),
                44100,
                1000,
                png.clone(),
            )],
            android: String::new(),
        }],
        android: None,
    });
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("r.filia");
    write_report(&r, &path).unwrap();
    (
        Fixture {
            _lib: lib,
            _dir: dir,
            path,
        },
        png,
    )
}

async fn get_bytes(
    app: &Router,
    uri: &str,
    cookie: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut b = Request::builder()
        .method("GET")
        .uri(uri)
        .header(header::HOST, HOST);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    let res = app
        .clone()
        .oneshot(b.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let (parts, body) = res.into_parts();
    (
        parts.status,
        parts.headers,
        body.collect().await.unwrap().to_bytes().to_vec(),
    )
}

#[tokio::test]
async fn spectrograms_are_served_by_id_only_as_png_with_a_session() {
    let (f, png) = fixture_with_spectrogram();
    let app = app(&f);
    // no session: refused
    let (s, _, _) = get_bytes(&app, "/api/artifacts/1", None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = get_bytes(&app, "/api/artifacts/1", Some("filia_session=wrong")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // with the session: the bytes, as PNG, never sniffed, never cached
    let (s, h, body) = get_bytes(&app, "/api/artifacts/1", Some(&session())).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body, png);
    assert_eq!(h[header::CONTENT_TYPE], "image/png");
    assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(h[header::CACHE_CONTROL], "no-store");
    assert!(
        h[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("img-src 'self' data:")
    );
    // unknown ids: 404; anything but a number (names, paths, traversal): refused before a lookup
    for uri in ["/api/artifacts/2", "/api/artifacts/0"] {
        let (s, _, _) = get_bytes(&app, uri, Some(&session())).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{uri}");
    }
    for uri in [
        "/api/artifacts/-1",
        "/api/artifacts/audio-spectrogram-0.png",
        "/api/artifacts/..%2F..%2Fetc%2Fpasswd",
        "/api/artifacts/1%2F..%2F2",
        "/api/artifacts/18446744073709551616",
    ] {
        let (s, _, body) = get_bytes(&app, uri, Some(&session())).await;
        assert!(s.is_client_error(), "{uri}: {s}");
        assert!(!body.starts_with(b"\x89PNG"), "{uri}");
    }
    for uri in [
        "/api/artifacts/../artifacts/1",
        "/api/artifacts/1/x",
        "/api/artifacts/",
    ] {
        let (s, _, body) = get_bytes(&app, uri, Some(&session())).await;
        assert!(
            s == StatusCode::NOT_FOUND || s.is_client_error(),
            "{uri}: {s}"
        );
        assert!(!body.starts_with(b"\x89PNG"), "{uri}");
    }
    // read-only: no other method
    let (s, _, _) = send(
        &app,
        "POST",
        "/api/artifacts/1",
        Some(HOST),
        Some(&session()),
    )
    .await;
    assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);
    // the overview names it by id, with its label and axes
    let (s, _, body) = send(&app, "GET", "/api/overview", Some(HOST), Some(&session())).await;
    assert_eq!(s, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let p = &v["sandbox"]["pictures"][0]["items"][0];
    assert_eq!(p["id"], 1);
    assert_eq!(p["rate"], 44100);
    assert!(p.get("data").is_none(), "the server sends no base64: {p}");
}

#[test]
fn export_embeds_spectrograms_as_data_uris() {
    let (f, png) = fixture_with_spectrogram();
    let html = filia_web::export_html(&Store::open(&f.path).unwrap().snapshot().unwrap());
    use base64::Engine as _;
    let uri = format!(
        "data:image/png;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(&png)
    );
    assert!(html.contains(&uri), "the picture is in the page");
    // the export's CSP lets data: pictures show and nothing else load
    let csp_start = html.find("Content-Security-Policy").unwrap();
    let csp = &html[csp_start..csp_start + html[csp_start..].find("/>").unwrap()];
    assert!(csp.contains("img-src data:"), "{csp}");
    assert!(csp.contains("connect-src 'none'"), "{csp}");
}
