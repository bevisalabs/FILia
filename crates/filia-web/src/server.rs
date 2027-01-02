//! Local, read-only HTTP server for one result file (`filia serve`). When the
//! file is replaced (a scheduled `filia scan --rescan`), the next request
//! after at most a second opens the new one.
//!
//! Security model:
//! * binds to loopback by default; every request must carry a `Host` header
//!   naming the bound address (blocks DNS-rebinding attacks from web pages),
//! * a random 256-bit session token, handed over once via `/auth?token=…` and
//!   then kept in an `HttpOnly; SameSite=Strict` cookie (other local users and
//!   other web sites cannot read the API),
//! * GET only, except the single-file upload `POST /api/check` ([`crate::check`],
//!   ARCHITECTURE section 0.2 and 8: loopback, cookie plus `X-Filia-Token`, matching
//!   `Origin`, one file into FILia's own work folder); result files are opened
//!   read-only and the scanned files are never touched,
//! * strict Content-Security-Policy with hashed scripts, no external sources.

use crate::check::{CheckJob, CheckSetup, Checks};
use crate::evidence::{self, EvidenceQuery, FileWindow, FindingEvidence, StoredBytes};
use crate::hexdiff::{self, BlockDiff, BlockQuery, HexDiff, HexQuery, HexSide};
use crate::live::Live;
use crate::page::{INDEX_HTML, server_csp};
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path as UrlPath, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::{Json, Router};
use filia_core::Upload;
use filia_store::Store;
use filia_store::view::{ChangeQuery, FindingQuery, GroupQuery, PairQuery, SetQuery, SetRootQuery};
use serde::Deserialize;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

const COOKIE: &str = "filia_session";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Store(#[from] filia_store::Error),
    #[error("cannot listen on {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        source: std::io::Error,
    },
    #[error("server error: {0}")]
    Io(#[from] std::io::Error),
    #[error("no secure random numbers available: {0}")]
    Random(String),
}

#[derive(Debug, Clone)]
pub struct ServeOptions {
    pub bind: IpAddr,
    /// 0 = pick a free port.
    pub port: u16,
    /// Session token; `None` = a new random one.
    pub token: Option<String>,
    /// The single-file check (upload); `None`: the page cannot check files.
    pub check: Option<CheckSetup>,
}

impl Default for ServeOptions {
    fn default() -> Self {
        Self {
            bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 0,
            token: None,
            check: None,
        }
    }
}

/// A result file shared by concurrent requests.
pub type SharedStore = Arc<Mutex<Store>>;

/// What identifies the file at a path: replaced by a rename, it changes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Identity {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    inode: (u64, u64),
}

fn identity(path: &Path) -> Option<Identity> {
    let m = std::fs::metadata(path).ok()?;
    Some(Identity {
        len: m.len(),
        modified: m.modified().ok(),
        #[cfg(unix)]
        inode: {
            use std::os::unix::fs::MetadataExt;
            (m.dev(), m.ino())
        },
    })
}

/// How often the file's identity is checked, at most.
const RECHECK: Duration = Duration::from_secs(1);

struct Current {
    store: SharedStore,
    identity: Option<Identity>,
    checked: Instant,
}

/// The single result file of `filia serve`. With a path, it is opened again
/// when the file at that path is replaced (checked at most once a second).
pub struct SingleReport {
    path: Option<PathBuf>,
    current: Mutex<Current>,
}

impl SingleReport {
    /// A store that is never reopened.
    pub fn fixed(store: Store) -> Self {
        Self {
            path: None,
            current: Mutex::new(Current {
                store: Arc::new(Mutex::new(store)),
                identity: None,
                checked: Instant::now(),
            }),
        }
    }

    /// Opens `path`; reopens it when it is replaced.
    pub fn open(path: &Path) -> Result<Self, Error> {
        let identity = identity(path);
        let store = Store::open_replaceable(path)?;
        Ok(Self {
            path: Some(path.to_path_buf()),
            current: Mutex::new(Current {
                store: Arc::new(Mutex::new(store)),
                identity,
                checked: Instant::now(),
            }),
        })
    }

    /// The store, reopened first if the file was replaced. If the new file
    /// cannot be opened (yet), the old one is kept.
    pub fn store(&self) -> SharedStore {
        let mut c = self.current.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(path) = &self.path
            && c.checked.elapsed() >= RECHECK
        {
            c.checked = Instant::now();
            let now = identity(path);
            if now.is_some()
                && now != c.identity
                && let Ok(store) = Store::open_replaceable(path)
            {
                c.store = Arc::new(Mutex::new(store));
                c.identity = now;
            }
        }
        Arc::clone(&c.store)
    }
}

/// What the server shows: one result file, or a scan that is running and
/// then its result (`filia scan --serve`).
enum Source {
    Report(SingleReport),
    Live(Live),
    /// Only single-file checks (`filia check FILE --serve`).
    Checks,
}

struct AppState {
    source: Source,
    token: String,
    /// Accepted `Host` header values.
    hosts: Vec<String>,
    checks: Option<Arc<Checks>>,
}

/// A bound, not yet running server.
pub struct Server {
    listener: tokio::net::TcpListener,
    router: Router,
    addr: SocketAddr,
    token: String,
    checks: Option<Arc<Checks>>,
}

/// A new random session token (256 bit, hex).
pub fn random_token() -> Result<String, Error> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| Error::Random(e.to_string()))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

fn allowed_hosts(addr: SocketAddr) -> Vec<String> {
    let port = addr.port();
    let mut v = vec![format!("{addr}")];
    if addr.ip().is_loopback() {
        v.push(format!("localhost:{port}"));
        v.push(format!("127.0.0.1:{port}"));
        v.push(format!("[::1]:{port}"));
    }
    v
}

impl AppState {
    /// The result file, if there is one yet.
    fn store(&self) -> Option<SharedStore> {
        match &self.source {
            Source::Report(r) => Some(r.store()),
            Source::Live(l) => l.result().map(SingleReport::store),
            Source::Checks => None,
        }
    }
}

/// The answer while a scan runs and nothing is written yet.
fn not_yet() -> Response {
    not_yet_text("the scan is still running: the result is shown when it is written")
}

fn not_yet_text(msg: &'static str) -> Response {
    (StatusCode::SERVICE_UNAVAILABLE, msg).into_response()
}

impl Server {
    /// Opens the result file and binds the listener.
    pub async fn bind(report: &Path, opts: &ServeOptions) -> Result<Self, Error> {
        let reports = SingleReport::open(report)?;
        Self::bind_source(Source::Report(reports), opts).await
    }

    /// Binds the listener for the live page of a running scan
    /// (`filia scan --serve`); once [`Live::finish`] is called it shows the
    /// result like [`Server::bind`].
    pub async fn bind_live(live: Live, opts: &ServeOptions) -> Result<Self, Error> {
        Self::bind_source(Source::Live(live), opts).await
    }

    /// Binds the listener for single-file checks only (`filia check FILE
    /// --serve`); start the check with [`Server::checks`].
    pub async fn bind_checks(opts: &ServeOptions) -> Result<Self, Error> {
        Self::bind_source(Source::Checks, opts).await
    }

    /// The single-file checks of this server (with [`ServeOptions::check`]).
    pub fn checks(&self) -> Option<&Arc<Checks>> {
        self.checks.as_ref()
    }

    async fn bind_source(source: Source, opts: &ServeOptions) -> Result<Self, Error> {
        let addr = SocketAddr::new(opts.bind, opts.port);
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|source| Error::Bind { addr, source })?;
        let addr = listener.local_addr()?;
        let token = match &opts.token {
            Some(t) => t.clone(),
            None => random_token()?,
        };
        let hosts = allowed_hosts(addr);
        let checks = opts
            .check
            .clone()
            .map(|c| Checks::new(c, token.clone(), hosts.clone()).map(Arc::new))
            .transpose()?;
        let router = app(source, token.clone(), hosts, checks.clone());
        Ok(Self {
            listener,
            router,
            addr,
            token,
            checks,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// URL that logs the browser in (sets the session cookie) and opens the UI.
    pub fn login_url(&self) -> String {
        format!("http://{}/auth?token={}", self.addr, self.token)
    }

    /// Serves until `shutdown` completes.
    pub async fn run(
        self,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), Error> {
        axum::serve(self.listener, self.router)
            .with_graceful_shutdown(shutdown)
            .await?;
        Ok(())
    }
}

/// The application for one result file; public for tests.
pub fn router(store: Store, token: String, hosts: Vec<String>) -> Router {
    router_with(SingleReport::fixed(store), token, hosts)
}

/// The application for a result file that may be reopened; public for tests.
pub fn router_with(report: SingleReport, token: String, hosts: Vec<String>) -> Router {
    app(Source::Report(report), token, hosts, None)
}

/// The application of one check's result, reached through `/api/check/{id}/r/`.
pub(crate) fn report_app(report: SingleReport, token: String, hosts: Vec<String>) -> Router {
    app(Source::Report(report), token, hosts, None)
}

/// The application for a running scan (`filia scan --serve`); public for tests.
pub fn router_live(live: Live, token: String, hosts: Vec<String>) -> Router {
    app(Source::Live(live), token, hosts, None)
}

/// The application with single-file checks, showing `report` (or only the
/// checks); public for tests.
pub fn router_checks(
    report: Option<Store>,
    setup: CheckSetup,
    token: String,
    hosts: Vec<String>,
) -> Result<(Router, Arc<Checks>), Error> {
    let checks = Arc::new(Checks::new(setup, token.clone(), hosts.clone())?);
    let source = match report {
        Some(s) => Source::Report(SingleReport::fixed(s)),
        None => Source::Checks,
    };
    Ok((app(source, token, hosts, Some(checks.clone())), checks))
}

fn app(source: Source, token: String, hosts: Vec<String>, checks: Option<Arc<Checks>>) -> Router {
    let state = Arc::new(AppState {
        source,
        token,
        hosts,
        checks,
    });
    let api = Router::new()
        .route(
            "/check",
            get(check_info)
                .post(upload)
                .layer(DefaultBodyLimit::disable()),
        )
        .route("/check/{id}", get(check_status))
        .route("/check/{id}/result.filia", get(check_download))
        .route("/check/{id}/r/{*rest}", get(check_result))
        .route("/live", get(live))
        .route("/overview", get(overview))
        .route("/groups", get(groups))
        .route("/groups/{id}", get(group))
        .route("/pairs", get(pairs))
        .route("/pairs/{id}", get(pair))
        .route("/issues", get(issues))
        .route("/changes", get(changes))
        .route("/sets", get(set_roots))
        .route("/sets/{id}", get(folder_set))
        .route("/files/{id}/copies", get(copies))
        .route("/groups/{id}/set", get(group_set))
        .route("/hexdiff", get(hexdiff))
        .route("/blockdiff", get(blockdiff))
        .route("/findings", get(findings))
        .route("/findings/{id}/evidence", get(finding_evidence))
        .route("/artifacts/{id}", get(artifact))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_session,
        ));
    Router::new()
        .route("/", get(index))
        .route("/auth", get(auth))
        .nest("/api", api)
        .fallback(|| async { (StatusCode::NOT_FOUND, "not found") })
        .layer(middleware::from_fn_with_state(state.clone(), check_host))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

/// Constant-time comparison (no early exit on the first differing byte).
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

async fn check_host(State(st): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let ok = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|h| st.hosts.iter().any(|a| a.eq_ignore_ascii_case(h)));
    if ok {
        next.run(req).await
    } else {
        (StatusCode::FORBIDDEN, "unexpected Host header").into_response()
    }
}

fn session_cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| kv.trim().strip_prefix(COOKIE)?.strip_prefix('='))
}

async fn require_session(State(st): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    match session_cookie(req.headers()) {
        Some(t) if same(t, &st.token) => next.run(req).await,
        _ => (
            StatusCode::UNAUTHORIZED,
            "session required: open the URL printed by `filia serve` or `filia scan --serve`",
        )
            .into_response(),
    }
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    let csp = HeaderValue::from_str(&server_csp()).expect("valid CSP header");
    h.insert(header::CONTENT_SECURITY_POLICY, csp);
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    res
}

async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

#[derive(Deserialize)]
struct AuthQuery {
    token: String,
}

async fn auth(State(st): State<Arc<AppState>>, Query(q): Query<AuthQuery>) -> Response {
    if !same(&q.token, &st.token) {
        return (StatusCode::UNAUTHORIZED, "invalid token").into_response();
    }
    let cookie = format!("{COOKIE}={}; HttpOnly; SameSite=Strict; Path=/", st.token);
    // redirect drops the token from the address bar and history
    let mut res = Redirect::to("/").into_response();
    res.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).expect("cookie"),
    );
    res
}

/// Runs a store query on the blocking pool and maps errors to HTTP statuses.
async fn query<T, F>(st: Arc<AppState>, f: F) -> Response
where
    T: serde::Serialize + Send + 'static,
    F: FnOnce(&Store) -> filia_store::Result<Option<T>> + Send + 'static,
{
    let Some(store) = st.store() else {
        return match st.source {
            Source::Checks => not_yet_text("this page shows single-file checks only"),
            _ => not_yet(),
        };
    };
    let res = tokio::task::spawn_blocking(move || {
        let store = store.lock().unwrap_or_else(|p| p.into_inner());
        f(&store)
    })
    .await;
    match res {
        Ok(Ok(Some(v))) => Json(v).into_response(),
        Ok(Ok(None)) => (StatusCode::NOT_FOUND, "not found").into_response(),
        Ok(Err(filia_store::Error::InvalidQuery(m))) => {
            (StatusCode::BAD_REQUEST, m).into_response()
        }
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "query failed").into_response(),
    }
}

type St = State<Arc<AppState>>;

/// The running scan (`filia scan --serve`); `null` for `filia serve`,
/// where no scan runs.
async fn live(State(st): St) -> Response {
    match &st.source {
        Source::Live(l) => Json(Some(l.status())).into_response(),
        Source::Report(_) | Source::Checks => Json(None::<crate::live::LiveStatus>).into_response(),
    }
}

// ---------------------------------------------------------------------------
// the single-file check

fn header(h: &HeaderMap, name: impl axum::http::header::AsHeaderName) -> Option<&str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

/// `GET /api/check`: whether uploads work here, the token for them, what
/// the host offers, and the checks so far.
async fn check_info(State(st): St, headers: HeaderMap) -> Response {
    let Some(c) = &st.checks else {
        return (StatusCode::NOT_FOUND, "this server cannot check files").into_response();
    };
    let upload = header(&headers, header::HOST).is_some_and(crate::check::loopback_host);
    let main = !matches!(st.source, Source::Checks);
    let c = Arc::clone(c);
    match tokio::task::spawn_blocking(move || c.info(upload, main)).await {
        Ok(i) => Json(i).into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "check info failed").into_response(),
    }
}

async fn check_status(State(st): St, UrlPath(id): UrlPath<String>) -> Response {
    match st.checks.as_ref().and_then(|c| c.status(&id)) {
        Some(s) => Json(s).into_response(),
        None => (StatusCode::NOT_FOUND, "no such check").into_response(),
    }
}

/// The result file of a check, as a download (how the user keeps it).
async fn check_download(State(st): St, UrlPath(id): UrlPath<String>) -> Response {
    let Some(path) = st.checks.as_ref().and_then(|c| c.result_file(&id)) else {
        return (StatusCode::NOT_FOUND, "no result for this check (yet)").into_response();
    };
    match tokio::task::spawn_blocking(move || std::fs::read(path)).await {
        Ok(Ok(bytes)) => {
            let mut res = bytes.into_response();
            let h = res.headers_mut();
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/vnd.sqlite3"),
            );
            // the id is hex: a safe file name
            if let Ok(v) = HeaderValue::from_str(&format!(
                "attachment; filename=\"filia-check-{}.filia\"",
                &id[..id.len().min(32)]
            )) {
                h.insert(header::CONTENT_DISPOSITION, v);
            }
            res
        }
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "cannot read the result").into_response(),
    }
}

/// The result of a check through the same queries as a scan:
/// `/api/check/{id}/r/overview` answers like `/api/overview` for it.
async fn check_result(
    State(st): St,
    UrlPath((id, rest)): UrlPath<(String, String)>,
    req: Request,
) -> Response {
    use tower::ServiceExt;
    let Some(c) = &st.checks else {
        return (StatusCode::NOT_FOUND, "this server cannot check files").into_response();
    };
    let router = match c.result_router(&id) {
        None => return (StatusCode::NOT_FOUND, "no such check").into_response(),
        Some(Err(())) => {
            return not_yet_text(
                "the check is still running: the result is shown when it is written",
            );
        }
        Some(Ok(r)) => r,
    };
    let query = req
        .uri()
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let Ok(uri) = format!("/api/{rest}{query}").parse::<axum::http::Uri>() else {
        return (StatusCode::BAD_REQUEST, "bad path").into_response();
    };
    let (mut parts, body) = req.into_parts();
    parts.uri = uri;
    match router.oneshot(Request::from_parts(parts, body)).await {
        Ok(r) => r,
        Err(e) => match e {},
    }
}

#[derive(Deserialize)]
struct UploadQuery {
    /// The file's name as the browser gives it.
    name: String,
    /// `1` (default): open it in the sandbox too, if it is available.
    #[serde(default)]
    sandbox: Option<String>,
}

#[derive(serde::Serialize)]
struct Started {
    id: String,
    size: u64,
    sha256: String,
}

/// How often the free space of the work folder is checked while receiving.
const SPACE_EVERY: u64 = 64 << 20;

fn refuse(code: StatusCode, msg: &str) -> Response {
    (code, msg.to_string()).into_response()
}

/// `POST /api/check?name=NAME[&sandbox=0]`: one file, as the raw body.
async fn upload(
    State(st): St,
    Query(q): Query<UploadQuery>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    use http_body_util::BodyExt;
    use sha2::Digest;
    use tokio::io::AsyncWriteExt;
    let Some(checks) = st.checks.clone() else {
        return refuse(StatusCode::NOT_FOUND, "this server cannot check files");
    };
    // loopback only, whatever address the server was started on
    let Some(host) = header(&headers, header::HOST).filter(|h| crate::check::loopback_host(h))
    else {
        return refuse(
            StatusCode::FORBIDDEN,
            "uploads are accepted on a loopback address only",
        );
    };
    // the upload token, in a header no other web site can set
    match header(&headers, "x-filia-token") {
        Some(t) if same(t, checks.upload_token()) => {}
        _ => {
            return refuse(
                StatusCode::FORBIDDEN,
                "the X-Filia-Token header is missing or wrong",
            );
        }
    }
    // sent by the page itself
    if header(&headers, header::ORIGIN) != Some(format!("http://{host}").as_str()) {
        return refuse(StatusCode::FORBIDDEN, "the Origin is not this page");
    }
    // one file, as the raw body: no forms
    if header(&headers, header::CONTENT_TYPE).is_some_and(|t| {
        let t = t.to_ascii_lowercase();
        t.starts_with("multipart/") || t.starts_with("application/x-www-form-urlencoded")
    }) {
        return refuse(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "send one file as the raw request body (application/octet-stream)",
        );
    }
    if q.name.is_empty() {
        return refuse(StatusCode::BAD_REQUEST, "the file needs a name (?name=)");
    }
    let Some(busy) = checks.claim() else {
        return refuse(
            StatusCode::CONFLICT,
            "another check is running: one file at a time",
        );
    };
    let prepared = {
        let c = Arc::clone(&checks);
        let name = q.name.clone();
        tokio::task::spawn_blocking(move || c.prepare_upload(&name)).await
    };
    let (id, dir, path) = match prepared {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            return refuse(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!(
                    "cannot create a folder in the work folder {}: {e}",
                    checks.work_dir().display()
                ),
            );
        }
        Err(_) => return refuse(StatusCode::INTERNAL_SERVER_ERROR, "upload failed"),
    };
    let fail = |dir: &Path, msg: String| {
        let _ = std::fs::remove_dir_all(dir);
        refuse(StatusCode::INTERNAL_SERVER_ERROR, &msg)
    };
    let mut file = match tokio::fs::File::create(&path).await {
        Ok(f) => f,
        Err(e) => return fail(&dir, format!("cannot store the upload: {e}")),
    };
    let reserve = checks.reserve();
    let (mut sent, mut stored) = (0u64, 0u64);
    let mut stopped: Option<String> = None;
    let mut next_look = 0u64;
    let mut hash = sha2::Sha256::new();
    let mut body = body;
    while let Some(frame) = body.frame().await {
        let frame = match frame {
            Ok(f) => f,
            Err(e) => return fail(&dir, format!("the upload broke off: {e}")),
        };
        let Ok(data) = frame.into_data() else {
            continue;
        };
        sent += data.len() as u64;
        if stopped.is_some() {
            continue; // the rest is read, not stored
        }
        // the temporary-space guard: no size limit, but never fill the disk
        if stored >= next_look {
            next_look = stored + SPACE_EVERY;
            if let Some(free) = crate::check::free_space(&dir)
                && free < reserve.saturating_add(data.len() as u64)
            {
                stopped = Some(format!(
                    "the upload was stopped after {stored} bytes: the work folder {} had {free} bytes free, and serve.check_reserve keeps {reserve}",
                    checks.work_dir().display()
                ));
                continue;
            }
        }
        if let Err(e) = file.write_all(&data).await {
            stopped = Some(format!(
                "the upload was stopped after {stored} bytes: it could not be stored ({e})"
            ));
            continue;
        }
        hash.update(&data);
        stored += data.len() as u64;
    }
    if let Err(e) = file.flush().await {
        return fail(&dir, format!("cannot store the upload: {e}"));
    }
    drop(file);
    let sha256: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
    let sandbox = q.sandbox.as_deref() != Some("0");
    let job = CheckJob {
        id: id.clone(),
        file: path,
        name: q.name.clone(),
        result: dir.join("result.filia"),
        sandbox,
        sha256: Some(sha256.clone()),
        upload: Some(Upload {
            sent,
            stored,
            stopped,
        }),
    };
    checks.start_upload(job, dir, stored, busy);
    (
        StatusCode::ACCEPTED,
        Json(Started {
            id,
            size: stored,
            sha256,
        }),
    )
        .into_response()
}

async fn overview(State(st): St) -> Response {
    query(st, |s| s.overview().map(Some)).await
}

async fn groups(State(st): St, Query(q): Query<GroupQuery>) -> Response {
    query(st, move |s| s.groups(&q).map(Some)).await
}

async fn group(State(st): St, UrlPath(id): UrlPath<u64>) -> Response {
    query(st, move |s| s.group(id)).await
}

async fn pairs(State(st): St, Query(q): Query<PairQuery>) -> Response {
    query(st, move |s| s.pairs(&q).map(Some)).await
}

async fn pair(State(st): St, UrlPath(id): UrlPath<u64>) -> Response {
    query(st, move |s| s.pair(id)).await
}

async fn issues(State(st): St) -> Response {
    query(st, |s| s.issues(10_000).map(Some)).await
}

async fn changes(State(st): St, Query(q): Query<ChangeQuery>) -> Response {
    query(st, move |s| s.changes(&q).map(Some)).await
}

async fn set_roots(State(st): St, Query(q): Query<SetRootQuery>) -> Response {
    query(st, move |s| s.set_roots(&q).map(Some)).await
}

async fn folder_set(
    State(st): St,
    UrlPath(id): UrlPath<u64>,
    Query(q): Query<SetQuery>,
) -> Response {
    query(st, move |s| s.folder_set(id, &q)).await
}

async fn copies(State(st): St, UrlPath(id): UrlPath<u64>) -> Response {
    query(st, move |s| s.copies(id)).await
}

async fn group_set(
    State(st): St,
    UrlPath(id): UrlPath<u64>,
    Query(q): Query<SetQuery>,
) -> Response {
    query(st, move |s| s.group_set(id, &q)).await
}

type Fail = (StatusCode, String);

/// The two files of the report named by id (never a path from the request).
fn two_files(
    store: &SharedStore,
    a: u64,
    b: u64,
) -> Result<
    Option<(
        filia_store::view::FileLocation,
        filia_store::view::FileLocation,
    )>,
    Fail,
> {
    let s = store.lock().unwrap_or_else(|p| p.into_inner());
    let get = |id| {
        s.file_location(id)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
    };
    Ok(get(a)?.zip(get(b)?))
}

fn unreadable(e: std::io::Error, l: &filia_store::view::FileLocation) -> Fail {
    (
        StatusCode::CONFLICT,
        format!("cannot read {}: {e}", l.display),
    )
}

/// The file as it is on disk now, and whether it changed since the scan.
fn side(l: &filia_store::view::FileLocation) -> Result<HexSide, Fail> {
    let md = std::fs::metadata(&l.path).map_err(|e| unreadable(e, l))?;
    let mtime = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64);
    Ok(HexSide {
        id: l.id,
        path: l.display.clone(),
        size: md.len(),
        changed: md.len() != l.size || (l.mtime.is_some() && mtime != l.mtime),
    })
}

fn respond<T: serde::Serialize>(
    res: Result<Result<Option<T>, Fail>, tokio::task::JoinError>,
) -> Response {
    match res {
        Ok(Ok(Some(v))) => Json(v).into_response(),
        Ok(Ok(None)) => (StatusCode::NOT_FOUND, "file not in this report").into_response(),
        Ok(Err((code, msg))) => (code, msg).into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "comparison failed").into_response(),
    }
}

/// Which blocks of two files of the report differ (reads both files).
async fn blockdiff(State(st): St, Query(q): Query<BlockQuery>) -> Response {
    let Some(store) = st.store() else {
        return not_yet();
    };
    let block = q.block.unwrap_or(65_536);
    if !block.is_power_of_two() || !(4096..=1 << 30).contains(&block) {
        return (
            StatusCode::BAD_REQUEST,
            "block must be a power of two from 4 KiB to 1 GiB",
        )
            .into_response();
    }
    respond(
        tokio::task::spawn_blocking(move || -> Result<Option<BlockDiff>, Fail> {
            let Some((la, lb)) = two_files(&store, q.a, q.b)? else {
                return Ok(None);
            };
            let (a, b) = (side(&la)?, side(&lb)?);
            let (diff_blocks, more, compared_to) = hexdiff::block_differences(
                &la.path,
                &lb.path,
                block,
                hexdiff::BLOCK_CAP,
                hexdiff::MAX_BLOCKS,
            )
            .map_err(|e| unreadable(e, &la))?;
            Ok(Some(BlockDiff {
                a,
                b,
                block,
                diff_blocks,
                more,
                compared_to,
            }))
        })
        .await,
    )
}

/// Reads bytes of two files listed in the report (never any other path).
async fn hexdiff(State(st): St, Query(q): Query<HexQuery>) -> Response {
    let Some(store) = st.store() else {
        return not_yet();
    };
    let res =
        tokio::task::spawn_blocking(move || -> Result<Option<HexDiff>, (StatusCode, String)> {
            let (la, lb) = {
                let s = store.lock().unwrap_or_else(|p| p.into_inner());
                let get = |id| {
                    s.file_location(id)
                        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
                };
                match (get(q.a)?, get(q.b)?) {
                    (Some(a), Some(b)) => (a, b),
                    _ => return Ok(None),
                }
            };
            let gone = |e: std::io::Error, l: &filia_store::view::FileLocation| {
                (
                    StatusCode::CONFLICT,
                    format!("cannot read {}: {e}", l.display),
                )
            };
            let side =
                |l: &filia_store::view::FileLocation| -> Result<HexSide, (StatusCode, String)> {
                    let md = std::fs::metadata(&l.path).map_err(|e| gone(e, l))?;
                    let mtime = md
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs() as i64);
                    Ok(HexSide {
                        id: l.id,
                        path: l.display.clone(),
                        size: md.len(),
                        changed: md.len() != l.size || (l.mtime.is_some() && mtime != l.mtime),
                    })
                };
            let (a, b) = (side(&la)?, side(&lb)?);
            let len = q
                .len
                .unwrap_or(hexdiff::WINDOW)
                .clamp(16, hexdiff::MAX_WINDOW);
            let (diff, searched_to, start) = match q.at {
                Some(at) => (None, at, at / 16 * 16),
                None => {
                    let from = q.from.unwrap_or(0);
                    let (d, to) =
                        hexdiff::first_difference(&la.path, &lb.path, from, hexdiff::SEARCH_CAP)
                            .map_err(|e| gone(e, &la))?;
                    (d, to, d.map_or(from / 16 * 16, hexdiff::window_start))
                }
            };
            let common = a.size.min(b.size);
            Ok(Some(HexDiff {
                identical_to_end: q.at.is_none()
                    && diff.is_none()
                    && searched_to >= a.size.max(b.size),
                at_end_of_shorter: diff == Some(common) && a.size != b.size,
                diff,
                searched_to,
                start,
                len,
                a_hex: hexdiff::read_hex(&la.path, start, len).map_err(|e| gone(e, &la))?,
                b_hex: hexdiff::read_hex(&lb.path, start, len).map_err(|e| gone(e, &lb))?,
                a,
                b,
            }))
        })
        .await;
    match res {
        Ok(Ok(Some(v))) => Json(v).into_response(),
        Ok(Ok(None)) => (StatusCode::NOT_FOUND, "file not in this report").into_response(),
        Ok(Err((code, msg))) => (code, msg).into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "comparison failed").into_response(),
    }
}

/// One picture of phase 5 (an audio spectrogram), by its id in the result file only: no name
/// or path from the request reaches a lookup. Always `image/png` (the store holds nothing
/// else; `X-Content-Type-Options: nosniff` like every response).
async fn artifact(State(st): St, UrlPath(id): UrlPath<u64>) -> Response {
    let Some(store) = st.store() else {
        return match st.source {
            Source::Checks => not_yet_text("this page shows single-file checks only"),
            _ => not_yet(),
        };
    };
    let res = tokio::task::spawn_blocking(move || {
        let store = store.lock().unwrap_or_else(|p| p.into_inner());
        store.artifact(id)
    })
    .await;
    match res {
        Ok(Ok(Some(a))) => (
            [
                (header::CONTENT_TYPE, HeaderValue::from_static("image/png")),
                (
                    header::CONTENT_DISPOSITION,
                    HeaderValue::from_static("inline"),
                ),
            ],
            a.bytes,
        )
            .into_response(),
        Ok(Ok(None)) => (StatusCode::NOT_FOUND, "not found").into_response(),
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "query failed").into_response(),
    }
}

async fn findings(State(st): St, Query(q): Query<FindingQuery>) -> Response {
    query(st, move |s| s.findings(&q).map(Some)).await
}

/// The bytes behind one finding: stored at scan time, and the file around
/// them read now (only the file of that finding, a bounded window).
async fn finding_evidence(
    State(st): St,
    UrlPath(id): UrlPath<u64>,
    Query(q): Query<EvidenceQuery>,
) -> Response {
    let Some(store) = st.store() else {
        return not_yet();
    };
    respond(
        tokio::task::spawn_blocking(move || -> Result<Option<FindingEvidence>, Fail> {
            let (found, location) = {
                let s = store.lock().unwrap_or_else(|p| p.into_inner());
                let internal =
                    |e: filia_store::Error| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
                let Some(found) = s.finding(id).map_err(internal)? else {
                    return Ok(None);
                };
                let location = s.file_location(found.0.file_id).map_err(internal)?;
                (found, location)
            };
            let (finding, stored) = found;
            let mark = evidence::mark(&finding, stored.as_ref());
            let evidence = stored.as_ref().map(StoredBytes::from);
            let (mut file, mut file_error) = match location.as_ref().map(side) {
                Some(Ok(f)) => (Some(f), None),
                Some(Err((_, m))) => (None, Some(m)),
                None => (None, Some("the file is not in this result".into())),
            };
            let at = q.at.or(mark.map(|(o, _)| evidence::window_start(o)));
            let window = match (at, file.clone(), &location) {
                (Some(at), Some(f), Some(l)) if at < f.size => {
                    let start = at / 16 * 16;
                    let len = q
                        .len
                        .unwrap_or(evidence::WINDOW)
                        .clamp(16, evidence::MAX_WINDOW)
                        .min(f.size - start);
                    // the stored evidence stays available if the file cannot be read now
                    match hexdiff::read_hex(&l.path, start, len) {
                        Ok(hex) => {
                            // changed while it was read: say so
                            if let Ok(after) = side(l)
                                && (after.changed || after.size != f.size)
                                && let Some(f) = file.as_mut()
                            {
                                f.changed = true;
                            }
                            Some(FileWindow { start, len, hex })
                        }
                        Err(e) => {
                            file_error = Some(unreadable(e, l).1);
                            None
                        }
                    }
                }
                _ => None,
            };
            Ok(Some(FindingEvidence {
                finding,
                evidence,
                file,
                file_error,
                window,
                mark,
            }))
        })
        .await,
    )
}
