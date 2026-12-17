//! Local, read-only HTTP server for one result file (`filia serve`) or for the
//! latest results of several watched folder sets (`filia manager`).
//!
//! Security model:
//! * binds to loopback by default; every request must carry a `Host` header
//!   naming the bound address (blocks DNS-rebinding attacks from web pages),
//! * a random 256-bit session token, handed over once via `/auth?token=…` and
//!   then kept in an `HttpOnly; SameSite=Strict` cookie (other local users and
//!   other web sites cannot read the API),
//! * GET only; result files are opened read-only and the scanned files are never touched;
//!   the manager's status is read-only too (watches are managed on the command line),
//! * strict Content-Security-Policy with hashed scripts, no external sources.

use crate::evidence::{self, EvidenceQuery, FileWindow, FindingEvidence, StoredBytes};
use crate::hexdiff::{self, BlockDiff, BlockQuery, HexDiff, HexQuery, HexSide};
use crate::page::{INDEX_HTML, server_csp};
use axum::extract::{Path as UrlPath, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::{Json, Router};
use filia_store::Store;
use filia_store::view::{ChangeQuery, FindingQuery, GroupQuery, PairQuery, SetQuery, SetRootQuery};
use serde::Deserialize;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};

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
    /// Session token; `None` = a new random one. The manager keeps its token so
    /// that its URL stays the same across restarts.
    pub token: Option<String>,
}

impl Default for ServeOptions {
    fn default() -> Self {
        Self {
            bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 0,
            token: None,
        }
    }
}

/// A result file shared by concurrent requests.
pub type SharedStore = Arc<Mutex<Store>>;

/// What the server shows: one result file, or several named ones.
pub trait Reports: Send + Sync + 'static {
    /// The store for `name` (the `w` query parameter); `None` asks for the
    /// single report of `filia serve`.
    fn store(&self, name: Option<&str>) -> Option<SharedStore>;
    /// Read-only status for `/api/manager`; `None` (`null`) outside the manager.
    fn status(&self) -> Option<serde_json::Value> {
        None
    }
}

/// The single result file of `filia serve`.
pub struct SingleReport(pub SharedStore);

impl Reports for SingleReport {
    fn store(&self, name: Option<&str>) -> Option<SharedStore> {
        name.is_none().then(|| Arc::clone(&self.0))
    }
}

struct AppState {
    reports: Arc<dyn Reports>,
    token: String,
    /// Accepted `Host` header values.
    hosts: Vec<String>,
}

/// Selects a report of the manager: `?w=<name>`.
#[derive(Deserialize)]
struct Which {
    w: Option<String>,
}

/// A bound, not yet running server.
pub struct Server {
    listener: tokio::net::TcpListener,
    router: Router,
    addr: SocketAddr,
    token: String,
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

impl Server {
    /// Opens the result file and binds the listener.
    pub async fn bind(report: &Path, opts: &ServeOptions) -> Result<Self, Error> {
        let store = Store::open(report)?;
        Self::bind_reports(Arc::new(SingleReport(Arc::new(Mutex::new(store)))), opts).await
    }

    /// Binds the listener for any set of reports (used by the manager).
    pub async fn bind_reports(
        reports: Arc<dyn Reports>,
        opts: &ServeOptions,
    ) -> Result<Self, Error> {
        let addr = SocketAddr::new(opts.bind, opts.port);
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|source| Error::Bind { addr, source })?;
        let addr = listener.local_addr()?;
        let token = match &opts.token {
            Some(t) => t.clone(),
            None => random_token()?,
        };
        let router = router_with(reports, token.clone(), allowed_hosts(addr));
        Ok(Self {
            listener,
            router,
            addr,
            token,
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
    router_with(
        Arc::new(SingleReport(Arc::new(Mutex::new(store)))),
        token,
        hosts,
    )
}

/// The application for any set of reports; public for tests.
pub fn router_with(reports: Arc<dyn Reports>, token: String, hosts: Vec<String>) -> Router {
    let state = Arc::new(AppState {
        reports,
        token,
        hosts,
    });
    let api = Router::new()
        .route("/overview", get(overview))
        .route("/groups", get(groups))
        .route("/groups/{id}", get(group))
        .route("/pairs", get(pairs))
        .route("/pairs/{id}", get(pair))
        .route("/issues", get(issues))
        .route("/changes", get(changes))
        .route("/manager", get(manager))
        .route("/sets", get(set_roots))
        .route("/sets/{id}", get(folder_set))
        .route("/files/{id}/copies", get(copies))
        .route("/groups/{id}/set", get(group_set))
        .route("/hexdiff", get(hexdiff))
        .route("/blockdiff", get(blockdiff))
        .route("/findings", get(findings))
        .route("/findings/{id}/evidence", get(finding_evidence))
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
            "session required: open the URL printed by `filia serve` or `filia manager`",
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
async fn query<T, F>(st: Arc<AppState>, which: Which, f: F) -> Response
where
    T: serde::Serialize + Send + 'static,
    F: FnOnce(&Store) -> filia_store::Result<Option<T>> + Send + 'static,
{
    let Some(store) = st.reports.store(which.w.as_deref()) else {
        return (StatusCode::NOT_FOUND, "no result for this watch yet").into_response();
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
type W = Query<Which>;

async fn overview(State(st): St, Query(w): W) -> Response {
    query(st, w, |s| s.overview().map(Some)).await
}

async fn groups(State(st): St, Query(w): W, Query(q): Query<GroupQuery>) -> Response {
    query(st, w, move |s| s.groups(&q).map(Some)).await
}

async fn group(State(st): St, Query(w): W, UrlPath(id): UrlPath<u64>) -> Response {
    query(st, w, move |s| s.group(id)).await
}

async fn pairs(State(st): St, Query(w): W, Query(q): Query<PairQuery>) -> Response {
    query(st, w, move |s| s.pairs(&q).map(Some)).await
}

async fn pair(State(st): St, Query(w): W, UrlPath(id): UrlPath<u64>) -> Response {
    query(st, w, move |s| s.pair(id)).await
}

async fn issues(State(st): St, Query(w): W) -> Response {
    query(st, w, |s| s.issues(10_000).map(Some)).await
}

async fn changes(State(st): St, Query(w): W, Query(q): Query<ChangeQuery>) -> Response {
    query(st, w, move |s| s.changes(&q).map(Some)).await
}

/// The manager's status, or `null` for `filia serve` (not an error: the UI asks
/// on every start which of the two it talks to).
async fn manager(State(st): St) -> Response {
    Json(st.reports.status()).into_response()
}

async fn set_roots(State(st): St, Query(w): W, Query(q): Query<SetRootQuery>) -> Response {
    query(st, w, move |s| s.set_roots(&q).map(Some)).await
}

async fn folder_set(
    State(st): St,
    Query(w): W,
    UrlPath(id): UrlPath<u64>,
    Query(q): Query<SetQuery>,
) -> Response {
    query(st, w, move |s| s.folder_set(id, &q)).await
}

async fn copies(State(st): St, Query(w): W, UrlPath(id): UrlPath<u64>) -> Response {
    query(st, w, move |s| s.copies(id)).await
}

async fn group_set(
    State(st): St,
    Query(w): W,
    UrlPath(id): UrlPath<u64>,
    Query(q): Query<SetQuery>,
) -> Response {
    query(st, w, move |s| s.group_set(id, &q)).await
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
async fn blockdiff(State(st): St, Query(w): W, Query(q): Query<BlockQuery>) -> Response {
    let Some(store) = st.reports.store(w.w.as_deref()) else {
        return (StatusCode::NOT_FOUND, "no result for this watch yet").into_response();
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
async fn hexdiff(State(st): St, Query(w): W, Query(q): Query<HexQuery>) -> Response {
    let Some(store) = st.reports.store(w.w.as_deref()) else {
        return (StatusCode::NOT_FOUND, "no result for this watch yet").into_response();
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

async fn findings(State(st): St, Query(w): W, Query(q): Query<FindingQuery>) -> Response {
    query(st, w, move |s| s.findings(&q).map(Some)).await
}

/// The bytes behind one finding: stored at scan time, and the file around
/// them read now (only the file of that finding, a bounded window).
async fn finding_evidence(
    State(st): St,
    Query(w): W,
    UrlPath(id): UrlPath<u64>,
    Query(q): Query<EvidenceQuery>,
) -> Response {
    let Some(store) = st.reports.store(w.w.as_deref()) else {
        return (StatusCode::NOT_FOUND, "no result for this watch yet").into_response();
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
