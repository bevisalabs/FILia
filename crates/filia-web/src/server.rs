//! Local, read-only HTTP server for a result file.
//!
//! Security model:
//! * binds to loopback by default; every request must carry a `Host` header
//!   naming the bound address (blocks DNS-rebinding attacks from web pages),
//! * a random 256-bit session token, handed over once via `/auth?token=…` and
//!   then kept in an `HttpOnly; SameSite=Strict` cookie (other local users and
//!   other web sites cannot read the API),
//! * GET only; the store is opened read-only and the scanned files are never touched,
//! * strict Content-Security-Policy with hashed scripts, no external sources.

use crate::page::{INDEX_HTML, server_csp};
use axum::extract::{Path as UrlPath, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::{Json, Router};
use filia_store::Store;
use filia_store::view::{ChangeQuery, GroupQuery, PairQuery};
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
}

impl Default for ServeOptions {
    fn default() -> Self {
        Self {
            bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 0,
        }
    }
}

struct AppState {
    store: Mutex<Store>,
    token: String,
    /// Accepted `Host` header values.
    hosts: Vec<String>,
}

/// A bound, not yet running server.
pub struct Server {
    listener: tokio::net::TcpListener,
    router: Router,
    addr: SocketAddr,
    token: String,
}

fn random_token() -> Result<String, Error> {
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
        let addr = SocketAddr::new(opts.bind, opts.port);
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|source| Error::Bind { addr, source })?;
        let addr = listener.local_addr()?;
        let token = random_token()?;
        let router = router(store, token.clone(), allowed_hosts(addr));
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

/// The application; public for tests.
pub fn router(store: Store, token: String, hosts: Vec<String>) -> Router {
    let state = Arc::new(AppState {
        store: Mutex::new(store),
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
            "session required: open the URL printed by `filia serve`",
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
    let res = tokio::task::spawn_blocking(move || {
        let store = st.store.lock().unwrap_or_else(|p| p.into_inner());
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

async fn overview(State(st): State<Arc<AppState>>) -> Response {
    query(st, |s| s.overview().map(Some)).await
}

async fn groups(State(st): State<Arc<AppState>>, Query(q): Query<GroupQuery>) -> Response {
    query(st, move |s| s.groups(&q).map(Some)).await
}

async fn group(State(st): State<Arc<AppState>>, UrlPath(id): UrlPath<u64>) -> Response {
    query(st, move |s| s.group(id)).await
}

async fn pairs(State(st): State<Arc<AppState>>, Query(q): Query<PairQuery>) -> Response {
    query(st, move |s| s.pairs(&q).map(Some)).await
}

async fn pair(State(st): State<Arc<AppState>>, UrlPath(id): UrlPath<u64>) -> Response {
    query(st, move |s| s.pair(id)).await
}

async fn issues(State(st): State<Arc<AppState>>) -> Response {
    query(st, |s| s.issues(10_000).map(Some)).await
}

async fn changes(State(st): State<Arc<AppState>>, Query(q): Query<ChangeQuery>) -> Response {
    query(st, move |s| s.changes(&q).map(Some)).await
}
