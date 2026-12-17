//! The axum router and the web API. Task 12: the `/api/` guard (bearer refusal, Origin, CSRF,
//! body limit) and the auth routes; Task 14 adds the listener, the other routes and static files.

pub mod admin_routes;
pub mod api_key_routes;
pub mod auth_routes;
pub mod cmd_routes;
pub mod export_routes;
pub mod extract;
pub mod grant_routes;
pub mod oauth_routes;
pub mod pat_routes;
pub mod pref_routes;
pub mod rule_routes;

#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, Method, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, delete, get, post, put};

use crate::csrf::{CSRF_HEADER, origin_ok, token_ok};
use crate::errors::ApiError;
use crate::health::Health;
use crate::login::LoginService;
use crate::runtime::Registry;
use crate::session::{SessionTable, cookie_value};
use crate::static_files::{self, WebDir};
use crate::store::ServerStore;

/// Every `/api/*` body is at most 64 KiB (413 `api/body_too_large`).
pub const BODY_LIMIT: usize = 64 * 1024;

pub struct AppInner {
    pub public_origin: String,
    pub cookie_secure: bool,
    pub trusted_proxy_hops: u32,
    pub store: Arc<dyn ServerStore>,
    pub sessions: Arc<SessionTable>,
    pub login: LoginService,
    pub registry: Arc<Registry>,
    pub web: WebDir,
    pub health: Arc<Health>,
    pub api_keys: Arc<crate::api_keys::ApiKeys>,
    pub mcp_sessions: Arc<crate::mcp::McpSessions>,
    /// M14: the clock of the OAuth, auditor and export handlers.
    pub clock: Arc<dyn crate::clock::Clock>,
    /// M14: operational anchor rows from handlers (registration, reuse, auditor reads, exports).
    pub anchor: Arc<crate::anchor::AnchorWriter>,
    pub oauth: Arc<crate::oauth::OAuth>,
    /// M14 PD-254: export jobs.
    pub exports: Arc<crate::export_job::ExportJobs>,
}

#[derive(Clone)]
pub struct AppState(pub Arc<AppInner>);

impl std::ops::Deref for AppState {
    type Target = AppInner;
    fn deref(&self) -> &AppInner {
        &self.0
    }
}

/// Who may call a route (the isolation suite's route-table scan, T23).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Public,
    /// A session; the answer is the session user's own data only.
    Session,
    /// A session with role `admin`; the answer carries no user data (SM-2.5).
    Admin,
    /// A bearer API key; the answer is the key owner's own data only.
    Bearer,
    /// M14 PD-257: a session with role `auditor`; the answer may be any user's audit data, and
    /// every such read is recorded (PD-258).
    Auditor,
}

/// Every route [`router`] serves, `(method, path, access)`; `web::tests` pins that each is
/// routed, and the isolation suite walks it. Static pages are [`static_files::PAGES`].
pub const ROUTES: &[(&str, &str, Access)] = &[
    ("GET", "/healthz", Access::Public),
    ("GET", "/readyz", Access::Public),
    ("GET", "/assets/{name}", Access::Public),
    // The tab icon of the pages and the guide.
    ("GET", "/favicon.svg", Access::Public),
    ("POST", "/api/login", Access::Public),
    ("POST", "/api/logout", Access::Session),
    ("GET", "/api/session", Access::Session),
    ("GET", "/api/admin/instances", Access::Admin),
    ("GET", "/api/admin/unmasked-rules", Access::Admin),
    ("POST", "/api/admin/instances", Access::Admin),
    ("DELETE", "/api/admin/instances/{alias}", Access::Admin),
    (
        "POST",
        "/api/admin/instances/{alias}/default",
        Access::Admin,
    ),
    ("GET", "/api/admin/rules", Access::Admin),
    ("POST", "/api/admin/rules", Access::Admin),
    ("DELETE", "/api/admin/rules/{id}", Access::Admin),
    ("POST", "/api/cmd/{command}", Access::Session),
    ("GET", "/api/events", Access::Session),
    ("GET", "/api/instances", Access::Session),
    ("PUT", "/api/me/pats/{alias}", Access::Session),
    ("DELETE", "/api/me/pats/{alias}", Access::Session),
    ("GET", "/api/me/api-keys", Access::Session),
    ("POST", "/api/me/api-keys", Access::Session),
    ("DELETE", "/api/me/api-keys/{id}", Access::Session),
    // M15 T4 (PD-295): the user's own display preferences (not audited).
    ("PUT", "/api/me/preferences", Access::Session),
    // M18 T14: the user's allow/deny rules (session only; a bearer never edits its own limits).
    ("GET", "/api/me/rules", Access::Session),
    ("PUT", "/api/me/rules", Access::Session),
    ("POST", "/mcp", Access::Bearer),
    ("GET", "/mcp", Access::Bearer),
    ("DELETE", "/mcp", Access::Bearer),
    // M14 T6: OAuth discovery and registration.
    (
        "GET",
        "/.well-known/oauth-protected-resource",
        Access::Public,
    ),
    (
        "GET",
        "/.well-known/oauth-protected-resource/mcp",
        Access::Public,
    ),
    (
        "GET",
        "/.well-known/oauth-authorization-server",
        Access::Public,
    ),
    ("POST", "/oauth/register", Access::Public),
    // M14 T7: authorization (session or login redirect) and consent.
    ("GET", "/oauth/authorize", Access::Public),
    ("GET", "/api/oauth/consent/{req}", Access::Session),
    ("POST", "/api/oauth/consent/{req}", Access::Session),
    // M14 T8: token and revocation (public clients, PKCE; RFC answers).
    ("POST", "/oauth/token", Access::Public),
    ("POST", "/oauth/revoke", Access::Public),
    // M14 T9: connected apps.
    ("GET", "/api/me/oauth/grants", Access::Session),
    ("DELETE", "/api/me/oauth/grants/{id}", Access::Session),
    // M14 T17: auditor reads (role checked by the guard before any handler).
    ("GET", "/api/auditor/users", Access::Auditor),
    // ADR 0008: the unmasked allow rules of all users, recorded in the viewer's chain.
    ("GET", "/api/auditor/unmasked-rules", Access::Auditor),
    (
        "POST",
        "/api/auditor/users/{user_id}/{command}",
        Access::Auditor,
    ),
    // M14 T18: export jobs (own and auditor) and the anchor head.
    ("POST", "/api/me/audit/exports", Access::Session),
    ("GET", "/api/me/audit/exports/{job}", Access::Session),
    (
        "GET",
        "/api/me/audit/exports/{job}/download",
        Access::Session,
    ),
    (
        "POST",
        "/api/auditor/users/{user_id}/exports",
        Access::Auditor,
    ),
    (
        "GET",
        "/api/auditor/users/{user_id}/exports/{job}",
        Access::Auditor,
    ),
    (
        "GET",
        "/api/auditor/users/{user_id}/exports/{job}/download",
        Access::Auditor,
    ),
    ("GET", "/api/anchor/head", Access::Session),
];

/// The handler of one [`ROUTES`] row; `None` for the bearer rows, which [`crate::mcp::routes`]
/// serves. Batch-4b review I3: the router is built from the table, so a route exists exactly when
/// its row does (`web::tests` pins that every non-bearer row has a handler).
pub(crate) fn handler(method: &str, path: &str) -> Option<MethodRouter<AppState>> {
    Some(match (method, path) {
        ("GET", "/healthz") => get(healthz),
        ("GET", "/readyz") => get(readyz),
        ("GET", "/assets/{name}") => get(asset),
        ("GET", "/favicon.svg") => get(favicon),
        ("POST", "/api/login") => post(auth_routes::login),
        ("POST", "/api/logout") => post(auth_routes::logout),
        ("GET", "/api/session") => get(auth_routes::session),
        ("GET", "/api/admin/instances") => get(admin_routes::list),
        ("POST", "/api/admin/instances") => post(admin_routes::add),
        ("DELETE", "/api/admin/instances/{alias}") => delete(admin_routes::remove),
        ("POST", "/api/admin/instances/{alias}/default") => post(admin_routes::set_default),
        ("GET", "/api/admin/rules") => get(admin_routes::rules_list),
        ("GET", "/api/admin/unmasked-rules") => get(rule_routes::unmasked_admin),
        ("POST", "/api/admin/rules") => post(admin_routes::rules_add),
        ("DELETE", "/api/admin/rules/{id}") => delete(admin_routes::rules_remove),
        ("POST", "/api/cmd/{command}") => post(cmd_routes::command),
        ("GET", "/api/events") => get(cmd_routes::events),
        ("GET", "/api/instances") => get(pat_routes::instances),
        ("PUT", "/api/me/pats/{alias}") => put(pat_routes::put),
        ("DELETE", "/api/me/pats/{alias}") => delete(pat_routes::delete),
        ("GET", "/api/me/api-keys") => get(api_key_routes::list),
        ("POST", "/api/me/api-keys") => post(api_key_routes::create),
        ("DELETE", "/api/me/api-keys/{id}") => delete(api_key_routes::revoke),
        ("PUT", "/api/me/preferences") => put(pref_routes::put),
        ("GET", "/api/me/rules") => get(rule_routes::get),
        ("PUT", "/api/me/rules") => put(rule_routes::put),
        ("GET", "/.well-known/oauth-protected-resource")
        | ("GET", "/.well-known/oauth-protected-resource/mcp") => {
            get(oauth_routes::protected_resource)
        }
        ("GET", "/.well-known/oauth-authorization-server") => {
            get(oauth_routes::authorization_server)
        }
        ("POST", "/oauth/register") => post(oauth_routes::register),
        ("GET", "/oauth/authorize") => get(oauth_routes::authorize),
        ("GET", "/api/oauth/consent/{req}") => get(oauth_routes::consent_details),
        ("POST", "/api/oauth/consent/{req}") => post(oauth_routes::consent_decide),
        ("POST", "/oauth/token") => post(oauth_routes::token_endpoint),
        ("POST", "/oauth/revoke") => post(oauth_routes::revoke_endpoint),
        ("GET", "/api/me/oauth/grants") => get(grant_routes::list),
        ("DELETE", "/api/me/oauth/grants/{id}") => delete(grant_routes::revoke),
        ("GET", "/api/auditor/users") => get(crate::auditor::list_users),
        ("GET", "/api/auditor/unmasked-rules") => get(rule_routes::unmasked_auditor),
        ("POST", "/api/auditor/users/{user_id}/{command}") => post(crate::auditor::read),
        ("POST", "/api/me/audit/exports") => post(export_routes::start_own),
        ("GET", "/api/me/audit/exports/{job}") => get(export_routes::status_own),
        ("GET", "/api/me/audit/exports/{job}/download") => get(export_routes::download_own),
        ("POST", "/api/auditor/users/{user_id}/exports") => post(export_routes::start_auditor),
        ("GET", "/api/auditor/users/{user_id}/exports/{job}") => get(export_routes::status_auditor),
        ("GET", "/api/auditor/users/{user_id}/exports/{job}/download") => {
            get(export_routes::download_auditor)
        }
        ("GET", "/api/anchor/head") => get(export_routes::anchor_head),
        _ => return None,
    })
}

/// Every route group: health, static pages and assets, auth, commands and SSE, PATs, API keys,
/// admin instances (all from [`ROUTES`]) and `/mcp` (bearer only, its own guard). An unrouted
/// path is 404 ([`fallback`]).
pub fn router(state: AppState) -> Router {
    let mut by_path: std::collections::BTreeMap<&str, MethodRouter<AppState>> =
        std::collections::BTreeMap::new();
    for (method, path, _) in ROUTES {
        if let Some(h) = handler(method, path) {
            let merged = match by_path.remove(path) {
                Some(m) => m.merge(h),
                None => h,
            };
            by_path.insert(path, merged);
        }
    }
    let mut r = Router::new();
    for (path, m) in by_path {
        r = r.route(path, m);
    }
    for (path, _) in static_files::PAGES {
        r = r.route(path, get(page));
    }
    // M16 (PD-323): the user guide is public static content: no session, no Origin or CSRF
    // check (GET and HEAD only, nothing it serves depends on the caller).
    r = r
        .route("/docs", get(docs_root))
        .route("/docs/", get(docs_root))
        .route("/docs/{lang}", get(docs_add_slash))
        .route("/docs/{lang}/", get(docs_lang_root))
        .route("/docs/{lang}/{page}", get(docs_page))
        .route("/docs/{lang}/assets/{name}", get(docs_asset))
        .route("/docs/{lang}/{page}/", get(docs_miss_slash))
        .route("/docs/{lang}/{page}/{*rest}", get(docs_miss));
    r.merge(crate::mcp::routes(&state))
        .fallback(fallback)
        .layer(middleware::from_fn_with_state(state.clone(), api_guard))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            count_requests,
        ))
        .with_state(state)
}

/// Liveness: fails only when the server store has not answered for too long (outside
/// maintenance), so the kubelet restarts a process that cannot recover on its own.
async fn healthz(State(st): State<AppState>) -> Response {
    if st.health.alive(st.registry.maintenance()) {
        "ok".into_response()
    } else {
        (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
        )
            .into_response()
    }
}

async fn readyz(State(st): State<AppState>) -> Response {
    if st.registry.maintenance() {
        let mut reasons = vec!["maintenance"];
        if crate::admin::restore::interrupted(&st.registry.deps().data_dir) {
            reasons.push("restore_interrupted");
        }
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({"ready": false, "reasons": reasons})),
        )
            .into_response();
    }
    st.health.readyz().await
}

/// The metrics listener's router (M13 T10, `ATLAS_DUCK_METRICS_LISTEN`): `GET /metrics` only, on a
/// port of its own that the Ingress never routes. The main port has no `/metrics` (404).
pub fn metrics_router(state: AppState) -> Router {
    Router::new()
        .route("/metrics", get(metrics))
        .fallback(|| async { ApiError::NOT_FOUND })
        .with_state(state)
}

/// Prometheus text with no user data (`health::Health::metrics`).
async fn metrics(State(st): State<AppState>) -> Response {
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        st.health.metrics().await,
    )
        .into_response()
}

/// M13 T10: every answer is counted by method and status class (`atlas_duck_requests_total`).
async fn count_requests(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let res = next.run(req).await;
    st.health.count(&method, res.status());
    res
}

async fn page(State(st): State<AppState>, uri: axum::http::Uri) -> Response {
    static_files::page(&st.web, uri.path()).await
}

/// An unrouted path. A page's URL with a trailing slash or `.html` goes to the page; a browser
/// asking for any other page outside `/api/` gets the app's HTML 404 (brand, links back, its own
/// language); everything else (`/api/*`, API clients, other methods) the JSON `api/not_found`.
async fn fallback(
    State(st): State<AppState>,
    method: Method,
    uri: axum::http::Uri,
    headers: HeaderMap,
) -> Response {
    let path = uri.path();
    if path.starts_with("/api/") || path == "/api" {
        return ApiError::NOT_FOUND.into_response();
    }
    if (method == Method::GET || method == Method::HEAD)
        && let Some(r) = static_files::page_redirect(path, uri.query())
    {
        return r;
    }
    if static_files::wants_html(&method, &headers)
        && let Some(r) = static_files::not_found_page(&st.web).await
    {
        return r;
    }
    ApiError::NOT_FOUND.into_response()
}

async fn favicon(State(st): State<AppState>) -> Response {
    static_files::favicon(&st.web).await
}

async fn docs_root(headers: HeaderMap) -> Response {
    static_files::docs_redirect(pref_routes::accept_language(&headers))
}

async fn docs_miss(
    State(st): State<AppState>,
    axum::extract::Path((lang, _page, _rest)): axum::extract::Path<(String, String, String)>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    static_files::docs_not_found(&st.web, Some(&lang), &method, &headers).await
}

/// `/docs/<lang>/<page>/`: the wildcard of `docs_miss` needs a segment, so the trailing slash
/// (a pasted link) gets its own route to the guide's 404 page.
async fn docs_miss_slash(
    State(st): State<AppState>,
    axum::extract::Path((lang, _)): axum::extract::Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    static_files::docs_not_found(&st.web, Some(&lang), &method, &headers).await
}

async fn docs_add_slash(
    State(st): State<AppState>,
    axum::extract::Path(lang): axum::extract::Path<String>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    static_files::docs_add_slash(&st.web, &lang, &method, &headers).await
}

async fn docs_lang_root(
    State(st): State<AppState>,
    axum::extract::Path(lang): axum::extract::Path<String>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    static_files::docs_page(&st.web, &lang, None, &method, &headers).await
}

async fn docs_page(
    State(st): State<AppState>,
    axum::extract::Path((lang, page)): axum::extract::Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    static_files::docs_page(&st.web, &lang, Some(&page), &method, &headers).await
}

async fn docs_asset(
    State(st): State<AppState>,
    axum::extract::Path((lang, name)): axum::extract::Path<(String, String)>,
) -> Response {
    static_files::docs_asset(&st.web, &lang, &name).await
}

async fn asset(
    State(st): State<AppState>,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Response {
    static_files::asset(&st.web, &name).await
}

/// SM-3.4: agents never approve; these paths take a session cookie only.
fn session_only_path(path: &str) -> bool {
    path.starts_with("/api/cmd/")
        || path == "/api/cmd"
        || path.starts_with("/api/me/")
        || path == "/api/me"
        // M14: consent is the user's decision, never an agent's (SM-3.4).
        || path.starts_with("/api/oauth/")
        // M14 PD-257: auditor reads take a session only.
        || path.starts_with("/api/auditor/")
        // M14 PD-259: the anchor head pins exports; a session reads it.
        || path.starts_with("/api/anchor/")
}

fn header_str(h: &HeaderMap, name: impl header::AsHeaderName) -> Option<&str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

/// The `/api/` guard, in this order: body size, bearer on session-only paths, then for
/// state-changing methods Origin (before any body is read) and, except for `/api/login`, the
/// session and its CSRF token. The checked session rides on the request for the extractor.
async fn api_guard(State(st): State<AppState>, mut req: Request, next: Next) -> Response {
    let path = req.uri().path().to_owned();
    // M13 T6: in maintenance only the probes answer (the admin CLI uses its socket).
    if st.registry.maintenance() && !["/healthz", "/readyz"].contains(&path.as_str()) {
        return ApiError::MAINTENANCE.into_response();
    }
    if !path.starts_with("/api/") {
        return next.run(req).await;
    }
    let headers = req.headers();
    // Global Constraints: the bearer refusal comes before every other check.
    if session_only_path(&path) && headers.contains_key(header::AUTHORIZATION) {
        return ApiError::BEARER_NOT_ACCEPTED.into_response();
    }
    if header_str(headers, header::CONTENT_LENGTH)
        .and_then(|v| v.parse::<usize>().ok())
        .is_some_and(|n| n > BODY_LIMIT)
    {
        return ApiError::BODY_TOO_LARGE.into_response();
    }
    let changing = req.method() != Method::GET && req.method() != Method::HEAD;
    if changing {
        if !origin_ok(header_str(headers, header::ORIGIN), &st.public_origin) {
            return ApiError::ORIGIN_MISMATCH.into_response();
        }
        if path != "/api/login" {
            let Some(cookie) =
                header_str(headers, header::COOKIE).and_then(|h| cookie_value(h, st.cookie_secure))
            else {
                return ApiError::NO_SESSION.into_response();
            };
            let session = match st.sessions.lookup(cookie) {
                Ok(s) => s,
                Err(e) => return e.into_response(),
            };
            if !token_ok(header_str(headers, CSRF_HEADER), &session.csrf_token) {
                return ApiError::CSRF_MISMATCH.into_response();
            }
            req.extensions_mut().insert(session);
        }
    }
    // M14 PD-257: the auditor role, checked before any auditor handler or path extraction.
    if path.starts_with("/api/auditor/") {
        let session = match req.extensions().get::<crate::session::Session>().cloned() {
            Some(s) => s,
            None => {
                let Some(cookie) = header_str(req.headers(), header::COOKIE)
                    .and_then(|h| cookie_value(h, st.cookie_secure))
                else {
                    return ApiError::NO_SESSION.into_response();
                };
                match st.sessions.lookup(cookie) {
                    Ok(s) => s,
                    Err(e) => return e.into_response(),
                }
            }
        };
        if !session.roles.iter().any(|r| r == crate::auditor::ROLE) {
            return ApiError::ROLE_REQUIRED.into_response();
        }
        req.extensions_mut().insert(session);
    }
    next.run(req).await
}

/// The client address (PD-201): with `hops` > 0 the `hops`-th `X-Forwarded-For` entry from the
/// right (the address the outermost trusted proxy saw), else the peer address. Review M1: only
/// the configured number of entries from the right is trusted; a shorter list, or an entry that
/// is not an IP address, falls back to the peer address (the leftmost entries are client text).
pub fn client_ip(headers: &HeaderMap, peer: Option<SocketAddr>, hops: u32) -> String {
    let peer_ip = || peer.map_or_else(|| "unknown".to_owned(), |p| p.ip().to_string());
    if hops == 0 {
        return peer_ip();
    }
    let entries: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let n = hops as usize;
    let len = entries.len();
    if len < n {
        return peer_ip();
    }
    match entries[len - n].parse::<std::net::IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => peer_ip(),
    }
}

/// The peer address axum's `into_make_service_with_connect_info` records, if any.
pub fn peer(req_ext: &axum::http::Extensions) -> Option<SocketAddr> {
    req_ext.get::<ConnectInfo<SocketAddr>>().map(|c| c.0)
}
