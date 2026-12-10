//! Static `dist-server` files (PD-220) from `ATLAS_DUCK_WEB_DIR`: a fixed route table (no
//! directory listing, no path built from the URL beyond `/assets/<name>` with
//! `<name>` = `[A-Za-z0-9._-]+` not starting with a dot), the desktop CSP adapted for a web
//! origin, `nosniff`, `no-referrer`, `no-store` for HTML and `immutable` for the hashed assets.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use atlas_duck_core::Lang;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};

/// PD-220. `style-src` also admits `preview.css` by its hash: the sandboxed `srcdoc` preview frame
/// inherits this policy, so without it the preview document's inline stylesheet is blocked
/// (the desktop policy carries the same hash, `ci/check-csp.mjs`).
pub const CSP: &str = "default-src 'self'; frame-src 'self'; script-src 'self'; style-src 'self' 'sha256-nLcossPGSOdj5xED/fUvjNNXeJkBMRRs2jQngbVE9RI='; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

/// URL path → HTML file of the server build.
pub const PAGES: [(&str, &str); 11] = [
    ("/", "index.html"),
    ("/login", "login.html"),
    ("/approvals", "approvals.html"),
    ("/credentials", "credentials.html"),
    ("/api-keys", "api-keys.html"),
    ("/admin", "admin.html"),
    // M14 T9.
    ("/oauth/consent", "oauth-consent.html"),
    ("/connected-apps", "connected-apps.html"),
    // M14 T16.
    ("/audit", "audit.html"),
    // M14 T20.
    ("/auditor", "auditor.html"),
    // M18 T14.
    ("/rules", "rules.html"),
];

/// The web dir and the user guide's page table (`<dir>/docs/<lang>/manifest.json`, read once).
#[derive(Clone)]
pub struct WebDir(pub PathBuf, pub DocsIndex);

impl WebDir {
    pub fn new(path: PathBuf) -> WebDir {
        let docs = DocsIndex::load(&path);
        WebDir(path, docs)
    }
}

/// The guide's languages (M16, PD-323); the first is the fallback of `/docs`.
pub const DOC_LANGS: [&str; 2] = ["en", "de"];

/// Page id → file, per language, from the generated `manifest.json` files. Only a page listed
/// here is served, so no part of the URL ever reaches the file system unchecked.
#[derive(Clone, Default)]
pub struct DocsIndex(Arc<HashMap<&'static str, HashMap<String, String>>>);

impl DocsIndex {
    /// Reads the manifests under `web/docs`. A missing or unreadable one leaves that language
    /// without pages (404) and is logged once; the server starts regardless.
    pub fn load(web: &Path) -> DocsIndex {
        let mut langs = HashMap::new();
        let mut missing: Vec<&str> = Vec::new();
        for lang in DOC_LANGS {
            let path = web.join("docs").join(lang).join("manifest.json");
            match Self::read(&path) {
                Some(pages) => {
                    langs.insert(lang, pages);
                }
                None => missing.push(lang),
            }
        }
        if !missing.is_empty() {
            tracing::warn!(event = "docs_unavailable", langs = %missing.join(","));
        }
        DocsIndex(Arc::new(langs))
    }

    fn read(path: &Path) -> Option<HashMap<String, String>> {
        let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
        let mut pages = HashMap::new();
        for p in doc.get("pages")?.as_array()? {
            let id = p.get("id")?.as_str()?;
            let file = p.get("file")?.as_str()?;
            if valid_asset_name(id) && valid_asset_name(file) {
                pages.insert(id.to_owned(), file.to_owned());
            }
        }
        Some(pages)
    }

    pub fn file(&self, lang: &str, page: &str) -> Option<&str> {
        self.0.get(lang)?.get(page).map(String::as_str)
    }

    fn has_lang(&self, lang: &str) -> bool {
        self.0.contains_key(lang)
    }
}

pub fn valid_asset_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn content_type(name: &str) -> &'static str {
    match name.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("js") | Some("mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("json") => "application/json",
        Some("map") => "application/json",
        _ => "application/octet-stream",
    }
}

/// The app's own 404 page in the build (`web/not-found.html`): never routed by its name, only
/// served with status 404 to a browser that asked for a page no route names.
pub const NOT_FOUND_PAGE: &str = "not-found.html";

/// The tab icon (the brand mark) at `/favicon.svg`, from the build's public dir.
pub const FAVICON: &str = "favicon.svg";

/// A browser navigating: `GET`/`HEAD` whose `Accept` names `text/html`. API clients, `fetch`
/// without that header and every other method keep the JSON (or plain) 404.
pub fn wants_html(method: &Method, headers: &HeaderMap) -> bool {
    (method == Method::GET || method == Method::HEAD)
        && headers
            .get_all(header::ACCEPT)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.to_ascii_lowercase().contains("text/html"))
}

/// `GET /x/`, `/x//` or `/x.html` for an app page `/x` of [`PAGES`]: the page's own URL (with the
/// query), else `None`. `/` and the `/api/` paths never redirect.
pub fn page_redirect(path: &str, query: Option<&str>) -> Option<Response> {
    let trimmed = path.trim_end_matches('/');
    let bare = trimmed.strip_suffix(".html").unwrap_or(trimmed);
    if bare.is_empty() || bare == path || !PAGES.iter().any(|(p, _)| *p == bare && *p != "/") {
        return None;
    }
    let target = match query {
        Some(q) if !q.is_empty() => format!("{bare}?{q}"),
        _ => bare.to_owned(),
    };
    let mut r = Response::new(Body::empty());
    *r.status_mut() = StatusCode::MOVED_PERMANENTLY;
    r.headers_mut()
        .insert(header::LOCATION, HeaderValue::from_str(&target).ok()?);
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    common_headers(&mut r);
    Some(r)
}

/// The app's 404 page with status 404 (`None` when the build lacks it).
pub async fn not_found_page(dir: &WebDir) -> Option<Response> {
    let bytes = tokio::fs::read(dir.0.join(NOT_FOUND_PAGE)).await.ok()?;
    let mut r = Response::new(Body::from(bytes));
    *r.status_mut() = StatusCode::NOT_FOUND;
    common_headers(&mut r);
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Some(r)
}

/// `GET /favicon.svg`.
pub async fn favicon(dir: &WebDir) -> Response {
    file(&dir.0.join(FAVICON), FAVICON, "public, max-age=86400").await
}

/// A miss under `/docs`: the guide's generated `404.html` (docgen) in the URL's language when it
/// names a guide language, else the `Accept-Language` one. A build without that page answers a
/// browser with the page in the guide's look below, anything else with the plain 404.
pub async fn docs_not_found(
    dir: &WebDir,
    url_lang: Option<&str>,
    method: &Method,
    headers: &HeaderMap,
) -> Response {
    let lang = match url_lang.filter(|l| dir.1.has_lang(l)) {
        Some("de") => "de",
        Some(_) => "en",
        None => match crate::web::pref_routes::accept_language(headers) {
            Lang::De => "de",
            Lang::En => "en",
        },
    };
    // The guide's generated `404.html` (docgen) when the build has it; else the page below.
    let generated = dir.0.join("docs").join(lang).join("404.html");
    if dir.1.has_lang(lang) && tokio::fs::try_exists(&generated).await.unwrap_or(false) {
        let mut r = file(&generated, "404.html", "no-store").await;
        if r.status() == StatusCode::OK {
            *r.status_mut() = StatusCode::NOT_FOUND;
            r.headers_mut().insert(
                header::VARY,
                HeaderValue::from_static("Accept, Accept-Language"),
            );
            return r;
        }
    }
    if !wants_html(method, headers) {
        return not_found();
    }
    let (title, guide, skip, contents, overview, start, body, approvals) = if lang == "de" {
        (
            "Seite nicht gefunden",
            "Benutzerhandbuch",
            "Zum Inhalt springen",
            "Inhalt",
            "Übersicht",
            "Zur Übersicht des Handbuchs",
            "Diese Seite gibt es im Handbuch nicht. Vielleicht hat sie einen neuen Namen, oder die Adresse ist unvollständig.",
            "Zu den Freigaben",
        )
    } else {
        (
            "Page not found",
            "User guide",
            "Skip to the content",
            "Contents",
            "Overview",
            "Go to the guide's overview",
            "The user guide has no page at this address. It may have been renamed, or the address is incomplete.",
            "Go to Approvals",
        )
    };
    let html = format!(
        "<!doctype html>\n<html lang=\"{lang}\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{title} - atlas-duck {guide}</title>\n\
         <link rel=\"icon\" type=\"image/svg+xml\" href=\"/favicon.svg\">\n\
         <link rel=\"stylesheet\" href=\"/docs/{lang}/assets/help.css\">\n</head>\n<body>\n\
         <a class=\"skip-link\" href=\"#content\">{skip}</a>\n\
         <header class=\"bar\">\n<a class=\"brand\" href=\"/docs/{lang}/\">atlas-duck <span class=\"brand-sub\">{guide}</span></a>\n</header>\n\
         <div class=\"layout\">\n<nav class=\"toc\" aria-label=\"{contents}\">\n<ul>\n<li><a href=\"/docs/{lang}/\">{overview}</a></li>\n</ul>\n</nav>\n\
         <main id=\"content\" tabindex=\"-1\">\n<h1>{title}</h1>\n<p>{body}</p>\n\
         <ul>\n<li><a href=\"/docs/{lang}/\">{start}</a></li>\n<li><a href=\"/approvals\">{approvals}</a></li>\n</ul>\n\
         </main>\n</div>\n</body>\n</html>\n"
    );
    let mut r = (StatusCode::NOT_FOUND, html).into_response();
    common_headers(&mut r);
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::VARY,
        HeaderValue::from_static("Accept, Accept-Language"),
    );
    r
}

/// The plain 404 of the static files (also for `/docs` paths no route names, to a non-browser).
pub fn not_found() -> Response {
    let mut r = (StatusCode::NOT_FOUND, "not found").into_response();
    common_headers(&mut r);
    r
}

fn common_headers(r: &mut Response) {
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
}

async fn file(path: &Path, name: &str, cache: &'static str) -> Response {
    match tokio::fs::read(path).await {
        Ok(bytes) => {
            let mut r = Response::new(Body::from(bytes));
            common_headers(&mut r);
            let h = r.headers_mut();
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static(content_type(name)),
            );
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
            r
        }
        Err(_) => not_found(),
    }
}

/// One of [`PAGES`].
pub async fn page(dir: &WebDir, url_path: &str) -> Response {
    match PAGES.iter().find(|(p, _)| *p == url_path) {
        Some((_, html)) => file(&dir.0.join(html), html, "no-store").await,
        None => not_found(),
    }
}

/// `GET /assets/{name}`.
pub async fn asset(dir: &WebDir, name: &str) -> Response {
    if !valid_asset_name(name) {
        return not_found();
    }
    file(
        &dir.0.join("assets").join(name),
        name,
        "public, max-age=31536000, immutable",
    )
    .await
}

/// `GET /docs` and `/docs/`: to the guide in `lang`, the language the caller's `Accept-Language`
/// prefers (`pref_routes::accept_language`, the rule the UI language on `auto` follows).
pub fn docs_redirect(lang: Lang) -> Response {
    let lang = match lang {
        Lang::De => "de",
        Lang::En => "en",
    };
    let mut r = Response::new(Body::empty());
    *r.status_mut() = StatusCode::FOUND;
    r.headers_mut().insert(
        header::LOCATION,
        HeaderValue::from_str(&format!("/docs/{lang}/"))
            .unwrap_or(HeaderValue::from_static("/docs/en/")),
    );
    r.headers_mut()
        .insert(header::VARY, HeaderValue::from_static("Accept-Language"));
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    common_headers(&mut r);
    r
}

/// `GET /docs/{lang}` (no slash): the guide's relative links need the slash, so a known language
/// is sent there.
pub async fn docs_add_slash(
    dir: &WebDir,
    lang: &str,
    method: &Method,
    headers: &HeaderMap,
) -> Response {
    if !dir.1.has_lang(lang) {
        return docs_not_found(dir, None, method, headers).await;
    }
    let mut r = Response::new(Body::empty());
    *r.status_mut() = StatusCode::MOVED_PERMANENTLY;
    if let Ok(v) = HeaderValue::from_str(&format!("/docs/{lang}/")) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static(DOCS_CACHE));
    common_headers(&mut r);
    r
}

/// `GET /docs/{lang}/` (`page` = `None`: the index) and `/docs/{lang}/{page}`.
pub async fn docs_page(
    dir: &WebDir,
    lang: &str,
    page: Option<&str>,
    method: &Method,
    headers: &HeaderMap,
) -> Response {
    let Some(file_name) = dir.1.file(lang, page.unwrap_or("index")) else {
        return docs_not_found(dir, Some(lang), method, headers).await;
    };
    let path = dir.0.join("docs").join(lang).join(file_name);
    if !tokio::fs::try_exists(&path).await.unwrap_or(false) {
        return docs_not_found(dir, Some(lang), method, headers).await;
    }
    file(&path, file_name, DOCS_CACHE).await
}

/// `GET /docs/{lang}/assets/{name}`.
pub async fn docs_asset(dir: &WebDir, lang: &str, name: &str) -> Response {
    if !dir.1.has_lang(lang) || !valid_asset_name(name) {
        return not_found();
    }
    file(
        &dir.0.join("docs").join(lang).join("assets").join(name),
        name,
        DOCS_CACHE,
    )
    .await
}

/// The guide's files are not content-hashed: the browser asks again each time.
const DOCS_CACHE: &str = "no-cache";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asset_names() {
        for ok in ["index-AbC123.js", "a.css", "x_y-z.woff2"] {
            assert!(valid_asset_name(ok), "{ok}");
        }
        for bad in [
            "", "..", ".env", "../x", "a/b", "a\\b", "%2e%2e", "a b", "é.js",
        ] {
            assert!(!valid_asset_name(bad), "{bad}");
        }
    }
}
