//! The duck-detective client: `POST {base}/v1/detect {"text", "threshold"}` (ADR 0006).
//!
//! The same TLS stack as the instances (ring, OS roots plus an optional PEM bundle), no system or
//! environment proxy (§7.2, L42), no redirects, HTTPS only unless the caller allows plain HTTP
//! (server dev/test mode, tests). Nothing here logs text, entity texts or the URL.

use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use atlas_duck_ipc::build_info::APP_VERSION;
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderValue};
use serde_json::{Value, json};

use super::{Detection, Entity, PiiDetector, PiiError};

/// The organisation's deployment; desktop and server use it unless configured otherwise.
pub const DEFAULT_URL: &str = "https://duck-detective.dux.intern.gipmbh.de";
/// The service's default score threshold.
pub const THRESHOLD: f64 = 0.5;
/// One request (a chunk of 8 000 code points takes ~5-10 s on the service's CPU).
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// An answer larger than this is not the contract.
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Why a detector client could not be built. Never carries the URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PiiConfigError {
    /// Not an absolute `http(s)` URL with a host, or it has a query, fragment or credentials.
    BadUrl,
    /// `http://` where only `https://` is allowed.
    HttpNotAllowed,
    /// The TLS client or the CA bundle.
    Tls(String),
}

impl fmt::Display for PiiConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PiiConfigError::BadUrl => f.write_str("the PII detector URL is not a valid base URL"),
            PiiConfigError::HttpNotAllowed => f.write_str("the PII detector URL must use https"),
            PiiConfigError::Tls(m) => write!(f, "the PII detector TLS client: {m}"),
        }
    }
}

impl std::error::Error for PiiConfigError {}

pub struct HttpPiiDetector {
    http: reqwest::Client,
    endpoint: reqwest::Url,
}

impl fmt::Debug for HttpPiiDetector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpPiiDetector").finish_non_exhaustive()
    }
}

impl HttpPiiDetector {
    /// `base` is the service root (`https://host[:port][/prefix]`); `ca_pem` is merged with the
    /// OS roots; `allow_http` admits `http://` (server dev/test mode, tests).
    pub fn new(
        base: &str,
        ca_pem: Option<&[u8]>,
        allow_http: bool,
    ) -> Result<HttpPiiDetector, PiiConfigError> {
        HttpPiiDetector::with_timeout(base, ca_pem, allow_http, REQUEST_TIMEOUT)
    }

    /// [`HttpPiiDetector::new`] with another per-request timeout (tests).
    pub fn with_timeout(
        base: &str,
        ca_pem: Option<&[u8]>,
        allow_http: bool,
        timeout: Duration,
    ) -> Result<HttpPiiDetector, PiiConfigError> {
        let endpoint = endpoint(base, allow_http)?;
        atlas_duck_atlassian::ensure_tls_provider();
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        let mut b = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(timeout)
            .user_agent(format!("atlas-duck/{APP_VERSION}"))
            .default_headers(headers)
            .http1_only()
            .https_only(!allow_http);
        if let Some(pem) = ca_pem {
            let certs = atlas_duck_atlassian::ca_certificates(pem)
                .map_err(|e| PiiConfigError::Tls(e.to_string()))?;
            b = b.tls_certs_merge(certs);
        }
        let http = b.build().map_err(|e| PiiConfigError::Tls(e.to_string()))?;
        Ok(HttpPiiDetector { http, endpoint })
    }
}

/// `{base}/v1/detect`, checked.
fn endpoint(base: &str, allow_http: bool) -> Result<reqwest::Url, PiiConfigError> {
    let url = reqwest::Url::parse(base.trim()).map_err(|_| PiiConfigError::BadUrl)?;
    match url.scheme() {
        "https" => {}
        "http" if allow_http => {}
        "http" => return Err(PiiConfigError::HttpNotAllowed),
        _ => return Err(PiiConfigError::BadUrl),
    }
    if url.host_str().is_none_or(str::is_empty)
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(PiiConfigError::BadUrl);
    }
    let path = url.path().trim_end_matches('/');
    let mut out = url.clone();
    out.set_path(&format!("{path}/v1/detect"));
    Ok(out)
}

#[async_trait]
impl PiiDetector for HttpPiiDetector {
    async fn detect(&self, text: &str) -> Result<Detection, PiiError> {
        let body = json!({"text": text, "threshold": THRESHOLD}).to_string();
        let resp = self
            .http
            .post(self.endpoint.clone())
            .header(CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(transport)?;
        let status = resp.status();
        if !status.is_success() {
            return Err(PiiError::Rejected(status.as_u16()));
        }
        let bytes = read_capped(resp).await?;
        parse(&bytes)
    }
}

/// A failed connect is `Unavailable` even when it timed out (Windows retries a refused SYN).
fn transport(e: reqwest::Error) -> PiiError {
    if e.is_connect() {
        PiiError::Unavailable
    } else if e.is_timeout() {
        PiiError::Timeout
    } else {
        PiiError::Unavailable
    }
}

async fn read_capped(mut resp: reqwest::Response) -> Result<Vec<u8>, PiiError> {
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(transport)? {
        if out.len() + chunk.len() > MAX_BODY_BYTES {
            return Err(PiiError::Malformed);
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// The contract: `{"detector": {"name", "version"}, "entities": [{"start", "end", ..}]}` with
/// `start <= end`.
fn parse(bytes: &[u8]) -> Result<Detection, PiiError> {
    let v: Value = serde_json::from_slice(bytes).map_err(|_| PiiError::Malformed)?;
    let d = v.get("detector").ok_or(PiiError::Malformed)?;
    let name = d
        .get("name")
        .and_then(Value::as_str)
        .ok_or(PiiError::Malformed)?;
    let version = d.get("version").and_then(Value::as_str).unwrap_or("");
    let items = v
        .get("entities")
        .and_then(Value::as_array)
        .ok_or(PiiError::Malformed)?;
    let mut entities = Vec::with_capacity(items.len());
    for e in items {
        let off = |k: &str| {
            e.get(k)
                .and_then(Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
        };
        let (Some(start), Some(end)) = (off("start"), off("end")) else {
            return Err(PiiError::Malformed);
        };
        if start > end {
            return Err(PiiError::Malformed);
        }
        entities.push(Entity { start, end });
    }
    Ok(Detection {
        detector: format!("{name}@{version}"),
        entities,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_joins_and_checks() {
        let e = |b: &str, h: bool| endpoint(b, h).map(|u| u.to_string());
        assert_eq!(
            e("https://d.example", false),
            Ok("https://d.example/v1/detect".to_owned())
        );
        assert_eq!(
            e("https://d.example/pii/", false),
            Ok("https://d.example/pii/v1/detect".to_owned())
        );
        assert_eq!(
            e("http://d.example", false),
            Err(PiiConfigError::HttpNotAllowed)
        );
        assert!(e("http://127.0.0.1:9", true).is_ok());
        for bad in [
            "",
            "d.example",
            "ftp://d.example",
            "https://d.example/?a=1",
            "https://u:p@d.example",
            "https://d.example/#x",
        ] {
            assert_eq!(e(bad, true), Err(PiiConfigError::BadUrl), "{bad}");
        }
    }

    #[test]
    fn parse_contract() {
        let ok = br#"{"detector":{"name":"g","version":"1"},"entities":[{"type":"person","start":2,"end":5,"text":"x","score":0.9}]}"#;
        assert_eq!(
            parse(ok),
            Ok(Detection {
                detector: "g@1".into(),
                entities: vec![Entity { start: 2, end: 5 }]
            })
        );
        for bad in [
            &br#"{"entities":[]}"#[..],
            br#"{"detector":{"name":"g"},"entities":[{"start":5,"end":2}]}"#,
            br#"{"detector":{"name":"g"},"entities":[{"start":-1,"end":2}]}"#,
            br#"{"detector":{"name":"g"},"entities":[{"start":1.5,"end":2}]}"#,
            br#"{"detector":{"name":"g"}}"#,
            b"not json",
        ] {
            assert_eq!(parse(bad), Err(PiiError::Malformed));
        }
    }
}
