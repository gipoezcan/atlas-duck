#![cfg(feature = "testing")]
//! ADR 0006: the duck-detective client against a mock service.

use std::time::Duration;

use atlas_duck_core::pii::http::{HttpPiiDetector, PiiConfigError};
use atlas_duck_core::pii::{Detection, Entity, PiiDetector, PiiError};
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn mock(resp: ResponseTemplate) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/detect"))
        .respond_with(resp)
        .mount(&server)
        .await;
    server
}

fn client(server: &MockServer) -> Result<HttpPiiDetector, PiiConfigError> {
    HttpPiiDetector::with_timeout(&server.uri(), None, true, Duration::from_millis(500))
}

#[tokio::test]
async fn detect_parses_entities() -> Result<(), Box<dyn std::error::Error>> {
    let server = mock(ResponseTemplate::new(200).set_body_json(json!({
        "detector": {"name": "gliner2", "version": "v1"},
        "entities": [
            {"type": "person", "start": 0, "end": 4, "text": "Jane", "score": 0.9},
            {"type": "email", "start": 10, "end": 20, "text": "j@example", "score": 0.99}
        ]
    })))
    .await;
    let d = client(&server)?.detect("Jane wrote j@example.").await?;
    assert_eq!(
        d,
        Detection {
            detector: "gliner2@v1".into(),
            entities: vec![Entity { start: 0, end: 4 }, Entity { start: 10, end: 20 }],
        }
    );
    let reqs = server.received_requests().await.unwrap_or_default();
    assert_eq!(reqs.len(), 1);
    let body: Value = serde_json::from_slice(&reqs[0].body)?;
    assert_eq!(
        body,
        json!({"text": "Jane wrote j@example.", "threshold": 0.5})
    );
    Ok(())
}

#[tokio::test]
async fn non_2xx_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let server = mock(ResponseTemplate::new(413)).await;
    assert_eq!(
        client(&server)?.detect("x").await,
        Err(PiiError::Rejected(413))
    );
    Ok(())
}

#[tokio::test]
async fn malformed_body() -> Result<(), Box<dyn std::error::Error>> {
    let server = mock(ResponseTemplate::new(200).set_body_json(json!({
        "detector": {"name": "g", "version": "1"},
        "entities": [{"start": 5, "end": 2}]
    })))
    .await;
    assert_eq!(client(&server)?.detect("x").await, Err(PiiError::Malformed));
    Ok(())
}

#[tokio::test]
async fn redirect_is_not_followed() -> Result<(), Box<dyn std::error::Error>> {
    let server =
        mock(ResponseTemplate::new(307).insert_header("location", "http://127.0.0.1:9/")).await;
    assert_eq!(
        client(&server)?.detect("x").await,
        Err(PiiError::Rejected(307))
    );
    Ok(())
}

#[tokio::test]
async fn slow_is_timeout() -> Result<(), Box<dyn std::error::Error>> {
    let server = mock(
        ResponseTemplate::new(200)
            .set_delay(Duration::from_secs(5))
            .set_body_json(json!({"detector": {"name": "g", "version": "1"}, "entities": []})),
    )
    .await;
    assert_eq!(client(&server)?.detect("x").await, Err(PiiError::Timeout));
    Ok(())
}

#[tokio::test]
async fn unreachable_is_unavailable() -> Result<(), Box<dyn std::error::Error>> {
    // A port that was free a moment ago: nothing listens on it.
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        l.local_addr()?.port()
    };
    let c = HttpPiiDetector::with_timeout(
        &format!("http://127.0.0.1:{port}"),
        None,
        true,
        // Longer than a refused connect takes on Windows (it retries the SYN for ~2 s).
        Duration::from_secs(20),
    )?;
    assert_eq!(c.detect("x").await, Err(PiiError::Unavailable));
    Ok(())
}

#[test]
fn http_refused_without_allow() {
    assert_eq!(
        HttpPiiDetector::new("http://127.0.0.1:1", None, false).map(drop),
        Err(PiiConfigError::HttpNotAllowed)
    );
    assert!(matches!(
        HttpPiiDetector::new("https://d.example", Some(b"not a pem"), false),
        Err(PiiConfigError::Tls(_))
    ));
}
