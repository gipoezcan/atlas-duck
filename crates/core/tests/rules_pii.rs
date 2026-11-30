#![cfg(feature = "testing")]
//! ADR 0006: a read an allow rule releases has its personal data masked by the PII detector
//! first; when that cannot be done, the read waits in the queue for a person.

mod common;

use std::sync::Arc;
use std::time::Duration;

use atlas_duck_audit::EventType;
use atlas_duck_core::pii::{PiiDetector, PiiError};
use atlas_duck_core::testing::Harness;
use atlas_duck_core::testing::pii::{FailingPii, FixedPii, GatedPii, HangingPii, NoPii};
use atlas_duck_ipc::envelope::Status;
use common::jira::{full_issue, mount_issue};
use common::{TestError, TestResult, de, request_id};
use serde_json::{Value, json};

const ISSUE: &str = "jira.issue.get";

const ALLOW_ABC: &str = r#"
[[rules]]
instance = "jira-main"
target = "jira_project:ABC"
applies = "read"
effect = "allow"
"#;

async fn harness(pii: Option<Arc<dyn PiiDetector>>) -> Result<Harness, TestError> {
    let b = Harness::builder().jira("jira-main").extra_config(ALLOW_ABC);
    let b = match pii {
        Some(d) => b.pii(d),
        None => b.no_pii(),
    };
    b.start().await
}

async fn mount(h: &Harness, issue: &Value) -> TestResult {
    let mock = h.mock("jira-main").ok_or("no jira mock")?;
    mount_issue(mock, "ABC-7", issue).await;
    Ok(())
}

async fn records(h: &Harness, id: &str, t: EventType) -> Result<Vec<Value>, TestError> {
    Ok(h.events(id)
        .await?
        .into_iter()
        .filter(|(e, _)| *e == t)
        .map(|(_, p)| p)
        .collect())
}

/// Submits the issue read and waits for its final envelope.
async fn decided(h: &Harness) -> Result<(String, atlas_duck_ipc::envelope::Envelope), TestError> {
    let env = h.submit(ISSUE, json!({"key": "ABC-7"})).await;
    assert_eq!(env.status, Status::Pending, "{}", env.to_json_line());
    let id = request_id(&env)?;
    let done = h.await_(&id, 20_000).await;
    Ok((id, done))
}

/// Submits the issue read and waits until it is in the queue.
async fn queued(h: &Harness) -> Result<String, TestError> {
    let env = h.submit(ISSUE, json!({"key": "ABC-7"})).await;
    assert_eq!(env.status, Status::Pending, "{}", env.to_json_line());
    let id = request_id(&env)?;
    h.queued(&id, 20_000).await.ok_or("never queued")?;
    Ok(id)
}

/// A queued read: never released by the rule, still releasable by a person.
async fn asserts_queued_then_person_releases(h: &Harness, id: &str) -> TestResult {
    assert!(records(h, id, EventType::READ_RELEASED).await?.is_empty());
    let ap = h.approver();
    ap.open(id).map_err(de)?;
    ap.release(id).map_err(de)?;
    let env = h.await_(id, 5_000).await;
    assert_eq!(env.status, Status::Released, "{}", env.to_json_line());
    let released = records(h, id, EventType::READ_RELEASED).await?;
    assert!(released[0].get("by_rule").is_none(), "{}", released[0]);
    assert!(released[0].get("pii").is_none(), "{}", released[0]);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rule_release_masks_detected_pii() -> TestResult {
    let pii = Arc::new(FixedPii::new(&["Jane Doe", "jdoe"]));
    let h = harness(Some(pii.clone())).await?;
    mount(&h, &full_issue("ABC-7")).await?;
    let (id, env) = decided(&h).await?;
    assert_eq!(env.status, Status::Released, "{}", env.to_json_line());
    let meta = env.meta.clone().ok_or("no meta")?;
    let data = env.data.ok_or("no data")?.to_string();
    assert!(
        !data.contains("Jane Doe") && !data.contains("jdoe"),
        "{data}"
    );
    assert!(data.contains("[REDACTED]"), "{data}");
    assert!(
        data.contains("Alex Smith"),
        "only what was found is masked: {data}"
    );
    assert!(
        meta["redactions"]["spans_masked"].as_u64().unwrap_or(0) >= 2,
        "{meta}"
    );
    assert!(pii.calls() >= 1);
    let released = records(&h, &id, EventType::READ_RELEASED).await?;
    let [r] = released.as_slice() else {
        return Err(format!("{} READ_RELEASED records", released.len()).into());
    };
    assert_eq!(r["by_rule"]["rule"]["target"], "jira_project:ABC");
    assert_eq!(
        r["pii"],
        json!({"detector": "fixed@test", "masked_texts": 2})
    );
    let ops = r["redaction_ops"].to_string();
    assert!(ops.contains("Jane Doe") && ops.contains("jdoe"), "{ops}");
    assert!(h.decisions().queue_get(&id).is_none(), "never in the queue");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rule_release_without_findings_is_unchanged() -> TestResult {
    let pii = Arc::new(NoPii::default());
    let h = harness(Some(pii.clone())).await?;
    mount(&h, &full_issue("ABC-7")).await?;
    let (id, env) = decided(&h).await?;
    assert_eq!(env.status, Status::Released, "{}", env.to_json_line());
    let data = env.data.ok_or("no data")?.to_string();
    assert!(
        data.contains("Jane Doe") && !data.contains("[REDACTED]"),
        "{data}"
    );
    assert_eq!(pii.calls(), 1, "one chunk for one issue");
    let released = records(&h, &id, EventType::READ_RELEASED).await?;
    assert_eq!(released[0]["redaction_ops"], json!([]));
    assert_eq!(
        released[0]["pii"],
        json!({"detector": "none@test", "masked_texts": 0})
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pii_unavailable_queues_read() -> TestResult {
    for e in [
        PiiError::Unavailable,
        PiiError::Timeout,
        PiiError::Rejected(503),
        PiiError::Malformed,
    ] {
        let pii = Arc::new(FailingPii::new(e));
        let h = harness(Some(pii.clone())).await?;
        mount(&h, &full_issue("ABC-7")).await?;
        let id = queued(&h).await?;
        assert_eq!(pii.calls(), 1, "{e:?}");
        asserts_queued_then_person_releases(&h, &id).await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_detector_queues_read() -> TestResult {
    let h = harness(None).await?;
    mount(&h, &full_issue("ABC-7")).await?;
    let id = queued(&h).await?;
    asserts_queued_then_person_releases(&h, &id).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pii_mask_blocked_queues_read() -> TestResult {
    // "summary" is also an object key, which a mask never rewrites: the mask blocks (§5.3).
    let pii = Arc::new(FixedPii::new(&["summary"]));
    let h = harness(Some(pii.clone())).await?;
    let mut issue = full_issue("ABC-7");
    issue["fields"]["description"] = json!("See the summary.");
    mount(&h, &issue).await?;
    let id = queued(&h).await?;
    assert_eq!(pii.calls(), 1);
    asserts_queued_then_person_releases(&h, &id).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn over_budget_queues_without_calling_detector() -> TestResult {
    let pii = Arc::new(NoPii::default());
    let h = harness(Some(pii.clone())).await?;
    let mut issue = full_issue("ABC-7");
    issue["fields"]["description"] = json!("word ".repeat(13_000));
    mount(&h, &issue).await?;
    let id = queued(&h).await?;
    assert_eq!(pii.calls(), 0, "over the budget nothing is sent");
    asserts_queued_then_person_releases(&h, &id).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manual_release_during_detection_wins() -> TestResult {
    let pii = Arc::new(GatedPii::new(FixedPii::new(&["Jane Doe"])));
    let h = harness(Some(pii.clone())).await?;
    mount(&h, &full_issue("ABC-7")).await?;
    let env = h.submit(ISSUE, json!({"key": "ABC-7"})).await;
    let id = request_id(&env)?;
    tokio::time::timeout(Duration::from_secs(20), pii.entered())
        .await
        .map_err(|_| "detection never started")?;
    let ap = h.approver();
    ap.open(&id).map_err(de)?;
    ap.release(&id).map_err(de)?;
    pii.open();
    // The held detection finishes and finds its revision decided.
    for _ in 0..100 {
        if pii.inner().calls() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let env = h.await_(&id, 5_000).await;
    assert_eq!(env.status, Status::Released, "{}", env.to_json_line());
    let data = env.data.ok_or("no data")?.to_string();
    assert!(
        data.contains("Jane Doe"),
        "the person released it as it was: {data}"
    );
    let all = h.events(&id).await?;
    let released: Vec<&Value> = all
        .iter()
        .filter(|(t, _)| *t == EventType::READ_RELEASED)
        .map(|(_, p)| p)
        .collect();
    assert_eq!(released.len(), 1);
    assert!(released[0].get("by_rule").is_none());
    assert!(
        !all.iter()
            .any(|(t, _)| *t == EventType::DECISION_INVALID || *t == EventType::DECISION_STALE),
        "the rule's late step records nothing"
    );
    Ok(())
}

/// Waits (bounded) until `cond` holds; `false` after `ms`.
async fn within(ms: u64, cond: impl Fn() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(ms);
    while !cond() {
        if tokio::time::Instant::now() > deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    true
}

/// R1-F1: the fetch is complete before the detector runs, so a read waiting for the detector
/// must not hold its fetch slot (ADR 0006: post-fetch work).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r1_f1_detection_does_not_hold_fetch_slot() -> TestResult {
    let pii = Arc::new(GatedPii::new(NoPii::default()));
    let h = harness(Some(pii.clone())).await?;
    mount(&h, &full_issue("ABC-7")).await?;
    let slots = h.engine().fetch_slots().clone();
    let total = slots.available_permits();
    let env = h.submit(ISSUE, json!({"key": "ABC-7"})).await;
    let id = request_id(&env)?;
    tokio::time::timeout(Duration::from_secs(20), pii.entered())
        .await
        .map_err(|_| "detection never started")?;
    let free = slots.available_permits();
    // Release the held call either way so the harness shuts down cleanly.
    pii.open();
    let _ = h.await_(&id, 5_000).await;
    assert_eq!(
        free,
        total,
        "a read waiting for the detector holds {} fetch slot(s)",
        total - free
    );
    Ok(())
}

/// R1-F1: a read cancelled during detection stops waiting for the detector (its in-flight call
/// is dropped) instead of running on to the 90 s deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r1_f1_cancel_drops_detection() -> TestResult {
    let pii = Arc::new(HangingPii::default());
    let h = harness(Some(pii.clone())).await?;
    mount(&h, &full_issue("ABC-7")).await?;
    let env = h.submit(ISSUE, json!({"key": "ABC-7"})).await;
    let id = request_id(&env)?;
    assert!(
        within(20_000, || pii.in_flight() == 1).await,
        "detection never started"
    );
    let cancelled = h.handler().cancel(&id).await;
    assert_eq!(
        cancelled.status,
        Status::Cancelled,
        "{}",
        cancelled.to_json_line()
    );
    assert!(
        within(5_000, || pii.in_flight() == 0).await,
        "the cancelled read still waits for the detector ({} in flight)",
        pii.in_flight()
    );
    Ok(())
}
