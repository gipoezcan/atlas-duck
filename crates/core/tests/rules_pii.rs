#![cfg(feature = "testing")]
//! ADR 0006: a read an allow rule releases has its personal data masked by the PII detector
//! first; when that cannot be done, the read waits in the queue for a person.

mod common;

use std::sync::Arc;
use std::time::Duration;

use atlas_duck_audit::EventType;
use atlas_duck_core::pii::{PiiDetector, PiiError};
use atlas_duck_core::testing::Harness;
use atlas_duck_core::testing::pii::{FailingPii, FixedPii, GatedPii, HangingPii, NoPii, SlowPii};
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

/// Detected texts that are not personal data (the rule's own project key, an entity id) are
/// not masked and not counted; the rest is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rule_release_keeps_the_target_key_and_ids() -> TestResult {
    let pii = Arc::new(FixedPii::new(&["Jane Doe", "ABC", "10007"]));
    let h = harness(Some(pii.clone())).await?;
    mount(&h, &full_issue("ABC-7")).await?;
    let (id, env) = decided(&h).await?;
    assert_eq!(env.status, Status::Released, "{}", env.to_json_line());
    let data = env.data.ok_or("no data")?.to_string();
    assert!(!data.contains("Jane Doe"), "{data}");
    assert!(
        data.contains("\"ABC-7\"") && data.contains("\"10007\""),
        "{data}"
    );
    let released = records(&h, &id, EventType::READ_RELEASED).await?;
    assert_eq!(
        released[0]["pii"],
        json!({"detector": "fixed@test", "masked_texts": 1})
    );
    let ops = released[0]["redaction_ops"].to_string();
    assert!(!ops.contains("10007") && !ops.contains("\"ABC\""), "{ops}");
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

/// Released data of the issue read with the given detected texts, the display name of the
/// assignee replaced by `assignee`.
async fn released_data(texts: &[&str], assignee: &str) -> Result<String, TestError> {
    let h = harness(Some(Arc::new(FixedPii::new(texts)))).await?;
    let mut issue = full_issue("ABC-7");
    *issue
        .pointer_mut("/fields/assignee/displayName")
        .ok_or("no assignee displayName")? = json!(assignee);
    mount(&h, &issue).await?;
    let (_, env) = decided(&h).await?;
    assert_eq!(env.status, Status::Released, "{}", env.to_json_line());
    Ok(env.data.ok_or("no data")?.to_string())
}

/// R2-F1: a detected full name and its first name: the surname must not survive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_f1_first_name_sorts_before_full_name() -> TestResult {
    let data = released_data(&["Jane Doe", "Jane"], "Jane Doe").await?;
    assert!(!data.contains("Doe") && !data.contains("Jane"), "{data}");
    Ok(())
}

/// R2-F1: a detected full name and its surname: the first name must not survive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_f1_surname_sorts_before_full_name() -> TestResult {
    let data = released_data(&["Jane Doe", "Doe"], "Jane Doe").await?;
    assert!(!data.contains("Doe") && !data.contains("Jane"), "{data}");
    Ok(())
}

/// R2-F1 probe: three nesting levels.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_f1_three_levels_of_nesting() -> TestResult {
    let data = released_data(&["Jane", "Jane Doe", "Jane Doe Kline"], "Jane Doe Kline").await?;
    assert!(
        !data.contains("Jane") && !data.contains("Doe") && !data.contains("Kline"),
        "{data}"
    );
    Ok(())
}

/// R2-F1 probe: a text inside another only across a word boundary.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_f1_contained_across_word_boundary() -> TestResult {
    let data = released_data(&["Anna Bob", "Anna B"], "Anna Bob").await?;
    assert!(!data.contains("Bob") && !data.contains("ob"), "{data}");
    Ok(())
}

/// Released assignee display name of the issue read, the detector finding `texts`; the issue
/// carries `labels` as extra values.
async fn released_assignee(
    texts: &[&str],
    assignee: &str,
    labels: &[String],
) -> Result<String, TestError> {
    let h = harness(Some(Arc::new(FixedPii::new(texts)))).await?;
    let mut issue = full_issue("ABC-7");
    *issue
        .pointer_mut("/fields/assignee/displayName")
        .ok_or("no assignee displayName")? = json!(assignee);
    *issue.pointer_mut("/fields/labels").ok_or("no labels")? = json!(labels);
    mount(&h, &issue).await?;
    let (id, env) = decided(&h).await?;
    if env.status != Status::Released {
        // Left in the queue for a person: nothing leaked to the agent.
        assert_eq!(env.status, Status::Pending, "{}", env.to_json_line());
        return Ok(String::new());
    }
    let _ = id;
    let data = env.data.ok_or("no data")?;
    Ok(data["result"]["fields"]["assignee"]["displayName"].to_string())
}

/// R2-F1 probe: two detected texts overlapping without containing each other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_f1_probe_overlapping_texts() -> TestResult {
    let name = released_assignee(&["Jane Doe", "Doe Smith"], "Jane Doe Smith", &[]).await?;
    assert!(
        !name.contains("Jane") && !name.contains("Doe") && !name.contains("Smith"),
        "{name}"
    );
    Ok(())
}

/// R2-F1 probe: many other overlapping texts must not make the merge bound skip the merges of
/// the name; the read is masked whole or left to a person.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_f1_probe_merge_bound_does_not_leak() -> TestResult {
    let labels: Vec<String> = (0..30).map(|i| format!("A{i}A")).collect();
    let mut texts: Vec<&str> = labels.iter().map(String::as_str).collect();
    texts.extend(["Jane Doe", "Doe Smith"]);
    let name = released_assignee(&texts, "Jane Doe Smith", &labels).await?;
    assert!(
        !name.contains("Jane") && !name.contains("Doe") && !name.contains("Smith"),
        "{name}"
    );
    Ok(())
}

/// R2-F1 probe (usability of the fail-closed bound): an ordinary issue with many detected
/// user names and display names is still auto-released and fully masked, not queued.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_f1_probe_realistic_many_names_still_released() -> TestResult {
    let users = [
        "hans", "sabine", "eric", "carl", "lena", "anna", "nils", "sven", "jonas", "marie", "paul",
        "sarah", "lukas", "nina", "felix", "tina", "ralf", "silke", "dirk", "katrin",
    ];
    let full = [
        "Hans Meier",
        "Sabine Schulz",
        "Eric Nolte",
        "Carl Lange",
        "Lena Hoffmann",
        "Anna Becker",
        "Nils Roth",
        "Sven Krause",
        "Jonas Weber",
        "Marie Lehmann",
        "Paul Neumann",
        "Sarah Koch",
        "Lukas Brandt",
        "Nina Seidel",
        "Felix Arnold",
        "Tina Vogel",
        "Ralf Engel",
        "Silke Haas",
        "Dirk Lorenz",
        "Katrin Busch",
    ];
    let mut texts: Vec<&str> = users.to_vec();
    texts.extend(full);
    let h = harness(Some(Arc::new(FixedPii::new(&texts)))).await?;
    let mut issue = full_issue("ABC-7");
    issue["fields"]["labels"] = json!(users);
    issue["fields"]["customfield_10200"] = json!({"value": full.join(", ")});
    mount(&h, &issue).await?;
    let (_, env) = decided(&h).await?;
    assert_eq!(
        env.status,
        Status::Released,
        "a realistic read must be auto-released: {}",
        env.to_json_line()
    );
    let data = env.data.ok_or("no data")?.to_string();
    for t in &texts {
        assert!(!data.contains(t), "{t} leaked: {data}");
    }
    Ok(())
}

/// R2-F1 probe: the joined name occurs in a value only in another whitespace or encoded form
/// (so a plain substring check of the join misses it). The read is masked whole or queued.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_f1_probe_join_only_in_other_form() -> TestResult {
    let mut bad: Vec<String> = Vec::new();
    for variant in [
        "Jane\u{a0}Doe Smith",
        "Jane%20Doe%20Smith",
        "jane doe smith",
        "Jane&nbsp;Doe Smith",
    ] {
        let h = harness(Some(Arc::new(FixedPii::new(&["Jane Doe", "Doe Smith"])))).await?;
        let mut issue = full_issue("ABC-7");
        issue["fields"]["assignee"]["displayName"] = json!("Jane Doe");
        issue["fields"]["reporter"]["displayName"] = json!("Doe Smith");
        issue["fields"]["description"] = json!(format!("Contact {variant} soon"));
        mount(&h, &issue).await?;
        let (_, env) = decided(&h).await?;
        if env.status == Status::Released {
            let data = env.data.clone().ok_or("no data")?.to_string();
            if data.contains("Smith") || data.contains("Doe") || data.contains("Jane") {
                let desc = env
                    .data
                    .as_ref()
                    .map(|d| d["result"]["fields"]["description"].to_string())
                    .unwrap_or_default();
                bad.push(format!("{variant:?} -> {desc}"));
            }
        } else if env.status != Status::Pending {
            bad.push(format!("{variant:?}: {}", env.to_json_line()));
        }
    }
    assert!(bad.is_empty(), "leaks: {bad:#?}");
    Ok(())
}

/// R2-F1 probe (word masks must not push ordinary reads into the queue): a title and a short
/// two-letter name part are detected; the read is auto-released and the names are gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_f1_probe_short_words_still_released() -> TestResult {
    for (full, parts) in [
        ("Dr. Sabine Klein", &["Sabine", "Klein"][..]),
        ("Li Wei", &["Wei"][..]),
        ("Jo Ann Lee", &["Ann", "Lee"][..]),
    ] {
        let h = harness(Some(Arc::new(FixedPii::new(&[full])))).await?;
        let mut issue = full_issue("ABC-7");
        issue["fields"]["assignee"]["displayName"] = json!(full);
        issue["fields"]["description"] = json!(format!("Please ask {full} about the login link."));
        mount(&h, &issue).await?;
        let (_, env) = decided(&h).await?;
        assert_eq!(
            env.status,
            Status::Released,
            "{full}: must auto-release: {}",
            env.to_json_line()
        );
        let data = env.data.ok_or("no data")?.to_string();
        for p in parts {
            assert!(!data.contains(p), "{full}: {p} leaked: {data}");
        }
    }
    Ok(())
}

/// Rewrites the config file (the allow rule edited) and reloads the rules.
async fn edit_rules(h: &Harness, f: impl Fn(&str) -> String) -> TestResult {
    let cfg = h.config_path();
    let text = std::fs::read_to_string(&cfg)?;
    let new = f(&text);
    assert_ne!(new, text, "the rule edit changed nothing");
    std::fs::write(&cfg, new)?;
    h.core().reload_rules().await?;
    Ok(())
}

/// Starts the issue read, holds it in detection, applies `edit`, then lets detection finish.
/// Returns the request id after it settled.
async fn edited_during_detection(
    edit: impl Fn(&str) -> String,
) -> Result<(Harness, String), TestError> {
    let pii = Arc::new(GatedPii::new(NoPii::default()));
    let h = harness(Some(pii.clone())).await?;
    mount(&h, &full_issue("ABC-7")).await?;
    let env = h.submit(ISSUE, json!({"key": "ABC-7"})).await;
    let id = request_id(&env)?;
    tokio::time::timeout(Duration::from_secs(20), pii.entered())
        .await
        .map_err(|_| "detection never started")?;
    edit_rules(&h, edit).await?;
    pii.open();
    for _ in 0..100 {
        if pii.inner().calls() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    Ok((h, id))
}

/// R4-F1: the allow rule is removed while the detector runs: the read must not be released by it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_f1_removed_allow_rule_does_not_release() -> TestResult {
    let (h, id) = edited_during_detection(|t| t.replace(ALLOW_ABC, "")).await?;
    let by_rule: Vec<Value> = records(&h, &id, EventType::READ_RELEASED)
        .await?
        .into_iter()
        .filter(|p| p.get("by_rule").is_some())
        .collect();
    assert!(
        by_rule.is_empty(),
        "released by a removed rule: {by_rule:?}"
    );
    assert!(
        h.queued(&id, 5_000).await.is_some(),
        "the read should wait in the queue for a person"
    );
    Ok(())
}

/// R4-F1: the allow rule turns into a deny rule while the detector runs: no release by a rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_f1_deny_rule_added_does_not_release_by_allow() -> TestResult {
    let (h, id) =
        edited_during_detection(|t| t.replace("effect = \"allow\"", "effect = \"deny\"")).await?;
    let by_rule: Vec<Value> = records(&h, &id, EventType::READ_RELEASED)
        .await?
        .into_iter()
        .filter(|p| p.get("by_rule").is_some())
        .collect();
    assert!(
        by_rule.is_empty(),
        "released by a removed rule: {by_rule:?}"
    );
    Ok(())
}

/// R4-F2: one engine sends at most one detect call at a time to the (one-at-a-time) detector,
/// across concurrent rule releases. Both reads still get released.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_f2_detector_calls_are_serialized() -> TestResult {
    let pii = Arc::new(SlowPii::new(Duration::from_millis(300)));
    let h = harness(Some(pii.clone())).await?;
    mount(&h, &full_issue("ABC-7")).await?;
    let mock = h.mock("jira-main").ok_or("no jira mock")?;
    mount_issue(mock, "ABC-8", &full_issue("ABC-8")).await;
    let a = h.submit(ISSUE, json!({"key": "ABC-7"})).await;
    let b = h.submit(ISSUE, json!({"key": "ABC-8"})).await;
    let (ida, idb) = (request_id(&a)?, request_id(&b)?);
    let ea = h.await_(&ida, 20_000).await;
    let eb = h.await_(&idb, 20_000).await;
    assert_eq!(ea.status, Status::Released, "{}", ea.to_json_line());
    assert_eq!(eb.status, Status::Released, "{}", eb.to_json_line());
    assert_eq!(pii.calls(), 2);
    assert_eq!(
        pii.max_in_flight(),
        1,
        "concurrent reads must not call the detector at the same time"
    );
    Ok(())
}

/// R4-F2 probe: a read waiting for its turn at the detector can be cancelled, and never reaches
/// the detector while the first read holds the turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_f2_probe_cancel_while_waiting_for_turn() -> TestResult {
    let pii = Arc::new(HangingPii::default());
    let h = harness(Some(pii.clone())).await?;
    mount(&h, &full_issue("ABC-7")).await?;
    let mock = h.mock("jira-main").ok_or("no jira mock")?;
    mount_issue(mock, "ABC-8", &full_issue("ABC-8")).await;
    let a = h.submit(ISSUE, json!({"key": "ABC-7"})).await;
    let ida = request_id(&a)?;
    assert!(
        within(20_000, || pii.in_flight() == 1).await,
        "detection never started"
    );
    let b = h.submit(ISSUE, json!({"key": "ABC-8"})).await;
    let idb = request_id(&b)?;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(pii.started(), 1, "the second read must wait for its turn");
    let cancelled = h.handler().cancel(&idb).await;
    assert_eq!(
        cancelled.status,
        Status::Cancelled,
        "{}",
        cancelled.to_json_line()
    );
    let _ = h.handler().cancel(&ida).await;
    assert!(
        within(5_000, || pii.in_flight() == 0).await,
        "in flight: {}",
        pii.in_flight()
    );
    assert_eq!(
        pii.started(),
        1,
        "the cancelled read never called the detector"
    );
    Ok(())
}

const ALLOW_DOC: &str = r#"
[[rules]]
instance = "wiki"
target = "confluence_space:DOC"
applies = "read"
effect = "allow"
"#;

/// A storage-format page read that an allow rule releases (measured 2026-12-16 on a Confluence
/// release page): the detector reported the macro name `expand` of
/// `<ac:structured-macro ac:name="expand">`, whose mask still occurred in every `_expandable`
/// key and queued the read. The storage markup is no longer sent to the detector and macro
/// names are not personal data, so the page is released with the person's name masked and its
/// markup intact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn storage_page_with_macros_is_released_by_rule() -> TestResult {
    use common::confluence::{mount_page, page_with_storage};
    let pii = Arc::new(FixedPii::new(&["expand", "panel", "Jane Doe"]));
    let h = Harness::builder()
        .confluence("wiki")
        .extra_config(ALLOW_DOC)
        .pii(pii.clone())
        .start()
        .await?;
    let storage = "<ac:structured-macro ac:name=\"expand\" ac:schema-version=\"1\">\
         <ac:parameter ac:name=\"title\">Notes</ac:parameter><ac:rich-text-body>\
         <ac:structured-macro ac:name=\"panel\"><ac:rich-text-body>\
         <p>Written by Jane Doe.</p></ac:rich-text-body></ac:structured-macro>\
         </ac:rich-text-body></ac:structured-macro>";
    let mut page = page_with_storage(storage);
    page["_expandable"] = json!({"children": "/rest/api/content/65537/child"});
    page["body"]["_expandable"] = json!({"view": "", "export_view": ""});
    page["space"]["_expandable"] = json!({"description": ""});
    let mock = h.mock("wiki").ok_or("no wiki mock")?;
    mount_page(mock, "65537", &page).await;
    let env = h
        .submit(
            "confluence.page.get",
            json!({"id": "65537", "format": "storage"}),
        )
        .await;
    assert_eq!(env.status, Status::Pending, "{}", env.to_json_line());
    let id = request_id(&env)?;
    let env = h.await_(&id, 20_000).await;
    assert_eq!(env.status, Status::Released, "{}", env.to_json_line());
    let data = env.data.ok_or("no data")?.to_string();
    assert!(!data.contains("Jane Doe"), "{data}");
    assert!(
        data.contains(r#"ac:name=\"expand\""#) && data.contains(r#"ac:name=\"panel\""#),
        "markup intact: {data}"
    );
    assert!(data.contains("_expandable"), "{data}");
    let released = records(&h, &id, EventType::READ_RELEASED).await?;
    assert_eq!(
        released[0]["by_rule"]["rule"]["target"],
        "confluence_space:DOC"
    );
    assert!(h.decisions().queue_get(&id).is_none(), "never in the queue");
    Ok(())
}

/// R1-F1: a Jira description that quotes a Confluence macro and carries a mail address in angle
/// brackets. The address is detected and masked before the rule releases the read; it is not
/// taken for a tag name of storage markup and left out of the detector input.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r1_f1_angle_bracketed_address_beside_macro_is_masked() -> TestResult {
    let pii = Arc::new(FixedPii::new(&["jane.doe@corp.example"]));
    let h = harness(Some(pii.clone())).await?;
    let mut issue = full_issue("ABC-7");
    issue["fields"]["description"] = json!(
        "Macro <ac:structured-macro ac:name=\"jira\"/> broke.\nFrom: Jane Doe <jane.doe@corp.example>"
    );
    mount(&h, &issue).await?;
    let (_id, env) = decided(&h).await?;
    assert_eq!(env.status, Status::Released, "{}", env.to_json_line());
    let data = env.data.ok_or("no data")?.to_string();
    assert!(!data.contains("jane.doe@corp.example"), "{data}");
    Ok(())
}

// ADR 0008: an allow rule marked unmasked releases reads without PII masking.

const ALLOW_ABC_UNMASKED: &str = r#"
[[rules]]
instance = "jira-main"
target = "jira_project:ABC"
applies = "read"
effect = "allow"
unmasked = true
"#;

const ALLOW_DEF: &str = r#"
[[rules]]
instance = "jira-main"
target = "jira_project:DEF"
applies = "read"
effect = "allow"
"#;

async fn unmasked_harness(
    pii: Option<Arc<dyn PiiDetector>>,
    allowed: bool,
    rules: &str,
    hooks: Option<atlas_duck_core::TestHooks>,
) -> Result<Harness, TestError> {
    let b = Harness::builder()
        .jira("jira-main")
        .extra_config(rules)
        .unmasked_rules(allowed);
    let b = match pii {
        Some(d) => b.pii(d),
        None => b.no_pii(),
    };
    let b = match hooks {
        Some(hooks) => b.hooks(hooks),
        None => b,
    };
    b.start().await
}

/// The one `READ_RELEASED` of `id`.
async fn released_record(h: &Harness, id: &str) -> Result<Value, TestError> {
    let released = records(h, id, EventType::READ_RELEASED).await?;
    let [r] = released.as_slice() else {
        return Err(format!("{} READ_RELEASED records", released.len()).into());
    };
    Ok(r.clone())
}

async fn asserts_released_unmasked(h: &Harness, id: &str, data: &str) -> TestResult {
    assert!(
        data.contains("Jane Doe") && data.contains("jdoe") && !data.contains("[REDACTED]"),
        "{data}"
    );
    let r = released_record(h, id).await?;
    assert_eq!(r["pii"], json!({"skipped": "unmasked_rule"}));
    assert_eq!(r["by_rule"]["rule"]["unmasked"], json!(true));
    assert_eq!(r["by_rule"]["rule"]["target"], "jira_project:ABC");
    assert_eq!(r["redaction_ops"], json!([]));
    assert!(h.decisions().queue_get(id).is_none(), "never in the queue");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unmasked_rule_releases_without_a_detector() -> TestResult {
    let h = unmasked_harness(None, true, ALLOW_ABC_UNMASKED, None).await?;
    mount(&h, &full_issue("ABC-7")).await?;
    let (id, env) = decided(&h).await?;
    assert_eq!(env.status, Status::Released, "{}", env.to_json_line());
    let data = env.data.ok_or("no data")?.to_string();
    asserts_released_unmasked(&h, &id, &data).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unmasked_rule_skips_a_detector_that_would_mask() -> TestResult {
    let pii = Arc::new(FixedPii::new(&["Jane Doe", "jdoe"]));
    let h = unmasked_harness(Some(pii.clone()), true, ALLOW_ABC_UNMASKED, None).await?;
    mount(&h, &full_issue("ABC-7")).await?;
    let (id, env) = decided(&h).await?;
    assert_eq!(env.status, Status::Released, "{}", env.to_json_line());
    let data = env.data.ok_or("no data")?.to_string();
    asserts_released_unmasked(&h, &id, &data).await?;
    assert_eq!(pii.calls(), 0, "the detector is never asked");
    Ok(())
}

/// The deployment switch off: the unmasked rule's reads are masked like any allow rule's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn switch_off_masks_an_unmasked_rules_reads() -> TestResult {
    let pii = Arc::new(FixedPii::new(&["Jane Doe", "jdoe"]));
    let h = unmasked_harness(Some(pii.clone()), false, ALLOW_ABC_UNMASKED, None).await?;
    mount(&h, &full_issue("ABC-7")).await?;
    let (id, env) = decided(&h).await?;
    assert_eq!(env.status, Status::Released, "{}", env.to_json_line());
    let data = env.data.ok_or("no data")?.to_string();
    assert!(
        !data.contains("Jane Doe") && !data.contains("jdoe"),
        "{data}"
    );
    assert!(pii.calls() >= 1);
    let r = released_record(&h, &id).await?;
    assert_eq!(
        r["pii"],
        json!({"detector": "fixed@test", "masked_texts": 2})
    );
    // The record still names the rule as it is (flag and all).
    assert_eq!(r["by_rule"]["rule"]["unmasked"], json!(true));
    Ok(())
}

/// The switch off and no detector: the read waits for a person, as for any allow rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn switch_off_without_a_detector_queues() -> TestResult {
    let h = unmasked_harness(None, false, ALLOW_ABC_UNMASKED, None).await?;
    mount(&h, &full_issue("ABC-7")).await?;
    let id = queued(&h).await?;
    asserts_queued_then_person_releases(&h, &id).await
}

/// `POST /rest/api/2/search` answers one page with these keys, each assigned to Jane Doe.
async fn mount_search_keys(h: &Harness, keys: &[&str]) -> TestResult {
    let mock = h.mock("jira-main").ok_or("no jira mock")?;
    let issues: Vec<Value> = keys
        .iter()
        .enumerate()
        .map(|(n, k)| {
            json!({
                "id": (10_001 + n).to_string(),
                "key": k,
                "self": format!("https://jira.corp.example/rest/api/2/issue/{}", 10_001 + n),
                "fields": {
                    "summary": format!("issue {k}"),
                    "assignee": {"name": "jdoe", "key": "JIRAUSER1", "displayName": "Jane Doe"}
                }
            })
        })
        .collect();
    let page = json!({
        "startAt": 0, "maxResults": 50, "total": issues.len(), "issues": issues
    });
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path(mock.path("/rest/api/2/search")))
        .respond_with(
            mock.response(200)
                .set_body_raw(page.to_string(), "application/json"),
        )
        .mount(mock.server())
        .await;
    Ok(())
}

/// A list read across an unmasked and a masked project is masked; one across unmasked projects
/// only is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn list_across_an_unmasked_and_a_masked_project_is_masked() -> TestResult {
    let rules = format!("{ALLOW_ABC_UNMASKED}{ALLOW_DEF}");
    let pii = Arc::new(FixedPii::new(&["Jane Doe", "jdoe"]));
    let h = unmasked_harness(Some(pii.clone()), true, &rules, None).await?;
    mount_search_keys(&h, &["ABC-1", "DEF-2"]).await?;
    let env = h
        .submit("jira.search", json!({"jql": "assignee = jdoe"}))
        .await;
    assert_eq!(env.status, Status::Pending, "{}", env.to_json_line());
    let id = request_id(&env)?;
    let env = h.await_(&id, 20_000).await;
    assert_eq!(env.status, Status::Released, "{}", env.to_json_line());
    let data = env.data.ok_or("no data")?.to_string();
    assert!(
        !data.contains("Jane Doe") && !data.contains("jdoe"),
        "{data}"
    );
    assert!(pii.calls() >= 1);
    let r = released_record(&h, &id).await?;
    assert_eq!(r["pii"]["detector"], "fixed@test");
    assert!(r["pii"].get("skipped").is_none(), "{r}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn list_across_unmasked_projects_only_is_unmasked() -> TestResult {
    let pii = Arc::new(FixedPii::new(&["Jane Doe", "jdoe"]));
    let h = unmasked_harness(Some(pii.clone()), true, ALLOW_ABC_UNMASKED, None).await?;
    mount_search_keys(&h, &["ABC-1", "ABC-2"]).await?;
    let env = h
        .submit("jira.search", json!({"jql": "assignee = jdoe"}))
        .await;
    let id = request_id(&env)?;
    let env = h.await_(&id, 20_000).await;
    assert_eq!(env.status, Status::Released, "{}", env.to_json_line());
    let data = env.data.ok_or("no data")?.to_string();
    assert!(data.contains("Jane Doe"), "{data}");
    assert_eq!(pii.calls(), 0);
    let r = released_record(&h, &id).await?;
    assert_eq!(r["pii"], json!({"skipped": "unmasked_rule"}));
    Ok(())
}

/// The rule set changes while an unmasked release is under way: the read waits for a person
/// instead of being released by the old set.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rule_set_change_during_an_unmasked_release_queues() -> TestResult {
    let pause = atlas_duck_core::Pause::new();
    let hooks = atlas_duck_core::TestHooks {
        pause_before_unmasked_release: Some(pause.clone()),
        ..atlas_duck_core::TestHooks::none()
    };
    let h = unmasked_harness(None, true, ALLOW_ABC_UNMASKED, Some(hooks)).await?;
    mount(&h, &full_issue("ABC-7")).await?;
    let env = h.submit(ISSUE, json!({"key": "ABC-7"})).await;
    let id = request_id(&env)?;
    tokio::time::timeout(Duration::from_secs(20), pause.reached.notified())
        .await
        .map_err(|_| "the unmasked release never started")?;
    // The flag is turned off in the file (an edit outside the app: the allows go off too).
    edit_rules(&h, |t| t.replace("unmasked = true\n", "")).await?;
    pause.release.notify_one();
    assert!(
        h.queued(&id, 5_000).await.is_some(),
        "the read should wait in the queue for a person"
    );
    let by_rule: Vec<Value> = records(&h, &id, EventType::READ_RELEASED)
        .await?
        .into_iter()
        .filter(|p| p.get("by_rule").is_some())
        .collect();
    assert!(by_rule.is_empty(), "released by the old set: {by_rule:?}");
    Ok(())
}

// R1-F1 (review loop 20261217-0843): a release is unmasked only if everything it carries comes from
// projects under unmasked allow rules. Linked items of another project are not covered.

/// ABC-7 (unmasked project) linking to `other` whose summary holds a person's name.
fn issue_linking_to(other: &str) -> Value {
    let mut issue = full_issue("ABC-7");
    issue["fields"]["issuelinks"] = json!([{
        "id": "1",
        "type": {"name": "Blocks"},
        "outwardIssue": {
            "key": other,
            "fields": {"summary": "Abmahnung Max Mustermann", "status": {"name": "Open"}}
        }
    }]);
    issue
}

async fn asserts_linked_summary_masked(rules: &str, other: &str) -> TestResult {
    let pii = Arc::new(FixedPii::new(&["Max Mustermann"]));
    let h = unmasked_harness(Some(pii.clone()), true, rules, None).await?;
    mount(&h, &issue_linking_to(other)).await?;
    let (id, env) = decided(&h).await?;
    assert_eq!(env.status, Status::Released, "{}", env.to_json_line());
    let data = env.data.ok_or("no data")?.to_string();
    assert!(
        !data.contains("Max Mustermann"),
        "linked item of {other} released unmasked: {data}"
    );
    assert!(pii.calls() >= 1, "the detector is never asked");
    let r = released_record(&h, &id).await?;
    assert!(r["pii"].get("skipped").is_none(), "{r}");
    Ok(())
}

/// Link to a project without any rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r1_f1_link_to_a_project_without_rule_is_masked() -> TestResult {
    asserts_linked_summary_masked(ALLOW_ABC_UNMASKED, "HR-7").await
}

/// Link to a project with a masked allow rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r1_f1_link_to_a_masked_project_is_masked() -> TestResult {
    let rules = format!("{ALLOW_ABC_UNMASKED}{ALLOW_DEF}");
    asserts_linked_summary_masked(&rules, "DEF-2").await
}

// R1-F1 probes: the other reference fields, and a link inside the unmasked project stays unmasked.
async fn released_with(
    rules: &str,
    fields: Value,
) -> Result<(Arc<FixedPii>, String, Value), TestError> {
    let pii = Arc::new(FixedPii::new(&["Max Mustermann"]));
    let h = unmasked_harness(Some(pii.clone()), true, rules, None).await?;
    let mut issue = full_issue("ABC-7");
    for (k, v) in fields.as_object().cloned().unwrap_or_default() {
        issue["fields"][k] = v;
    }
    mount(&h, &issue).await?;
    let (id, env) = decided(&h).await?;
    assert_eq!(env.status, Status::Released, "{}", env.to_json_line());
    let data = env.data.ok_or("no data")?.to_string();
    let r = released_record(&h, &id).await?;
    Ok((pii, data, r))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r1_f1_probe_parent_in_a_masked_project_is_masked() -> TestResult {
    let rules = format!("{ALLOW_ABC_UNMASKED}{ALLOW_DEF}");
    let parent = json!({"id": "9", "key": "DEF-1", "fields": {"summary": "Max Mustermann"}});
    let (pii, data, r) = released_with(&rules, json!({"parent": parent})).await?;
    assert!(!data.contains("Max Mustermann"), "{data}");
    assert!(pii.calls() >= 1 && r["pii"].get("skipped").is_none(), "{r}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r1_f1_probe_subtask_in_an_unruled_project_is_masked() -> TestResult {
    let sub = json!([{"id": "9", "key": "HR-3", "fields": {"summary": "Max Mustermann"}}]);
    let (pii, data, r) = released_with(ALLOW_ABC_UNMASKED, json!({"subtasks": sub})).await?;
    assert!(!data.contains("Max Mustermann"), "{data}");
    assert!(pii.calls() >= 1 && r["pii"].get("skipped").is_none(), "{r}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r1_f1_probe_links_inside_the_unmasked_project_stay_unmasked() -> TestResult {
    let sub = json!([{"id": "9", "key": "ABC-3", "fields": {"summary": "Max Mustermann"}}]);
    let (pii, data, r) = released_with(ALLOW_ABC_UNMASKED, json!({"subtasks": sub})).await?;
    assert!(data.contains("Max Mustermann"), "{data}");
    assert_eq!(pii.calls(), 0);
    assert_eq!(r["pii"], json!({"skipped": "unmasked_rule"}));
    Ok(())
}
