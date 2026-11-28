#![cfg(feature = "testing")]
//! M18 Task 12: the "Recently decided" rows say which rule decided a request automatically.

mod common;

use atlas_duck_core::rules::{Applies, Effect, Layer};
use atlas_duck_core::testing::Harness;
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

const ADMIN_DENY_SEC: &str = r#"
[[admin_rules]]
instance = "jira-main"
target = "jira_project:SEC"
applies = "read_write"
effect = "deny"
"#;

async fn harness(rules: &str) -> Result<Harness, TestError> {
    Harness::builder()
        .jira("jira-main")
        .extra_config(rules)
        .start()
        .await
}

fn mock(h: &Harness) -> Result<&atlas_duck_atlassian::testing::MockDc, TestError> {
    h.mock("jira-main").ok_or_else(|| "no jira mock".into())
}

async fn submit(h: &Harness, params: Value) -> Result<String, TestError> {
    let env = h.submit(ISSUE, params).await;
    request_id(&env)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recent_marks_auto_release_with_rule() -> TestResult {
    let h = harness(ALLOW_ABC).await?;
    mount_issue(mock(&h)?, "ABC-7", &full_issue("ABC-7")).await;
    let id = submit(&h, json!({"key": "ABC-7"})).await?;
    let done = h.await_(&id, 20_000).await;
    assert_eq!(done.status, Status::Released, "{}", done.to_json_line());
    let row = h.approver().recent_row(&id).ok_or("no recent row")?;
    assert_eq!(row.status, Status::Released);
    let rule = row.decided_by_rule.ok_or("no rule on the row")?;
    assert_eq!(rule.layer, Layer::User);
    assert_eq!(rule.target.as_deref(), Some("jira_project:ABC"));
    assert_eq!(rule.applies, Some(Applies::Read));
    assert_eq!(rule.effect, Some(Effect::Allow));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recent_marks_precheck_rejection_as_denied_by_rule() -> TestResult {
    let h = harness(ADMIN_DENY_SEC).await?;
    let id = submit(&h, json!({"key": "SEC-7"})).await?;
    let row = h.approver().recent_row(&id).ok_or("no recent row")?;
    assert_eq!(row.status, Status::Failed);
    assert!(!row.needs_attention);
    let rule = row.decided_by_rule.ok_or("no rule on the row")?;
    assert_eq!(rule.layer, Layer::Admin);
    assert_eq!(rule.target.as_deref(), Some("jira_project:SEC"));
    assert_eq!(rule.applies, Some(Applies::ReadWrite));
    assert_eq!(rule.effect, Some(Effect::Deny));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recent_manual_decision_has_no_rule() -> TestResult {
    let h = harness("").await?;
    mount_issue(mock(&h)?, "ABC-7", &full_issue("ABC-7")).await;
    let id = submit(&h, json!({"key": "ABC-7"})).await?;
    h.queued(&id, 20_000).await.ok_or("never queued")?;
    h.approver().release(&id).map_err(de)?;
    let row = h.approver().recent_row(&id).ok_or("no recent row")?;
    assert_eq!(row.status, Status::Released);
    assert!(row.decided_by_rule.is_none(), "{row:?}");
    // A plain rejection (validation) is not listed at all.
    let bad = submit(&h, json!({"key": ""})).await?;
    assert!(h.approver().recent_row(&bad).is_none());
    Ok(())
}
