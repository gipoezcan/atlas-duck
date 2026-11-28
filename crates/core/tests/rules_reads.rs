#![cfg(feature = "testing")]
//! M18 Task 9: reads under rules. Denied items are stripped before the candidate exists, an
//! all-allowed result is released without a person, a denied single item is denied without one,
//! and everything else waits in the queue with the drops already applied.

mod common;

use atlas_duck_audit::EventType;
use atlas_duck_core::testing::{Channel, FaultPlan, Harness};
use atlas_duck_ipc::envelope::{ErrorCode, Status};
use common::jira::{full_issue, mount_issue};
use common::{TestError, TestResult, de, request_id};
use serde_json::{Value, json};
use wiremock::Mock;
use wiremock::matchers::{method, path};

const ISSUE: &str = "jira.issue.get";
const SEARCH: &str = "jira.search";

const ALLOW_ABC: &str = r#"
[[rules]]
instance = "jira-main"
target = "jira_project:ABC"
applies = "read"
effect = "allow"
"#;

const DENY_SEC: &str = r#"
[[rules]]
instance = "jira-main"
target = "jira_project:SEC"
applies = "read"
effect = "deny"
"#;

const ALWAYS_ASK_ABC: &str = r#"
[[admin_rules]]
instance = "jira-main"
target = "jira_project:ABC"
applies = "read"
effect = "always_ask"
"#;

async fn harness(rules: &str) -> Result<Harness, TestError> {
    Harness::builder()
        .jira("jira-main")
        .extra_config(rules)
        .start()
        .await
}

fn jira(h: &Harness) -> Result<&atlas_duck_atlassian::testing::MockDc, TestError> {
    h.mock("jira-main").ok_or_else(|| "no jira mock".into())
}

async fn records(h: &Harness, id: &str, t: EventType) -> Result<Vec<Value>, TestError> {
    Ok(h.events(id)
        .await?
        .into_iter()
        .filter(|(e, _)| *e == t)
        .map(|(_, p)| p)
        .collect())
}

/// How many `Attention` UI events the engine emitted.
fn attention_events(h: &Harness) -> usize {
    h.capture()
        .on(Channel::UiEvent)
        .iter()
        .filter(|r| r.json.contains("\"Attention\""))
        .count()
}

/// Submits `op`, expects `pending`, and waits for the final envelope of an automatic decision.
async fn decided_at_once(
    h: &Harness,
    op: &str,
    params: Value,
) -> Result<(String, atlas_duck_ipc::envelope::Envelope), TestError> {
    let env = h.submit(op, params).await;
    assert_eq!(env.status, Status::Pending, "{}", env.to_json_line());
    let id = request_id(&env)?;
    let done = h.await_(&id, 20_000).await;
    Ok((id, done))
}

/// Submits `op`, expects `pending`, and waits until the read is in the queue.
async fn queued(h: &Harness, op: &str, params: Value) -> Result<String, TestError> {
    let env = h.submit(op, params).await;
    assert_eq!(env.status, Status::Pending, "{}", env.to_json_line());
    let id = request_id(&env)?;
    h.queued(&id, 20_000).await.ok_or("never queued")?;
    Ok(id)
}

/// `POST /rest/api/2/search` answers one page of issues with these keys.
async fn mount_search_keys(mock: &atlas_duck_atlassian::testing::MockDc, keys: &[&str]) {
    let issues: Vec<Value> = keys
        .iter()
        .enumerate()
        .map(|(n, k)| {
            json!({
                "id": (10_001 + n).to_string(),
                "key": k,
                "self": format!("https://jira.corp.example/rest/api/2/issue/{}", 10_001 + n),
                "fields": {"summary": format!("issue {k}")}
            })
        })
        .collect();
    let page = json!({
        "startAt": 0, "maxResults": 50, "total": issues.len(), "issues": issues
    });
    Mock::given(method("POST"))
        .and(path(mock.path("/rest/api/2/search")))
        .respond_with(
            mock.response(200)
                .set_body_raw(page.to_string(), "application/json"),
        )
        .mount(mock.server())
        .await;
}

fn keys_of(result: &Value) -> Vec<String> {
    result["issues"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|i| i["key"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn allowed_issue_get_auto_released_without_queue() -> TestResult {
    let h = harness(ALLOW_ABC).await?;
    mount_issue(jira(&h)?, "ABC-7", &full_issue("ABC-7")).await;
    let (id, env) = decided_at_once(&h, ISSUE, json!({"key": "ABC-7"})).await?;
    assert_eq!(env.status, Status::Released, "{}", env.to_json_line());
    assert_eq!(env.data.ok_or("no data")?["result"]["key"], "ABC-7");
    assert_eq!(attention_events(&h), 0, "an automatic decision is no news");
    let released = records(&h, &id, EventType::READ_RELEASED).await?;
    let [r] = released.as_slice() else {
        return Err(format!("{} READ_RELEASED records", released.len()).into());
    };
    assert_eq!(r["by_rule"]["layer"], "user");
    assert_eq!(r["by_rule"]["rule"]["target"], "jira_project:ABC");
    assert!(r["by_rule"]["rule_set_sha256"].is_string());
    assert!(r.get("rule_drops").is_none(), "nothing was removed: {r}");
    assert!(
        records(&h, &id, EventType::PREVIEW_SHOWN).await?.is_empty(),
        "no person viewed it"
    );
    assert!(h.decisions().queue_get(&id).is_none(), "never in the queue");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn denied_issue_get_after_fetch_auto_denied_with_code() -> TestResult {
    let h = harness(&format!("{ALLOW_ABC}{DENY_SEC}")).await?;
    // The key asked for names no rule; the issue Jira returns (it moved) is in a denied project.
    mount_issue(jira(&h)?, "OLD-7", &full_issue("SEC-7")).await;
    let (id, env) = decided_at_once(&h, ISSUE, json!({"key": "OLD-7"})).await?;
    assert_eq!(env.status, Status::Denied, "{}", env.to_json_line());
    let err = env.error.clone().ok_or("no error")?;
    assert_eq!(err.code, ErrorCode::DeniedByRule);
    assert_eq!(
        err.details.ok_or("no details")?.get("layer"),
        Some(&json!("user"))
    );
    assert!(
        !env.to_json_line().contains("SEC-7"),
        "no trace of the denied content: {}",
        env.to_json_line()
    );
    let denied = records(&h, &id, EventType::READ_DENIED).await?;
    let [d] = denied.as_slice() else {
        return Err(format!("{} READ_DENIED records", denied.len()).into());
    };
    assert_eq!(d["reason"], Value::Null);
    assert_eq!(d["by_rule"]["layer"], "user");
    assert_eq!(d["by_rule"]["rule"]["target"], "jira_project:SEC");
    assert!(
        records(&h, &id, EventType::READ_RELEASED).await?.is_empty(),
        "nothing was released"
    );
    assert_eq!(attention_events(&h), 0);
    assert!(h.decisions().queue_get(&id).is_none(), "never in the queue");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mixed_search_queued_with_drops_applied() -> TestResult {
    let h = harness(&format!("{ALLOW_ABC}{DENY_SEC}")).await?;
    // XYZ has no rule: the read must be asked, but SEC-2 is gone before anyone looks.
    mount_search_keys(jira(&h)?, &["ABC-1", "SEC-2", "XYZ-3"]).await;
    let id = queued(&h, SEARCH, json!({"jql": "project in (ABC, SEC, XYZ)"})).await?;
    assert_eq!(attention_events(&h), 1);

    let ap = h.approver();
    let opened = ap.open(&id).map_err(de)?;
    let rev = ap.rev(&id).map_err(de)?;
    let page = h.decisions().raw_page(&id, rev, 0).map_err(de)?;
    let shown: Value = serde_json::from_slice(&page.bytes)?;
    assert_eq!(keys_of(&shown), ["ABC-1", "XYZ-3"]);
    assert!(!String::from_utf8_lossy(&page.bytes).contains("SEC-2"));
    assert!(
        !serde_json::to_string(&opened.preview)?.contains("SEC-2"),
        "the preview lacks the denied issue"
    );

    ap.release(&id).map_err(de)?;
    let env = h.await_(&id, 5000).await;
    assert_eq!(env.status, Status::Released, "{}", env.to_json_line());
    let meta = env.meta.clone().ok_or("no meta")?;
    assert_eq!(meta["rule_drops"], json!({"items": 1, "refs": 0}));
    assert_eq!(meta["page"]["returned"], 2);
    assert_eq!(meta["page"]["total"], 2);
    assert!(
        meta.get("redactions").is_none(),
        "rule drops are not redactions: {meta}"
    );
    let result = env.data.ok_or("no data")?["result"].clone();
    assert_eq!(keys_of(&result), ["ABC-1", "XYZ-3"]);
    assert_eq!(result["total"], 2);

    let released = records(&h, &id, EventType::READ_RELEASED).await?;
    let [r] = released.as_slice() else {
        return Err(format!("{} READ_RELEASED records", released.len()).into());
    };
    assert_eq!(r["rule_drops"], json!({"items": ["SEC-2"], "refs": []}));
    assert!(r.get("by_rule").is_none(), "a person decided it: {r}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rule_drops_survive_cache_eviction_rebuild() -> TestResult {
    let h = harness(&format!("{ALLOW_ABC}{DENY_SEC}")).await?;
    mount_search_keys(jira(&h)?, &["ABC-1", "SEC-2", "XYZ-3"]).await;
    let id = queued(&h, SEARCH, json!({"jql": "project in (ABC, SEC, XYZ)"})).await?;
    let ap = h.approver();
    let before = ap.rev(&id).map_err(de)?;
    ap.open(&id).map_err(de)?;

    // The rule that stripped SEC-2 is lifted, and the candidate is evicted: the rebuild applies
    // the stored plan, not today's rules, or its hash would not match.
    let cfg = h.config_path();
    let text = std::fs::read_to_string(&cfg)?;
    std::fs::write(
        &cfg,
        text.replace("effect = \"deny\"", "effect = \"allow\""),
    )?;
    h.core().reload_rules().await?;
    h.evict_candidate(&id);

    ap.release(&id).map_err(de)?;
    let env = h.await_(&id, 5000).await;
    assert_eq!(env.status, Status::Released, "{}", env.to_json_line());
    let result = env.data.ok_or("no data")?["result"].clone();
    assert_eq!(keys_of(&result), ["ABC-1", "XYZ-3"]);
    let released = records(&h, &id, EventType::READ_RELEASED).await?;
    assert_eq!(
        released[0]["candidate_rev"]["candidate_hash"],
        json!(
            before
                .candidate_hash
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        )
    );
    assert_eq!(
        released[0]["rule_drops"],
        json!({"items": ["SEC-2"], "refs": []})
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn allowed_issue_with_denied_link_released_with_ref_drops() -> TestResult {
    let h = harness(&format!("{ALLOW_ABC}{DENY_SEC}")).await?;
    let mut issue = full_issue("ABC-7");
    issue["fields"]["issuelinks"] = json!([
        {"id": "1", "type": {"name": "Blocks"}, "outwardIssue": {"key": "ABC-8"}},
        {"id": "2", "type": {"name": "Blocks"}, "inwardIssue": {"key": "SEC-9"}}
    ]);
    mount_issue(jira(&h)?, "ABC-7", &issue).await;
    let (id, env) = decided_at_once(&h, ISSUE, json!({"key": "ABC-7"})).await?;
    assert_eq!(env.status, Status::Released, "{}", env.to_json_line());
    assert_eq!(
        env.meta.clone().ok_or("no meta")?["rule_drops"],
        json!({"items": 0, "refs": 1})
    );
    let result = env.data.ok_or("no data")?["result"].clone();
    let links = result["fields"]["issuelinks"].as_array().ok_or("links")?;
    assert_eq!(links.len(), 1);
    assert!(!result.to_string().contains("SEC-9"));
    let released = records(&h, &id, EventType::READ_RELEASED).await?;
    assert_eq!(
        released[0]["rule_drops"],
        json!({"items": [], "refs": ["SEC-9"]})
    );
    assert_eq!(released[0]["by_rule"]["layer"], "user");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocked_redaction_never_auto_released() -> TestResult {
    let h = harness(ALLOW_ABC).await?;
    // A rendered comment mirror entry without a counterpart: the §5.3 mirror check blocks the
    // candidate, so no person could release it either.
    let mut issue = full_issue("ABC-7");
    issue["fields"]["comment"] = json!({
        "total": 1, "startAt": 0, "maxResults": 50,
        "comments": [{"id": "7", "body": "plain"}]
    });
    issue["renderedFields"] = json!({"comment": {"comments": [
        {"id": "7", "body": "<p>plain</p>"},
        {"id": "9", "body": "<p>orphan</p>"}
    ]}});
    mount_issue(jira(&h)?, "ABC-7", &issue).await;
    let id = queued(
        &h,
        ISSUE,
        json!({"key": "ABC-7", "fields": ["summary", "comment"], "rendered": true}),
    )
    .await?;
    assert_eq!(attention_events(&h), 1, "asked, not decided");
    assert!(records(&h, &id, EventType::READ_RELEASED).await?.is_empty());
    let queued_item = h.decisions().queue_get(&id).ok_or("not in the queue")?;
    drop(queued_item);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admin_always_ask_queues_despite_user_allow() -> TestResult {
    let h = harness(&format!("{ALLOW_ABC}{ALWAYS_ASK_ABC}")).await?;
    mount_issue(jira(&h)?, "ABC-7", &full_issue("ABC-7")).await;
    let id = queued(&h, ISSUE, json!({"key": "ABC-7"})).await?;
    assert_eq!(attention_events(&h), 1);
    assert!(records(&h, &id, EventType::READ_RELEASED).await?.is_empty());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_rules_behaves_as_before() -> TestResult {
    let h = harness("").await?;
    mount_issue(jira(&h)?, "ABC-7", &full_issue("ABC-7")).await;
    let id = queued(&h, ISSUE, json!({"key": "ABC-7"})).await?;
    assert_eq!(attention_events(&h), 1);
    let ap = h.approver();
    ap.release(&id).map_err(de)?;
    let env = h.await_(&id, 5000).await;
    assert_eq!(env.status, Status::Released, "{}", env.to_json_line());
    let meta = env.meta.clone().unwrap_or(Value::Null);
    assert!(meta.get("rule_drops").is_none(), "{meta}");
    let released = records(&h, &id, EventType::READ_RELEASED).await?;
    assert!(released[0].get("by_rule").is_none());
    assert!(released[0].get("rule_drops").is_none());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn denied_read_with_failing_deny_record_is_never_releasable() -> TestResult {
    let plan = FaultPlan::new();
    let h = Harness::builder()
        .jira("jira-main")
        .extra_config(&format!("{ALLOW_ABC}{DENY_SEC}"))
        .faults(plan.clone())
        .start()
        .await?;
    mount_issue(jira(&h)?, "OLD-7", &full_issue("SEC-7")).await;
    plan.fail_nth(EventType::READ_DENIED, 1);
    let (id, env) = decided_at_once(&h, ISSUE, json!({"key": "OLD-7"})).await?;
    // Fail closed: the request ended failed; the agent got the failure and never the content.
    assert_eq!(env.status, Status::Failed, "{}", env.to_json_line());
    assert_eq!(
        env.error.clone().ok_or("no error")?.code,
        ErrorCode::AuditFailure
    );
    assert!(
        !env.to_json_line().contains("SEC-7"),
        "{}",
        env.to_json_line()
    );
    assert!(records(&h, &id, EventType::READ_RELEASED).await?.is_empty());
    assert!(records(&h, &id, EventType::READ_DENIED).await?.is_empty());
    // Nobody can make it releasable afterwards: release, redaction and preview are all refused.
    let ap = h.approver();
    assert!(ap.release_unopened(&id).is_err());
    assert!(ap.release(&id).is_err());
    assert!(ap.open(&id).is_err());
    assert!(h.decisions().queue_get(&id).is_none(), "not in the queue");
    assert!(records(&h, &id, EventType::READ_RELEASED).await?.is_empty());
    Ok(())
}

const WIKI_ALLOW_DEV_DENY_SECRET: &str = "[[rules]]\ninstance = \"wiki\"\ntarget = \"confluence_space:DEV\"\napplies = \"read\"\neffect = \"allow\"\n\n[[rules]]\ninstance = \"wiki\"\ntarget = \"confluence_space:SECRET\"\napplies = \"read\"\neffect = \"deny\"\n";

/// `confluence.page.history` with `version` returns a historical page body that carries its
/// `space`, so rules decide it like a page read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn page_history_version_in_denied_space_is_denied() -> TestResult {
    let h = Harness::builder()
        .confluence("wiki")
        .extra_config(WIKI_ALLOW_DEV_DENY_SECRET)
        .start()
        .await?;
    let mock = h.mock("wiki").ok_or("no wiki mock")?;
    let mut page = common::confluence::page_with_storage("<p>old text</p>");
    page["space"] = json!({"key": "SECRET"});
    page["title"] = json!("TOPSECRET-TITLE");
    common::confluence::mount_history_version(mock, "65537", 2, &page).await;
    let (id, env) = decided_at_once(
        &h,
        "confluence.page.history",
        json!({"id": "65537", "version": 2}),
    )
    .await?;
    assert_eq!(env.status, Status::Denied, "{}", env.to_json_line());
    assert_eq!(
        env.error.clone().ok_or("no error")?.code,
        ErrorCode::DeniedByRule
    );
    assert!(!env.to_json_line().contains("TOPSECRET-TITLE"));
    assert_eq!(records(&h, &id, EventType::READ_DENIED).await?.len(), 1);
    assert!(records(&h, &id, EventType::READ_RELEASED).await?.is_empty());

    // The same read in an allowed space is released without a person.
    let mut ok = common::confluence::page_with_storage("<p>old text</p>");
    ok["space"] = json!({"key": "DEV"});
    common::confluence::mount_history_version(mock, "65538", 2, &ok).await;
    let (_, env) = decided_at_once(
        &h,
        "confluence.page.history",
        json!({"id": "65538", "version": 2}),
    )
    .await?;
    assert_eq!(env.status, Status::Released, "{}", env.to_json_line());
    Ok(())
}

/// The history summary (and the label list, pinned in `rules::strip`'s tests) names a page id only
/// and returns no space: rules can neither deny nor allow it, so it asks, a deny rule or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn page_history_summary_asks_even_with_deny_rule() -> TestResult {
    let h = Harness::builder()
        .confluence("wiki")
        .extra_config(WIKI_ALLOW_DEV_DENY_SECRET)
        .start()
        .await?;
    let mock = h.mock("wiki").ok_or("no wiki mock")?;
    common::confluence::mount_history_summary(
        mock,
        "65537",
        &json!({"latest": true, "createdBy": null,
                "createdDate": "2026-08-20T10:00:00.000+0200",
                "lastUpdated": {"when": "2026-08-20T10:00:00.000+0200", "number": 1},
                "previousVersion": null, "contributors": {"publishers": {"users": []}}}),
    )
    .await;
    // The summary asks, though the page may be in a denied space.
    let id = queued(&h, "confluence.page.history", json!({"id": "65537"})).await?;
    assert!(h.decisions().queue_get(&id).is_some(), "waits in the queue");
    assert!(records(&h, &id, EventType::READ_DENIED).await?.is_empty());
    assert!(records(&h, &id, EventType::READ_RELEASED).await?.is_empty());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn denied_too_large_confluence_page_is_not_released_as_content() -> TestResult {
    // A denied page whose Markdown passes the release cap never gets a plan (it is never
    // converted): it is the "too large" outcome card, a code and no page content. Pinned.
    let h = Harness::builder()
        .confluence("wiki")
        .extra_config(
            "[[rules]]\ninstance = \"wiki\"\ntarget = \"confluence_space:SECRET\"\napplies = \"read\"\neffect = \"deny\"\n",
        )
        .start()
        .await?;
    let mock = h.mock("wiki").ok_or("no wiki mock")?;
    let mut page =
        common::confluence::page_with_storage(&common::confluence::amplified_storage(170_000));
    page["space"] = json!({"key": "SECRET"});
    page["title"] = json!("TOPSECRET-TITLE");
    common::confluence::mount_page(mock, "65537", &page).await;
    let id = queued(&h, "confluence.page.get", json!({"id": "65537"})).await?;
    let preview = h.approver().open(&id).map_err(de)?.preview;
    assert!(
        matches!(
            preview.body,
            atlas_duck_preview::PreviewBody::Outcome { .. }
        ),
        "an outcome card"
    );
    assert!(!serde_json::to_string(&preview)?.contains("TOPSECRET-TITLE"));
    h.approver().release(&id).map_err(de)?;
    let env = h.await_(&id, 5000).await;
    assert_eq!(env.status, Status::Failed, "{}", env.to_json_line());
    assert_eq!(
        env.error.clone().ok_or("no error")?.code,
        ErrorCode::ResultTooLarge
    );
    assert!(!env.to_json_line().contains("TOPSECRET-TITLE"));
    Ok(())
}
