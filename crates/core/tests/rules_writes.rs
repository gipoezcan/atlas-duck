#![cfg(feature = "testing")]
//! M18 Task 10: writes under rules. The judges pin the targets enrichment resolved; an allowed,
//! unflagged, approvable preview is approved without a person (the approval binds the same
//! wire, the identity call and the stale check run as for a manual one); a denied target is
//! denied without one; everything else waits in the queue.

mod common;

use std::time::Duration;

use atlas_duck_atlassian::testing::{MockDc, fixtures};
use atlas_duck_audit::request_set::requests_from_json;
use atlas_duck_audit::{EventType, request_set_hash};
use atlas_duck_core::ops::{EnrichCtx, EnrichStep, EnrichVerdict, op_table};
use atlas_duck_core::rules::Target;
use atlas_duck_core::testing::{Channel, FaultPlan, Harness};
use atlas_duck_ipc::envelope::{ErrorCode, Status};
use common::confluence::{content_path, mount_page, page_with_storage};
use common::{TestError, TestResult, request_id};
use serde_json::{Value, json};
use wiremock::Mock;
use wiremock::matchers::{method, path, query_param};

const UPDATE: &str = "confluence.page.update";
const EDIT: &str = "jira.issue.edit";
const PAGE: &str = "65537";

const ALLOW_DOC: &str = r#"
[[rules]]
instance = "wiki"
target = "confluence_space:DOC"
applies = "write"
effect = "allow"
"#;

const ALLOW_ABC: &str = r#"
[[rules]]
instance = "jira-main"
target = "jira_project:ABC"
applies = "write"
effect = "allow"
"#;

const DENY_SEC: &str = r#"
[[rules]]
instance = "jira-main"
target = "jira_project:SEC"
applies = "write"
effect = "deny"
"#;

fn jira_target(k: &str) -> Target {
    Target::JiraProject(k.into())
}

fn space_target(k: &str) -> Target {
    Target::ConfluenceSpace(k.into())
}

// ---- pure: the targets each judge pins ---------------------------------------------------------

/// The op's rule driven the way the engine's staged driver does, over `answers`, then its judge.
fn judged(op: &str, params: &Value, answers: &[Value]) -> Result<EnrichVerdict, TestError> {
    let rule = op_table()
        .get(op)
        .and_then(|i| i.enrich)
        .ok_or_else(|| format!("{op} has no enrichment"))?;
    let spec = atlas_duck_registry::get(op).ok_or("unregistered op")?;
    let ctx = EnrichCtx { spec, params };
    let mut given: Vec<Value> = Vec::new();
    for _ in 0..8 {
        match (rule.plan)(&ctx, &given) {
            EnrichStep::Judge => break,
            EnrichStep::Fetch(calls) => {
                for _ in &calls {
                    let next = answers
                        .get(given.len())
                        .ok_or("the plan asked for more answers than the test gives")?;
                    given.push(next.clone());
                }
            }
        }
    }
    Ok((rule.judge)(&ctx, &given))
}

fn parsed(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

/// An issue answer under `key` (the key Jira returns), with a status and no assignee.
fn issue_under(key: &str) -> Value {
    let mut issue = parsed(fixtures::JIRA_ISSUE);
    issue["key"] = json!(key);
    issue["fields"]["assignee"] = Value::Null;
    issue
}

fn confluence_page(id: &str, space: &str, version: u64) -> Value {
    json!({
        "id": id, "type": "page", "status": "current", "title": "Release checklist",
        "version": {"number": version},
        "space": {"id": 98305, "key": space, "name": "Documentation", "type": "global"},
        "ancestors": [{"id": "65536", "type": "page", "status": "current", "title": "Home"}],
    })
}

#[test]
fn targets_pinned_per_write_op() -> TestResult {
    let targets = |v: EnrichVerdict| v.targets;

    // Jira: the project resolved for a create.
    let create = judged(
        "jira.issue.create",
        &json!({"project": "ABC", "issuetype": "Bug", "summary": "s"}),
        &[
            parsed(fixtures::JIRA_PROJECTS),
            parsed(fixtures::JIRA_CREATEMETA_ISSUETYPES),
            parsed(fixtures::JIRA_CREATEMETA_FIELDS),
        ],
    )?;
    assert_eq!(targets(create), Some(vec![jira_target("ABC")]));

    // Jira issue-key ops: the project of the key the fetch returned, not the key asked for.
    let edit = judged(
        EDIT,
        &json!({"key": "OLD-1", "fields": {"summary": "x"}}),
        &[issue_under("SEC-9")],
    )?;
    assert_eq!(targets(edit), Some(vec![jira_target("SEC")]));
    // An edit that touches no field fetches no issue.
    let nothing = judged(EDIT, &json!({"key": "ABC-1"}), &[])?;
    assert_eq!(targets(nothing), None);
    let transition = judged(
        "jira.issue.transition",
        &json!({"key": "OLD-1", "transition": "Done"}),
        &[parsed(fixtures::JIRA_TRANSITIONS), issue_under("SEC-9")],
    )?;
    assert_eq!(targets(transition), Some(vec![jira_target("SEC")]));
    let assign = judged(
        "jira.issue.assign",
        &json!({"key": "OLD-1", "assignee": null}),
        &[issue_under("SEC-9")],
    )?;
    assert_eq!(targets(assign), Some(vec![jira_target("SEC")]));
    // An answer without a key names nothing.
    let mut keyless = issue_under("SEC-9");
    keyless.as_object_mut().map(|o| o.remove("key"));
    let assign = judged(
        "jira.issue.assign",
        &json!({"key": "ABC-1", "assignee": null}),
        &[keyless],
    )?;
    assert_eq!(targets(assign), None);

    // No issue is fetched: no target, the request is asked.
    let link = judged(
        "jira.issuelink.create",
        &json!({"type": "Blocks", "inward": "ABC-1", "outward": "ABC-2"}),
        &[json!({"issueLinkTypes": [{
            "id": "1", "name": "Blocks", "inward": "is blocked by", "outward": "blocks"
        }]})],
    )?;
    assert_eq!(targets(link), None);
    let sprint = judged(
        "jira.sprint.move_issues",
        &json!({"id": 5, "issues": ["ABC-1"]}),
        &[json!({"id": 5, "name": "Sprint 5", "state": "active"})],
    )?;
    assert_eq!(targets(sprint), None);
    for op in [
        "jira.comment.add",
        "jira.worklog.add",
        "jira.backlog.move_issues",
    ] {
        assert!(
            op_table().get(op).is_some_and(|i| i.enrich.is_none()),
            "{op} enriches now: pin its targets"
        );
    }

    // Confluence: the space the fetch resolved.
    let storage = page_with_storage("<p>Check the build.</p>");
    let update = judged(
        UPDATE,
        &json!({"id": PAGE, "base_version": 7, "body": "<p>x</p>", "body_format": "storage"}),
        std::slice::from_ref(&storage),
    )?;
    assert_eq!(targets(update), Some(vec![space_target("DOC")]));
    let create = judged(
        "confluence.page.create",
        &json!({"space": "doc", "title": "T", "body": "x"}),
        &[
            json!({"key": "DOC", "name": "Documentation"}),
            json!({"results": [], "start": 0, "limit": 1, "size": 0}),
        ],
    )?;
    assert_eq!(targets(create), Some(vec![space_target("DOC")]));
    let moved = judged(
        "confluence.page.move",
        &json!({"id": PAGE, "parent": "123400"}),
        &[
            confluence_page(PAGE, "DOC", 7),
            confluence_page("123400", "DOC", 3),
        ],
    )?;
    assert_eq!(targets(moved), Some(vec![space_target("DOC")]));
    let comment = judged(
        "confluence.comment.add",
        &json!({"content_id": PAGE, "body": "hi"}),
        &[storage],
    )?;
    assert_eq!(targets(comment), Some(vec![space_target("DOC")]));

    // No space is read: no target.
    let labelled = json!({
        "id": PAGE, "type": "page", "status": "current", "title": "T",
        "metadata": {"labels": {"results": [], "start": 0, "limit": 200, "size": 0}},
    });
    let add = judged(
        "confluence.label.add",
        &json!({"id": PAGE, "labels": ["x"]}),
        std::slice::from_ref(&labelled),
    )?;
    assert_eq!(targets(add), None);
    let remove = judged(
        "confluence.label.remove",
        &json!({"id": PAGE, "label": "x"}),
        &[labelled],
    )?;
    assert_eq!(targets(remove), None);
    let upload = judged(
        "confluence.attachment.upload",
        &json!({"id": PAGE, "filename": "a.txt", "content_base64": "aGk="}),
        &[json!({"results": [], "start": 0, "limit": 50, "size": 0, "_links": {}})],
    )?;
    assert_eq!(targets(upload), None);
    Ok(())
}

// ---- engine ------------------------------------------------------------------------------------

async fn wiki_harness(rules: &str) -> Result<Harness, TestError> {
    Harness::builder()
        .confluence("wiki")
        .extra_config(rules)
        .start()
        .await
}

async fn jira_harness(rules: &str) -> Result<Harness, TestError> {
    Harness::builder()
        .jira("jira-main")
        .extra_config(rules)
        .start()
        .await
}

fn wiki(h: &Harness) -> Result<&MockDc, TestError> {
    h.mock("wiki").ok_or_else(|| "no confluence mock".into())
}

fn jira(h: &Harness) -> Result<&MockDc, TestError> {
    h.mock("jira-main").ok_or_else(|| "no jira mock".into())
}

fn page(version: u64, storage: &str) -> Value {
    let mut p = page_with_storage(storage);
    p["version"]["number"] = json!(version);
    p
}

fn update_params(body: &str) -> Value {
    json!({"id": PAGE, "base_version": 7, "body": body, "body_format": "storage"})
}

/// The stale check's `GET ?expand=version` answers the page at `version`.
async fn mount_stale_check(mock: &MockDc, version: u64) {
    Mock::given(method("GET"))
        .and(path(mock.path(&content_path(PAGE))))
        .and(query_param("expand", "version"))
        .respond_with(
            mock.response(200)
                .set_body_raw(page(version, "<p>x</p>").to_string(), "application/json"),
        )
        .mount(mock.server())
        .await;
}

async fn mount_put(mock: &MockDc) {
    Mock::given(method("PUT"))
        .and(path(mock.path(&content_path(PAGE))))
        .respond_with(
            mock.response(200)
                .set_body_raw(fixtures::CONFLUENCE_PAGE_UPDATED, "application/json"),
        )
        .mount(mock.server())
        .await;
}

async fn records(h: &Harness, id: &str, t: EventType) -> Result<Vec<Value>, TestError> {
    Ok(h.events(id)
        .await?
        .into_iter()
        .filter(|(e, _)| *e == t)
        .map(|(_, p)| p)
        .collect())
}

fn attention_events(h: &Harness) -> usize {
    h.capture()
        .on(Channel::UiEvent)
        .iter()
        .filter(|r| r.json.contains("\"Attention\""))
        .count()
}

async fn puts(mock: &MockDc) -> Vec<wiremock::Request> {
    mock.received()
        .await
        .into_iter()
        .filter(|r| r.method.as_str() == "PUT")
        .collect()
}

/// Submits, expects `pending`, and waits for the final envelope.
async fn decided(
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

/// Submits, expects `pending`, and waits until the write is in the queue.
async fn queued(h: &Harness, op: &str, params: Value) -> Result<String, TestError> {
    let env = h.submit(op, params).await;
    assert_eq!(env.status, Status::Pending, "{}", env.to_json_line());
    let id = request_id(&env)?;
    h.queued(&id, 20_000).await.ok_or("never queued")?;
    Ok(id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn allowed_page_update_auto_approved_and_executed() -> TestResult {
    let h = wiki_harness(ALLOW_DOC).await?;
    let mock = wiki(&h)?;
    mount_page(mock, PAGE, &page(7, "<p>old</p>")).await;
    mount_stale_check(mock, 7).await;
    mount_put(mock).await;
    let (id, env) = decided(&h, UPDATE, update_params("<p>new</p>")).await?;
    assert_eq!(env.status, Status::Succeeded, "{}", env.to_json_line());
    assert_eq!(attention_events(&h), 0, "an automatic decision is no news");
    assert!(h.decisions().queue_get(&id).is_none(), "never in the queue");

    // The approval is the manual one plus `by_rule`: the hash is that of the listed requests,
    // and those are the bytes that went out.
    let approved = records(&h, &id, EventType::WRITE_APPROVED).await?;
    let [a] = approved.as_slice() else {
        return Err(format!("{} WRITE_APPROVED records", approved.len()).into());
    };
    assert_eq!(a["by_rule"]["layer"], "user");
    assert_eq!(a["by_rule"]["rule"]["target"], "confluence_space:DOC");
    assert!(a["by_rule"]["rule_set_sha256"].is_string());
    let listed = requests_from_json(&a["requests"])?;
    assert_eq!(
        a["request_set_hash"],
        json!(hex::encode(request_set_hash(&listed)))
    );
    let sent = puts(mock).await;
    let [put] = sent.as_slice() else {
        return Err(format!("{} PUTs", sent.len()).into());
    };
    let [spec] = listed.as_slice() else {
        return Err("not one approved request".into());
    };
    assert_eq!(spec.method, "PUT");
    assert_eq!(
        spec.body_bytes, put.body,
        "the approved bytes are the sent bytes"
    );
    assert!(spec.resolved_url.ends_with(&content_path(PAGE)));
    assert!(
        records(&h, &id, EventType::PREVIEW_SHOWN).await?.is_empty(),
        "no person viewed it"
    );

    // Order on the wire: enrichment, the identity call, the stale check, the PUT.
    let seen: Vec<String> = mock
        .received()
        .await
        .iter()
        .map(|r| {
            let q = r.url.query().unwrap_or("");
            format!("{} {} {q}", r.method, r.url.path())
        })
        .collect();
    let at = |needle: &str| seen.iter().position(|s| s.contains(needle));
    let enrich = at("expand=body.storage").ok_or("no enrichment GET")?;
    let identity = seen
        .iter()
        .rposition(|s| s.contains("/rest/api/user/current"))
        .ok_or("no identity call")?;
    let stale = at("expand=version").ok_or("no stale check")?;
    let put = at("PUT ").ok_or("no PUT")?;
    assert!(
        enrich < identity && identity < put && stale < put,
        "{seen:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn moved_issue_denied_project_auto_denied() -> TestResult {
    let h = jira_harness(&format!("{ALLOW_ABC}{DENY_SEC}")).await?;
    // The key asked for names no rule; the issue Jira returns (it moved) is in a denied project.
    jira(&h)?
        .json(
            "/rest/api/2/issue/OLD-1",
            200,
            &issue_under_fields("SEC-9").to_string(),
        )
        .await;
    let (id, env) = decided(
        &h,
        EDIT,
        json!({"key": "OLD-1", "fields": {"summary": "x"}}),
    )
    .await?;
    assert_eq!(env.status, Status::Denied, "{}", env.to_json_line());
    let err = env.error.clone().ok_or("no error")?;
    assert_eq!(err.code, ErrorCode::DeniedByRule);
    assert_eq!(
        err.details.ok_or("no details")?.get("layer"),
        Some(&json!("user"))
    );
    assert!(
        !env.to_json_line().contains("SEC-9"),
        "{}",
        env.to_json_line()
    );
    let denied = records(&h, &id, EventType::WRITE_DENIED).await?;
    let [d] = denied.as_slice() else {
        return Err(format!("{} WRITE_DENIED records", denied.len()).into());
    };
    assert_eq!(d["reason"], Value::Null);
    assert_eq!(d["hint"]["code"], "denied_by_rule");
    assert_eq!(d["hint"]["details"], json!({"layer": "user"}));
    assert_eq!(d["by_rule"]["layer"], "user");
    assert_eq!(d["by_rule"]["rule"]["target"], "jira_project:SEC");
    assert!(
        records(&h, &id, EventType::WRITE_APPROVED)
            .await?
            .is_empty(),
        "nothing was approved"
    );
    let sent = common::test_hits(jira(&h)?).await;
    assert!(
        sent.iter().all(|r| r.method.as_str() == "GET"),
        "nothing was sent but the preview fetch"
    );
    assert_eq!(attention_events(&h), 0);
    assert!(h.decisions().queue_get(&id).is_none(), "never in the queue");
    Ok(())
}

/// The `GET issue?fields=summary` answer of an issue now under `key`.
fn issue_under_fields(key: &str) -> Value {
    json!({"id": "10001", "key": key, "fields": {"summary": "Login page times out"}})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flagged_duplicate_not_auto_approved() -> TestResult {
    let h = wiki_harness("").await?;
    let mock = wiki(&h)?;
    mount_page(mock, PAGE, &page(7, "<p>old</p>")).await;
    mount_stale_check(mock, 7).await;
    mount_put(mock).await;
    // The first one waits in the queue; the rules arrive afterwards.
    let first = queued(&h, UPDATE, update_params("<p>new</p>")).await?;
    let path = h.config_path();
    let mut now = std::fs::read_to_string(&path)?;
    now.push('\n');
    now.push_str(ALLOW_DOC);
    std::fs::write(&path, now)?;
    h.core().reload_rules().await?;
    // The same request again is a possible duplicate: a person decides it.
    let second = queued(&h, UPDATE, update_params("<p>new</p>")).await?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(h.decisions().queue_get(&second).is_some());
    assert!(
        records(&h, &second, EventType::WRITE_APPROVED)
            .await?
            .is_empty()
    );
    assert!(puts(mock).await.is_empty());
    assert!(h.decisions().queue_get(&first).is_some());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conflict_hold_not_auto_approved() -> TestResult {
    let h = jira_harness(ALLOW_ABC).await?;
    // The agent read another summary: a conflict, which only a person can look at.
    jira(&h)?
        .json(
            "/rest/api/2/issue/ABC-1",
            200,
            &issue_under_fields("ABC-1").to_string(),
        )
        .await;
    let id = queued(
        &h,
        EDIT,
        json!({"key": "ABC-1", "fields": {"summary": "new"}, "expected": {"summary": "old"}}),
    )
    .await?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let item = h.decisions().queue_get(&id).ok_or("left the queue")?;
    assert!(!item.approvable, "a conflict is not approvable");
    assert!(
        records(&h, &id, EventType::WRITE_APPROVED)
            .await?
            .is_empty()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn allowed_target_without_resolved_target_is_queued() -> TestResult {
    let h = jira_harness(ALLOW_ABC).await?;
    // A comment is not enriched: nothing says which project it lands in.
    let id = queued(
        &h,
        "jira.comment.add",
        json!({"key": "ABC-1", "body": "hello"}),
    )
    .await?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(h.decisions().queue_get(&id).is_some());
    assert!(
        records(&h, &id, EventType::WRITE_APPROVED)
            .await?
            .is_empty()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_return_goes_to_queue_not_auto() -> TestResult {
    let h = wiki_harness(ALLOW_DOC).await?;
    let mock = wiki(&h)?;
    mount_page(mock, PAGE, &page(7, "<p>old</p>")).await;
    // The page moved on between the approval and the send.
    mount_stale_check(mock, 8).await;
    mount_put(mock).await;
    let env = h.submit(UPDATE, update_params("<p>new</p>")).await;
    assert_eq!(env.status, Status::Pending, "{}", env.to_json_line());
    let id = request_id(&env)?;
    // Back in the queue as stale, approvable after its refresh.
    let mut back = false;
    for _ in 0..800 {
        if let Some(item) = h.decisions().queue_get(&id)
            && item.stale
            && item.approvable
        {
            back = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(back, "never came back to the queue");
    // A person decides from here: it is not approved a second time.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(h.decisions().queue_get(&id).is_some());
    assert_eq!(
        records(&h, &id, EventType::WRITE_APPROVED).await?.len(),
        1,
        "approved once, by the rule"
    );
    assert_eq!(records(&h, &id, EventType::WRITE_STALE).await?.len(), 1);
    assert!(puts(mock).await.is_empty(), "nothing was sent");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn denied_write_with_failing_deny_record_fails_closed() -> TestResult {
    let plan = FaultPlan::new();
    let h = Harness::builder()
        .jira("jira-main")
        .extra_config(&format!("{ALLOW_ABC}{DENY_SEC}"))
        .faults(plan.clone())
        .start()
        .await?;
    jira(&h)?
        .json(
            "/rest/api/2/issue/OLD-1",
            200,
            &issue_under_fields("SEC-9").to_string(),
        )
        .await;
    plan.fail_nth(EventType::WRITE_DENIED, 1);
    let (id, env) = decided(
        &h,
        EDIT,
        json!({"key": "OLD-1", "fields": {"summary": "x"}}),
    )
    .await?;
    assert_eq!(env.status, Status::Failed, "{}", env.to_json_line());
    assert_eq!(
        env.error.clone().ok_or("no error")?.code,
        ErrorCode::AuditFailure
    );
    assert!(h.decisions().queue_get(&id).is_none(), "not in the queue");
    assert!(
        h.approver().approve_unopened(&id).is_err(),
        "nobody can approve it afterwards"
    );
    assert!(
        records(&h, &id, EventType::WRITE_APPROVED)
            .await?
            .is_empty()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn auto_approval_that_cannot_be_recorded_sends_nothing() -> TestResult {
    let plan = FaultPlan::new();
    let h = Harness::builder()
        .confluence("wiki")
        .extra_config(ALLOW_DOC)
        .faults(plan.clone())
        .start()
        .await?;
    let mock = wiki(&h)?;
    mount_page(mock, PAGE, &page(7, "<p>old</p>")).await;
    mount_stale_check(mock, 7).await;
    mount_put(mock).await;
    plan.fail_nth(EventType::WRITE_APPROVED, 1);
    let (id, env) = decided(&h, UPDATE, update_params("<p>new</p>")).await?;
    assert_eq!(env.status, Status::Failed, "{}", env.to_json_line());
    assert!(puts(mock).await.is_empty(), "nothing was sent");
    assert!(h.decisions().queue_get(&id).is_none());
    // A request that failed is no news: nothing was queued for a person.
    assert_eq!(attention_events(&h), 0, "a failed write draws no attention");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn auto_approval_is_bound_to_the_revision_the_rules_judged() -> TestResult {
    use atlas_duck_core::edit::Edits;
    let h = jira_harness("").await?;
    jira(&h)?
        .json(
            "/rest/api/2/issue/ABC-1",
            200,
            &issue_under_fields("ABC-1").to_string(),
        )
        .await;
    let id = queued(
        &h,
        EDIT,
        json!({"key": "ABC-1", "fields": {"summary": "new"},
               "expected": {"summary": "Login page times out"}}),
    )
    .await?;
    let ap = h.approver();
    let judged = ap.rev(&id).map_err(common::de)?;
    // A person edits the write while the rules are still deciding on the revision they judged.
    let mut set = serde_json::Map::new();
    set.insert("fields.summary".into(), json!("newer"));
    ap.edit(
        &id,
        Edits {
            set,
            remove: Vec::new(),
        },
    )
    .map_err(common::de)?;
    let mut moved = false;
    for _ in 0..500 {
        if ap
            .item(&id)
            .is_some_and(|i| i.candidate_rev.counter > judged.counter && i.approvable)
        {
            moved = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(moved, "the edit never produced a new revision");
    // The stale judgment is refused; the write stays in the queue for the person.
    assert!(h.auto_approve_at(&id, judged).await.is_err());
    assert!(h.decisions().queue_get(&id).is_some(), "still queued");
    assert!(
        records(&h, &id, EventType::WRITE_APPROVED)
            .await?
            .is_empty(),
        "nothing was approved at the new revision"
    );
    // The current revision is the one a rule may approve.
    let current = ap.rev(&id).map_err(common::de)?;
    h.auto_approve_at(&id, current).await.map_err(common::de)?;
    let approved = records(&h, &id, EventType::WRITE_APPROVED).await?;
    assert_eq!(approved.len(), 1);
    assert!(approved[0]["by_rule"].is_object(), "{}", approved[0]);
    Ok(())
}
