#![cfg(feature = "testing")]
//! `atlas.all` (M8 Task 13, PD-144, §9.2, §13 I-21/I-22 Jira half): one host call that pages
//! through a paginated read op, one committed `SCRIPT_CALL {call_id, page}` per page before the
//! next request, every page counted against `max_calls`/`max_fetch_mb`, catchable rejections that
//! carry no partial data, and the op's native shape on success.

mod common;

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use atlas_duck_atlassian::testing::fixtures;
use atlas_duck_audit::EventType;
use atlas_duck_core::audit_port::AuditPort;
use atlas_duck_core::testing::{FakeScriptRunner, Harness, ScriptPlan, host_call};
use atlas_duck_core::{KillReason, RunEnd};
use atlas_duck_ipc::envelope::Status;
use atlas_duck_ipc::sandbox::{HostCall, HostCallResult};
use atlas_duck_preview::warning::WarningId;
use atlas_duck_preview::{PreviewBody, ProvenanceRow};
use common::{TestError, TestResult, de, request_id};
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, Request, Respond, ResponseTemplate};

const SRC: &str = "return 1;";

fn result_end(value: Value) -> RunEnd {
    RunEnd::Result {
        value,
        logs: Vec::new(),
        stderr: String::new(),
    }
}

/// `atlas.all("jira.search", params)`.
fn all_call(id: u64, params: Value) -> HostCall {
    let mut call = host_call(id, "jira.search", params);
    call.all = true;
    call
}

fn search_all(id: u64, max: u64) -> HostCall {
    all_call(id, json!({ "jql": "project = ABC", "max": max }))
}

/// What the search mock saw of one page request.
#[derive(Debug, Clone, Copy)]
struct Hit {
    start_at: u64,
    max_results: u64,
    /// `SCRIPT_CALL` records committed when the request arrived.
    committed: usize,
}

/// The paged `POST /rest/api/2/search` answer, keyed on the body's `startAt`: `total` issues
/// (`ABC-<n>`), at most `page` per request (fewer when the request asks fewer), each with a
/// summary of `pad` bytes. Page 0 reports `first_total` (when set) instead of `total`, so a test
/// tells the first page's totals from the last page's. `server_max` clamps the page size as a
/// server does (the page then reports it as `maxResults`). `exact` pads every page body with
/// trailing whitespace to that many bytes. `stall_at` delays the answer at that offset.
#[derive(Clone)]
struct Pages {
    port: Arc<dyn AuditPort>,
    template: ResponseTemplate,
    total: u64,
    first_total: Option<u64>,
    server_max: Option<u64>,
    pad: usize,
    exact: Option<usize>,
    stall_at: Option<(u64, Duration)>,
    /// Answers this status (no body) at that offset.
    status_at: Option<(u64, u16)>,
    hits: Arc<Mutex<Vec<Hit>>>,
}

impl Pages {
    fn new(h: &Harness, total: u64) -> Result<Pages, TestError> {
        let mock = h.mock("jira-main").ok_or("no jira mock")?;
        Ok(Pages {
            port: h.port(),
            template: mock.response(200),
            total,
            first_total: None,
            server_max: None,
            pad: 0,
            exact: None,
            stall_at: None,
            status_at: None,
            hits: Arc::new(Mutex::new(Vec::new())),
        })
    }

    async fn mount(self, h: &Harness) -> Result<Arc<Mutex<Vec<Hit>>>, TestError> {
        let mock = h.mock("jira-main").ok_or("no jira mock")?;
        let hits = self.hits.clone();
        Mock::given(method("POST"))
            .and(path(mock.path("/rest/api/2/search")))
            .respond_with(self)
            .with_priority(1)
            .mount(mock.server())
            .await;
        Ok(hits)
    }

    fn committed_calls(&self) -> usize {
        self.port
            .recent_headers(Duration::from_secs(3600))
            .map(|hs| {
                hs.iter()
                    .filter(|h| h.event_type == EventType::SCRIPT_CALL)
                    .count()
            })
            .unwrap_or(usize::MAX)
    }
}

impl Respond for Pages {
    fn respond(&self, r: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
        let start = body["startAt"].as_u64().unwrap_or(0);
        let asked = body["maxResults"].as_u64().unwrap_or(50);
        self.hits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Hit {
                start_at: start,
                max_results: asked,
                committed: self.committed_calls(),
            });
        if let Some((at, status)) = self.status_at
            && at == start
        {
            return ResponseTemplate::new(status);
        }
        let size = self.server_max.map_or(asked, |m| m.min(asked));
        let count = size.min(self.total.saturating_sub(start));
        let total = match self.first_total {
            Some(t) if start == 0 => t,
            _ => self.total,
        };
        let issues: Vec<Value> = (start..start + count)
            .map(|i| {
                json!({
                    "id": (10_001 + i).to_string(),
                    "key": format!("ABC-{}", i + 1),
                    "fields": { "summary": format!("{}{}", i + 1, "s".repeat(self.pad)) }
                })
            })
            .collect();
        let mut text = json!({
            "expand": "schema,names",
            "startAt": start,
            "maxResults": size,
            "total": total,
            "issues": issues,
        })
        .to_string();
        if let Some(n) = self.exact {
            let fill = n.saturating_sub(text.len());
            text.push_str(&" ".repeat(fill));
        }
        let t = self.template.clone().set_body_raw(text, "application/json");
        match self.stall_at {
            Some((at, d)) if at == start => t.set_delay(d),
            _ => t,
        }
    }
}

async fn harness(plans: Vec<ScriptPlan>) -> Result<(Harness, Arc<FakeScriptRunner>), TestError> {
    let runner = FakeScriptRunner::new(plans);
    let h = Harness::builder()
        .jira("jira-main")
        .scripts(runner.clone())
        .start()
        .await?;
    h.mock("jira-main")
        .ok_or("no jira mock")?
        .json(
            "/rest/api/2/issue/ABC-1",
            200,
            atlas_duck_atlassian::testing::fixtures::JIRA_ISSUE,
        )
        .await;
    Ok((h, runner))
}

async fn submit(h: &Harness, params: Value) -> Result<String, TestError> {
    let env = h.submit_script(params).await;
    assert_eq!(env.status, Status::Pending, "{}", env.to_json_line());
    request_id(&env)
}

async fn wait_for<F: Fn() -> bool>(what: &str, f: F) -> TestResult {
    for _ in 0..1000 {
        if f() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Err(format!("timed out waiting for {what}").into())
}

fn hits_of(hits: &Mutex<Vec<Hit>>) -> Vec<Hit> {
    hits.lock().unwrap_or_else(PoisonError::into_inner).clone()
}

/// The `SCRIPT_CALL` records of a request, in order.
async fn script_calls(h: &Harness, id: &str) -> Result<Vec<Value>, TestError> {
    Ok(h.events(id)
        .await?
        .into_iter()
        .filter(|(t, _)| *t == EventType::SCRIPT_CALL)
        .map(|(_, p)| p)
        .collect())
}

/// The answers as `ok` or the rejection class (an answer can be megabytes of issues).
fn outline(results: &[HostCallResult]) -> Vec<String> {
    results
        .iter()
        .map(|r| match r {
            HostCallResult::Ok(_) => "ok".to_owned(),
            HostCallResult::Rejected { class, .. } => class.clone(),
        })
        .collect()
}

/// The single answer of a run as `(class, details)` of a rejection.
fn single_rejection(results: &[HostCallResult]) -> Result<(String, Value), TestError> {
    match results {
        [HostCallResult::Rejected { class, details }] => Ok((class.clone(), details.clone())),
        other => Err(format!("expected one rejection, got {:?}", outline(other)).into()),
    }
}

fn keys(result: &Value) -> Vec<String> {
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
async fn i22_all_native_shape_items_concatenated_totals_unchanged() -> TestResult {
    let (h, runner) = harness(vec![ScriptPlan::new(
        vec![search_all(1, 100)],
        result_end(json!(1)),
    )])
    .await?;
    let mut pages = Pages::new(&h, 700)?;
    pages.first_total = Some(750);
    let hits = pages.mount(&h).await?;
    let id = submit(&h, json!({ "source": SRC })).await?;
    h.queued(&id, 20_000).await.ok_or("never queued")?;
    assert_eq!(hits_of(&hits).len(), 7);
    let result = match runner.results().as_slice() {
        [HostCallResult::Ok(v)] => v.clone(),
        other => return Err(format!("unexpected answers: {:?}", outline(other)).into()),
    };
    // The native shape: the first page's object, the items of every page under `issues` in
    // order, the server total as the last page sent it, every other key from the first page.
    let want: Vec<String> = (1..=700).map(|n| format!("ABC-{n}")).collect();
    assert_eq!(keys(&result), want);
    assert_eq!(result["total"], 700);
    assert_eq!(result["startAt"], 0);
    assert_eq!(result["maxResults"], 100);
    assert_eq!(result["expand"], "schema,names");
    let mut names: Vec<&String> = result.as_object().ok_or("not an object")?.keys().collect();
    names.sort();
    assert_eq!(
        names,
        ["expand", "issues", "maxResults", "startAt", "total"]
    );
    Ok(())
}

/// The paged `GET /rest/agile/1.0/board` answer, keyed on the query's `startAt`/`maxResults`:
/// `total` boards, `isLast` true only on the page that ends them.
struct Boards {
    template: ResponseTemplate,
    total: u64,
    /// `(startAt, maxResults)` of each request.
    hits: Arc<Mutex<Vec<(u64, u64)>>>,
}

impl Respond for Boards {
    fn respond(&self, r: &Request) -> ResponseTemplate {
        let query = |key: &str| {
            r.url
                .query_pairs()
                .find(|(k, _)| k == key)
                .and_then(|(_, v)| v.parse::<u64>().ok())
        };
        let start = query("startAt").unwrap_or(0);
        let max = query("maxResults").unwrap_or(50);
        self.hits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((start, max));
        let count = max.min(self.total.saturating_sub(start));
        let body = fixtures::jira_board_page(start, max, Some(self.total), count);
        self.template.clone().set_body_raw(body, "application/json")
    }
}

/// T13 review I-2: an Agile `values` op over several pages answers `isLast` as the last page sent
/// it, like the totals: after a complete `atlas.all` the script is never told more results follow.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_agile_values_take_is_last_from_the_last_page() -> TestResult {
    let mut call = host_call(1, "jira.board.list", json!({ "max": 2 }));
    call.all = true;
    let (h, runner) = harness(vec![ScriptPlan::new(vec![call], result_end(json!(1)))]).await?;
    let mock = h.mock("jira-main").ok_or("no jira mock")?;
    let hits = Arc::new(Mutex::new(Vec::new()));
    Mock::given(method("GET"))
        .and(path(mock.path("/rest/agile/1.0/board")))
        .respond_with(Boards {
            template: mock.response(200),
            total: 5,
            hits: hits.clone(),
        })
        .with_priority(1)
        .mount(mock.server())
        .await;
    let id = submit(&h, json!({ "source": SRC })).await?;
    h.queued(&id, 20_000).await.ok_or("never queued")?;
    assert_eq!(
        hits.lock().unwrap_or_else(PoisonError::into_inner).clone(),
        [(0, 2), (2, 2), (4, 2)]
    );
    let result = match runner.results().as_slice() {
        [HostCallResult::Ok(v)] => v.clone(),
        other => return Err(format!("unexpected answers: {:?}", outline(other)).into()),
    };
    // Page 0 said `isLast: false`; the last page ended the results.
    assert_eq!(result["isLast"], true, "{result}");
    let names: Vec<&str> = result["values"]
        .as_array()
        .ok_or("no values")?
        .iter()
        .filter_map(|b| b["name"].as_str())
        .collect();
    assert_eq!(
        names,
        ["Board 1", "Board 2", "Board 3", "Board 4", "Board 5"]
    );
    assert_eq!(result["total"], 5);
    assert_eq!(result["startAt"], 0);
    assert_eq!(result["maxResults"], 2);
    let mut keys: Vec<&String> = result.as_object().ok_or("not an object")?.keys().collect();
    keys.sort();
    assert_eq!(keys, ["isLast", "maxResults", "startAt", "total", "values"]);
    let calls = script_calls(&h, &id).await?;
    assert_eq!(
        calls.iter().map(|c| c["page"].clone()).collect::<Vec<_>>(),
        [json!(0), json!(1), json!(2)]
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_each_page_is_a_script_call_counted() -> TestResult {
    let (h, runner) = harness(vec![
        ScriptPlan::new(vec![search_all(1, 100)], result_end(json!(1))).holding(30_000),
    ])
    .await?;
    let hits = Pages::new(&h, 700)?.mount(&h).await?;
    let id = submit(&h, json!({ "source": SRC })).await?;
    wait_for("the answer", || !runner.results().is_empty()).await?;
    // Audit before effect, per page: page n's request arrived after n `SCRIPT_CALL`s committed.
    let seen = hits_of(&hits);
    assert_eq!(
        seen.iter()
            .map(|s| (s.start_at, s.committed))
            .collect::<Vec<_>>(),
        (0..7u64)
            .map(|n| (n * 100, usize::try_from(n).unwrap_or(0)))
            .collect::<Vec<_>>(),
    );
    assert!(seen.iter().all(|s| s.max_results == 100), "{seen:?}");
    let calls = script_calls(&h, &id).await?;
    assert_eq!(calls.len(), 7);
    for (n, c) in calls.iter().enumerate() {
        assert_eq!(c["call_id"], 1, "{c}");
        assert_eq!(c["page"], n, "{c}");
        assert_eq!(c["op"], "jira.search");
        assert_eq!(c["rejection"], Value::Null);
        assert_eq!(c["pages"], 1, "one response per page record");
        assert_eq!(c["responses"].as_array().map(Vec::len), Some(1));
    }
    // `RunShared.calls` counts pages (the Running list's host calls).
    let running = h.core().running_scripts();
    assert_eq!(running.len(), 1);
    assert_eq!(running[0].host_calls, 7);
    // `SCRIPT_CALL_SENT` once, before the first page.
    let types = h.event_types(&id).await?;
    assert_eq!(
        types,
        [
            EventType::REQUEST_RECEIVED,
            EventType::SCRIPT_STARTED,
            EventType::SCRIPT_CALL_SENT,
            EventType::SCRIPT_CALL,
            EventType::SCRIPT_CALL,
            EventType::SCRIPT_CALL,
            EventType::SCRIPT_CALL,
            EventType::SCRIPT_CALL,
            EventType::SCRIPT_CALL,
            EventType::SCRIPT_CALL,
        ]
    );
    h.handler().cancel(&id).await;
    Ok(())
}

/// The pages count against `max_calls` like calls: a plain call after a 7-page `atlas.all` is the
/// eighth call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_pages_count_against_max_calls_of_later_calls() -> TestResult {
    let plain = host_call(2, "jira.issue.get", json!({ "key": "ABC-1" }));
    let (h, runner) = harness(vec![
        ScriptPlan::new(
            vec![search_all(1, 100), plain.clone()],
            result_end(json!(1)),
        ),
        ScriptPlan::new(vec![search_all(1, 100), plain], result_end(json!(1))),
    ])
    .await?;
    Pages::new(&h, 700)?.mount(&h).await?;
    let fits = submit(&h, json!({ "source": SRC, "limits": { "max_calls": 8 } })).await?;
    h.queued(&fits, 20_000).await.ok_or("never queued")?;
    let over = submit(&h, json!({ "source": SRC, "limits": { "max_calls": 7 } })).await?;
    h.queued(&over, 20_000).await.ok_or("never queued")?;
    match runner.results().as_slice() {
        [
            HostCallResult::Ok(_),
            HostCallResult::Ok(_),
            HostCallResult::Ok(_),
            HostCallResult::Rejected { class, .. },
        ] => assert_eq!(class, "script_limit"),
        other => return Err(format!("unexpected answers: {:?}", outline(other)).into()),
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn i21_all_over_max_call_result_rejects_without_partial_data() -> TestResult {
    let (h, runner) = harness(vec![ScriptPlan::new(
        vec![search_all(1, 100)],
        result_end(json!(1)),
    )])
    .await?;
    // About 260 KB per page: each page fits 1 MiB alone, four of them together do, five do not.
    let mut pages = Pages::new(&h, 700)?;
    pages.pad = 2500;
    let hits = pages.mount(&h).await?;
    let id = submit(
        &h,
        json!({ "source": SRC, "limits": { "max_call_result_mb": 1 } }),
    )
    .await?;
    h.queued(&id, 20_000).await.ok_or("never queued")?;
    let (class, details) = single_rejection(&runner.results())?;
    assert_eq!(class, "result_too_large");
    // No partial data: the rejection carries a message and nothing of the pages.
    assert!(details.get("issues").is_none(), "{details}");
    assert!(!details.to_string().contains("ABC-"), "{details}");
    // Rejected before concatenating the page that would exceed the limit: the later pages are
    // never requested.
    let seen = hits_of(&hits);
    assert_eq!(seen.len(), 5, "{seen:?}");
    // Every page fetched so far stays in the audit log; the last one names the rejection.
    let calls = script_calls(&h, &id).await?;
    assert_eq!(calls.len(), 5);
    for (n, c) in calls.iter().enumerate() {
        assert_eq!(c["page"], n, "{c}");
        let want = if n == 4 {
            json!("result_too_large")
        } else {
            Value::Null
        };
        assert_eq!(c["rejection"], want, "{c}");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn i21_all_next_page_over_max_calls_rejects_script_limit() -> TestResult {
    let (h, runner) = harness(vec![
        ScriptPlan::new(vec![search_all(1, 100)], result_end(json!(1))).holding(30_000),
    ])
    .await?;
    let hits = Pages::new(&h, 700)?.mount(&h).await?;
    let id = submit(&h, json!({ "source": SRC, "limits": { "max_calls": 3 } })).await?;
    wait_for("the answer", || !runner.results().is_empty()).await?;
    let (class, details) = single_rejection(&runner.results())?;
    assert_eq!(class, "script_limit");
    assert_eq!(details["message"], "the run would exceed max_calls");
    // Three pages fetched, the fourth never requested.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        hits_of(&hits)
            .iter()
            .map(|s| s.start_at)
            .collect::<Vec<_>>(),
        [0, 100, 200]
    );
    let calls = script_calls(&h, &id).await?;
    assert_eq!(calls.len(), 3);
    assert!(calls.iter().all(|c| c["rejection"].is_null()));
    // The refused page is not counted.
    assert_eq!(h.core().running_scripts()[0].host_calls, 3);
    h.handler().cancel(&id).await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn i21_all_fetch_bytes_reach_max_fetch_mb_rejects() -> TestResult {
    let (h, runner) = harness(vec![ScriptPlan::new(
        vec![search_all(1, 100)],
        result_end(json!(1)),
    )])
    .await?;
    // Every page body is exactly 512 KiB: after two pages the run fetched 1 MiB.
    let mut pages = Pages::new(&h, 700)?;
    pages.exact = Some(512 * 1024);
    let hits = pages.mount(&h).await?;
    let id = submit(
        &h,
        json!({ "source": SRC, "limits": { "max_fetch_mb": 1 } }),
    )
    .await?;
    h.queued(&id, 20_000).await.ok_or("never queued")?;
    let (class, details) = single_rejection(&runner.results())?;
    assert_eq!(class, "script_limit");
    // Refused between pages, not inside one.
    assert_eq!(
        details["message"],
        "the run's fetched bytes reached max_fetch_mb"
    );
    // The fetched bytes reached `max_fetch_mb` with page 1: page 2 is never requested.
    assert_eq!(hits_of(&hits).len(), 2);
    let calls = script_calls(&h, &id).await?;
    assert_eq!(calls.len(), 2);
    assert!(calls.iter().all(|c| c["bytes"] == 512 * 1024), "{calls:?}");
    Ok(())
}

/// T13 review m-2: a page's fetch budget is `max_fetch_mb` minus the bytes the run already
/// fetched. With 600 KiB pages and `max_fetch_mb = 1`, page 1 has 424 KiB left: it is cut inside
/// the page (its record names the fetch cap, no complete page) and page 2 is never requested.
/// With the full cap as the budget, page 1 would complete and page 2 be refused between pages.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_page_fetch_budget_is_the_cap_minus_the_bytes_fetched() -> TestResult {
    const PAGE: u64 = 600 * 1024;
    let (h, runner) = harness(vec![ScriptPlan::new(
        vec![search_all(1, 100)],
        result_end(json!(1)),
    )])
    .await?;
    let mut pages = Pages::new(&h, 700)?;
    pages.exact = Some(usize::try_from(PAGE)?);
    let hits = pages.mount(&h).await?;
    let id = submit(
        &h,
        json!({ "source": SRC, "limits": { "max_fetch_mb": 1 } }),
    )
    .await?;
    h.queued(&id, 20_000).await.ok_or("never queued")?;
    let (class, details) = single_rejection(&runner.results())?;
    assert_eq!(class, "script_limit");
    // Cut inside page 1, not refused before page 2.
    assert_eq!(details["message"], "the run exceeded a call or fetch limit");
    assert_eq!(hits_of(&hits).len(), 2);
    let calls = script_calls(&h, &id).await?;
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert_eq!(calls[0]["page"], 0);
    assert_eq!(calls[0]["rejection"], Value::Null, "{}", calls[0]);
    assert_eq!(calls[0]["bytes"], PAGE);
    let cut = &calls[1];
    assert_eq!(cut["page"], 1);
    assert_eq!(cut["rejection"], "max_fetch_mb", "{cut}");
    assert_eq!(cut["cap_or_budget"], "fetch_cap_50mib", "{cut}");
    // No complete page. The record counts every byte received, which can be the whole body
    // when it arrived in one read before the budget check.
    assert_eq!(cut["outcome"], "too_large", "{cut}");
    assert_eq!(cut["pages"], 0, "{cut}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn i21_max_above_hard_cap_rejected_validation() -> TestResult {
    let (h, runner) = harness(vec![ScriptPlan::new(
        vec![search_all(1, 501)],
        result_end(json!(1)),
    )])
    .await?;
    let hits = Pages::new(&h, 700)?.mount(&h).await?;
    let id = submit(&h, json!({ "source": SRC })).await?;
    h.queued(&id, 20_000).await.ok_or("never queued")?;
    let (class, _) = single_rejection(&runner.results())?;
    assert_eq!(class, "validation");
    assert!(hits_of(&hits).is_empty());
    let types = h.event_types(&id).await?;
    assert!(!types.contains(&EventType::SCRIPT_CALL_SENT), "{types:?}");
    assert!(!types.contains(&EventType::SCRIPT_CALL), "{types:?}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_cancel_mid_page_records_cancelled_in_flight_page() -> TestResult {
    let (h, runner) = harness(vec![ScriptPlan::new(
        vec![search_all(1, 100)],
        result_end(json!(1)),
    )])
    .await?;
    let mut pages = Pages::new(&h, 700)?;
    pages.stall_at = Some((200, Duration::from_secs(10)));
    let hits = pages.mount(&h).await?;
    let id = submit(&h, json!({ "source": SRC })).await?;
    wait_for("the third page", || hits_of(&hits).len() == 3).await?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let env = h.handler().cancel(&id).await;
    assert_eq!(env.status, Status::Cancelled, "{}", env.to_json_line());
    assert_eq!(runner.kills(), [Some(KillReason::Client)]);
    let events = h.events(&id).await?;
    let types: Vec<EventType> = events.iter().map(|(t, _)| *t).collect();
    assert_eq!(
        types,
        [
            EventType::REQUEST_RECEIVED,
            EventType::SCRIPT_STARTED,
            EventType::SCRIPT_CALL_SENT,
            EventType::SCRIPT_CALL,
            EventType::SCRIPT_CALL,
            EventType::SCRIPT_CALL,
            EventType::SCRIPT_FAILED,
            EventType::CANCELLED,
        ]
    );
    for (n, (_, c)) in events[3..5].iter().enumerate() {
        assert_eq!(c["page"], n, "{c}");
        assert!(c.get("outcome").is_none(), "{c}");
    }
    let in_flight = &events[5].1;
    assert_eq!(in_flight["outcome"], "cancelled_in_flight");
    assert_eq!(in_flight["reason"], "by_client");
    assert_eq!(in_flight["call_id"], 1);
    assert_eq!(in_flight["page"], 2);
    // No page after the cancel, no record after the terminal one.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(hits_of(&hits).len(), 3);
    assert_eq!(h.event_types(&id).await?.len(), 8);
    Ok(())
}

/// The run ends by itself (a timeout) with a page in flight and the glue keeps the call future:
/// the page is recorded `cancelled_in_flight` (`run_ended`) and no further page is requested.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_run_end_mid_page_records_the_page_and_stops_paging() -> TestResult {
    let end = RunEnd::HostLimit {
        name: "timeout_s".to_owned(),
    };
    let (h, _runner) = harness(vec![
        ScriptPlan::new(vec![search_all(1, 100)], result_end(json!(1)))
            .interrupted(3500, end)
            .keeping_calls(),
    ])
    .await?;
    let mut pages = Pages::new(&h, 700)?;
    pages.stall_at = Some((100, Duration::from_secs(10)));
    let hits = pages.mount(&h).await?;
    let id = submit(&h, json!({ "source": SRC })).await?;
    h.queued(&id, 20_000).await.ok_or("never queued")?;
    let events = h.events(&id).await?;
    let types: Vec<EventType> = events.iter().map(|(t, _)| *t).collect();
    assert_eq!(
        types,
        [
            EventType::REQUEST_RECEIVED,
            EventType::SCRIPT_STARTED,
            EventType::SCRIPT_CALL_SENT,
            EventType::SCRIPT_CALL,
            EventType::SCRIPT_CALL,
            EventType::SCRIPT_FAILED,
        ]
    );
    assert_eq!(events[3].1["page"], 0);
    assert_eq!(events[4].1["page"], 1);
    assert_eq!(events[4].1["outcome"], "cancelled_in_flight");
    assert_eq!(events[4].1["reason"], "run_ended");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(hits_of(&hits).len(), 2);
    assert_eq!(h.event_types(&id).await?.len(), types.len());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_on_non_paginated_op_rejected() -> TestResult {
    let mut call = host_call(1, "jira.issue.get", json!({ "key": "ABC-1" }));
    call.all = true;
    let (h, runner) = harness(vec![ScriptPlan::new(vec![call], result_end(json!(1)))]).await?;
    let id = submit(&h, json!({ "source": SRC })).await?;
    h.queued(&id, 20_000).await.ok_or("never queued")?;
    let (class, details) = single_rejection(&runner.results())?;
    assert_eq!(class, "validation");
    assert_eq!(
        details["message"],
        "this op is not paginated; use atlas.call"
    );
    let types = h.event_types(&id).await?;
    assert!(!types.contains(&EventType::SCRIPT_CALL_SENT), "{types:?}");
    assert!(
        common::test_hits(h.mock("jira-main").ok_or("no jira mock")?)
            .await
            .is_empty()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_dispatch_record_once_per_run() -> TestResult {
    let (h, runner) = harness(vec![ScriptPlan::new(
        vec![search_all(1, 100), search_all(2, 100)],
        result_end(json!(1)),
    )])
    .await?;
    let hits = Pages::new(&h, 200)?.mount(&h).await?;
    let id = submit(&h, json!({ "source": SRC })).await?;
    h.queued(&id, 20_000).await.ok_or("never queued")?;
    assert!(
        runner
            .results()
            .iter()
            .all(|r| matches!(r, HostCallResult::Ok(_)))
    );
    assert_eq!(hits_of(&hits).len(), 4);
    let types = h.event_types(&id).await?;
    let sent = types
        .iter()
        .filter(|t| **t == EventType::SCRIPT_CALL_SENT)
        .count();
    assert_eq!(sent, 1, "{types:?}");
    let calls = script_calls(&h, &id).await?;
    assert_eq!(
        calls
            .iter()
            .map(|c| (c["call_id"].clone(), c["page"].clone()))
            .collect::<Vec<_>>(),
        [
            (json!(1), json!(0)),
            (json!(1), json!(1)),
            (json!(2), json!(0)),
            (json!(2), json!(1)),
        ]
    );
    Ok(())
}

/// A server that applies a smaller page size than asked: still one request per page, each page
/// committed before the next request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_clamped_pages_are_one_request_per_record() -> TestResult {
    let (h, runner) = harness(vec![ScriptPlan::new(
        vec![search_all(1, 100)],
        result_end(json!(1)),
    )])
    .await?;
    let mut pages = Pages::new(&h, 200)?;
    pages.server_max = Some(50);
    let hits = pages.mount(&h).await?;
    let id = submit(&h, json!({ "source": SRC })).await?;
    h.queued(&id, 20_000).await.ok_or("never queued")?;
    let result = match runner.results().as_slice() {
        [HostCallResult::Ok(v)] => v.clone(),
        other => return Err(format!("unexpected answers: {:?}", outline(other)).into()),
    };
    assert_eq!(keys(&result).len(), 200);
    let seen = hits_of(&hits);
    assert_eq!(
        seen.iter()
            .map(|s| (s.start_at, s.committed))
            .collect::<Vec<_>>(),
        [(0, 0), (50, 1), (100, 2), (150, 3)]
    );
    let calls = script_calls(&h, &id).await?;
    assert_eq!(calls.len(), 4);
    assert!(calls.iter().all(|c| c["pages"] == 1), "{calls:?}");
    Ok(())
}

/// M3 T27 ruling 5 per page: a refusal decided from status and headers on a later page is a
/// gated outcome in its record (as on a direct read's later page), never a direct `unavailable`;
/// the script sees the rejection and none of the pages before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_later_page_refusal_is_a_gated_outcome() -> TestResult {
    let (h, runner) = harness(vec![ScriptPlan::new(
        vec![search_all(1, 100)],
        result_end(json!(1)),
    )])
    .await?;
    let mut pages = Pages::new(&h, 700)?;
    pages.status_at = Some((100, 302));
    let hits = pages.mount(&h).await?;
    let id = submit(&h, json!({ "source": SRC })).await?;
    h.queued(&id, 20_000).await.ok_or("never queued")?;
    let (class, details) = single_rejection(&runner.results())?;
    assert_eq!(class, "upstream_unavailable");
    assert!(!details.to_string().contains("ABC-"), "{details}");
    assert_eq!(hits_of(&hits).len(), 2);
    let calls = script_calls(&h, &id).await?;
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0]["rejection"], Value::Null);
    let refused = &calls[1];
    assert_eq!(refused["page"], 1);
    assert_eq!(refused["outcome"], "unparsable", "{refused}");
    assert!(refused.get("unavailable").is_none(), "{refused}");
    assert_eq!(refused["rejection"], "upstream_unavailable");
    Ok(())
}

/// Dry runs answer `atlas.all` from the op's example (§9.5), as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_dry_run_answers_from_the_example() -> TestResult {
    let (h, runner) = harness(vec![ScriptPlan::new(
        vec![search_all(1, 100)],
        result_end(json!(1)),
    )])
    .await?;
    let id = submit(&h, json!({ "source": SRC, "dry_run": true })).await?;
    let env = h.await_(&id, 5000).await;
    assert_eq!(env.status, Status::Succeeded, "{}", env.to_json_line());
    let search = atlas_duck_registry::get("jira.search").ok_or("no op")?;
    assert_eq!(
        runner.results(),
        [HostCallResult::Ok(search.result_example_json())]
    );
    assert!(
        common::test_hits(h.mock("jira-main").ok_or("no jira mock")?)
            .await
            .is_empty()
    );
    Ok(())
}

// ---- merge of T13 into T17's preview (T17 review I-1): one provenance row per call_id ----------

/// The provenance rows and the warning ids of a queued request's release preview.
fn provenance(h: &Harness, id: &str) -> Result<(Vec<ProvenanceRow>, Vec<WarningId>), TestError> {
    let p = h.approver().open(id).map_err(de)?.preview;
    let warnings = p.warnings.iter().map(|w| w.id).collect();
    match p.body {
        PreviewBody::Script { provenance, .. } => Ok((provenance, warnings)),
        other => Err(format!("not a script body: {other:?}").into()),
    }
}

fn row(call_id: u64, op: &str, target: &str, outcome: &str) -> ProvenanceRow {
    ProvenanceRow {
        call_id,
        op_id: op.to_owned(),
        instance: "jira-main".to_owned(),
        target_display: target.to_owned(),
        outcome: outcome.to_owned(),
    }
}

/// A seven-page `atlas.all` call is one provenance row with the call's answer (no page rows),
/// beside a plain call's row. Paged to the end, it is not lossy (X-12), and without
/// `renderedFields` it raises no R8 Caution.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_call_is_one_provenance_row() -> TestResult {
    let plain = host_call(2, "jira.issue.get", json!({ "key": "ABC-1" }));
    let (h, runner) = harness(vec![ScriptPlan::new(
        vec![search_all(1, 100), plain],
        result_end(json!(1)),
    )])
    .await?;
    let hits = Pages::new(&h, 700)?.mount(&h).await?;
    let id = submit(&h, json!({ "source": SRC })).await?;
    h.queued(&id, 20_000).await.ok_or("never queued")?;
    assert_eq!(outline(&runner.results()), ["ok", "ok"]);
    assert_eq!(hits_of(&hits).len(), 7);
    assert_eq!(script_calls(&h, &id).await?.len(), 8);
    let (rows, warnings) = provenance(&h, &id)?;
    assert_eq!(
        rows,
        [
            row(1, "jira.search", "project = ABC", "ok"),
            row(2, "jira.issue.get", "ABC-1", "ok"),
        ]
    );
    assert!(
        !warnings.contains(&WarningId::HostCallsLossy),
        "{warnings:?}"
    );
    assert!(
        !warnings.contains(&WarningId::ScriptRenderedCopies),
        "{warnings:?}"
    );
    Ok(())
}

/// R8 for `atlas.all`: a `jira.search` asking `expand: ['renderedFields']` raises the Caution
/// `script_rendered_copies` (search results carry `renderedFields` per issue).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_rendered_fields_raises_the_caution() -> TestResult {
    let call = all_call(
        1,
        json!({ "jql": "project = ABC", "max": 100, "expand": ["renderedFields"] }),
    );
    let (h, runner) = harness(vec![ScriptPlan::new(vec![call], result_end(json!(1)))]).await?;
    Pages::new(&h, 200)?.mount(&h).await?;
    let id = submit(&h, json!({ "source": SRC })).await?;
    h.queued(&id, 20_000).await.ok_or("never queued")?;
    assert_eq!(outline(&runner.results()), ["ok"]);
    let (rows, warnings) = provenance(&h, &id)?;
    assert_eq!(rows, [row(1, "jira.search", "project = ABC", "ok")]);
    assert!(
        warnings.contains(&WarningId::ScriptRenderedCopies),
        "{warnings:?}"
    );
    Ok(())
}

/// The run ends (a timeout) with page 1 in flight: the call is one `cancelled_in_flight` row,
/// not page 0's row plus the end's row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_cancelled_at_a_later_page_is_one_cancelled_in_flight_row() -> TestResult {
    let end = RunEnd::HostLimit {
        name: "timeout_s".to_owned(),
    };
    let (h, _runner) = harness(vec![
        ScriptPlan::new(vec![search_all(1, 100)], result_end(json!(1)))
            .interrupted(3500, end)
            .keeping_calls(),
    ])
    .await?;
    let mut pages = Pages::new(&h, 700)?;
    pages.stall_at = Some((100, Duration::from_secs(10)));
    pages.mount(&h).await?;
    let id = submit(&h, json!({ "source": SRC })).await?;
    h.queued(&id, 20_000).await.ok_or("never queued")?;
    let calls = script_calls(&h, &id).await?;
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1]["outcome"], "cancelled_in_flight");
    let (rows, _) = provenance(&h, &id)?;
    assert_eq!(
        rows,
        [row(
            1,
            "jira.search",
            "project = ABC",
            "cancelled_in_flight"
        )]
    );
    Ok(())
}

/// A call that ends with a rejection after some pages were committed is one row with that
/// rejection: refused before a later page (`max_calls`, no record of its own), and rejected on
/// the page that would make the result too large (that page's record).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_rejected_after_committed_pages_is_one_rejected_row() -> TestResult {
    let (h, runner) = harness(vec![
        ScriptPlan::new(vec![search_all(1, 100)], result_end(json!(1))),
        ScriptPlan::new(vec![search_all(1, 100)], result_end(json!(1))),
    ])
    .await?;
    // About 260 KB per page: five of them are over 1 MiB.
    let mut pages = Pages::new(&h, 700)?;
    pages.pad = 2500;
    pages.mount(&h).await?;
    let limited = submit(&h, json!({ "source": SRC, "limits": { "max_calls": 3 } })).await?;
    h.queued(&limited, 20_000).await.ok_or("never queued")?;
    let too_large = submit(
        &h,
        json!({ "source": SRC, "limits": { "max_call_result_mb": 1 } }),
    )
    .await?;
    h.queued(&too_large, 20_000).await.ok_or("never queued")?;
    assert_eq!(
        outline(&runner.results()),
        ["script_limit", "result_too_large"]
    );
    assert_eq!(script_calls(&h, &limited).await?.len(), 3);
    assert_eq!(script_calls(&h, &too_large).await?.len(), 5);
    for (id, outcome) in [
        (&limited, "rejected:script_limit"),
        (&too_large, "rejected:result_too_large"),
    ] {
        let (rows, _) = provenance(&h, id)?;
        assert_eq!(
            rows,
            [row(1, "jira.search", "project = ABC", outcome)],
            "{id}"
        );
    }
    Ok(())
}

// ---- §13 I-22, Confluence half: `atlas.all` under a context path (Task 34) ---------------------

/// `atlas.all("confluence.space.list", {max: 50})`.
fn space_all(id: u64) -> HostCall {
    let mut call = host_call(id, "confluence.space.list", json!({ "max": 50 }));
    call.all = true;
    call
}

async fn confluence_harness(
    plans: Vec<ScriptPlan>,
) -> Result<(Harness, Arc<FakeScriptRunner>), TestError> {
    let runner = FakeScriptRunner::new(plans);
    let h = Harness::builder()
        .confluence("wiki")
        .scripts(runner.clone())
        .start()
        .await?;
    Ok((h, runner))
}

/// Mounts `GET <context>/rest/api/space`: `total` spaces, the server clamping every page to 25.
/// Every page but the last carries the stale `_links.next` without the context path
/// (`/rest/api/space?limit=25&start=25`, §13 I-22). Returns the `start` of each request.
async fn mount_spaces(
    h: &Harness,
    total: u64,
) -> Result<Arc<Mutex<Vec<Option<String>>>>, TestError> {
    let mock = h.mock("wiki").ok_or("no wiki mock")?;
    let ok = mock.response(200);
    let starts = Arc::new(Mutex::new(Vec::new()));
    let seen = starts.clone();
    Mock::given(method("GET"))
        .and(path(mock.path("/rest/api/space")))
        .respond_with(move |req: &Request| {
            let start = req
                .url
                .query_pairs()
                .find(|(k, _)| k == "start")
                .map(|(_, v)| v.into_owned());
            let at = start
                .as_deref()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0u64);
            seen.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(start);
            let size = 25u64.min(total.saturating_sub(at));
            let next = (at + size < total).then_some("/rest/api/space?limit=25&start=25");
            ok.clone().set_body_raw(
                fixtures::confluence_space_page(at, 25, size, next),
                "application/json",
            )
        })
        .with_priority(1)
        .mount(mock.server())
        .await;
    Ok(starts)
}

fn space_keys(result: &Value) -> Vec<String> {
    result["results"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|s| s["key"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// `atlas.all` over a Confluence instance whose server answers `_links.next` without the context
/// path: page 2 is requested at `<context>/rest/api/space` with `start=25`, every request of the
/// run (the identity GET included) stays under the context path, and the script gets all pages.
/// The harness's Confluence context path is `/wiki`; the rule is the same for any path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn i22_all_confluence_context_path_page2_inside_base() -> TestResult {
    let (h, runner) = confluence_harness(vec![ScriptPlan::new(
        vec![space_all(1)],
        result_end(json!(1)),
    )])
    .await?;
    let starts = mount_spaces(&h, 50).await?;
    let id = submit(&h, json!({ "source": SRC })).await?;
    h.queued(&id, 20_000).await.ok_or("never queued")?;
    let mock = h.mock("wiki").ok_or("no wiki mock")?;
    let all = mock.received().await;
    let urls: Vec<String> = all.iter().map(|r| r.url.to_string()).collect();
    assert!(
        all.iter().all(|r| r.url.path().starts_with("/wiki/")),
        "{urls:?}"
    );
    assert_eq!(
        starts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone(),
        [Some("0".to_owned()), Some("25".to_owned())],
        "{urls:?}"
    );
    let space_gets: Vec<&str> = all
        .iter()
        .filter(|r| r.url.path().ends_with("/rest/api/space"))
        .map(|r| r.url.path())
        .collect();
    assert_eq!(space_gets, ["/wiki/rest/api/space"; 2], "{urls:?}");
    let result = match runner.results().as_slice() {
        [HostCallResult::Ok(v)] => v.clone(),
        other => return Err(format!("unexpected answers: {:?}", outline(other)).into()),
    };
    let want: Vec<String> = (1..=50).map(|n| format!("S{n}")).collect();
    assert_eq!(space_keys(&result), want);
    let calls = script_calls(&h, &id).await?;
    assert_eq!(
        calls.iter().map(|c| c["page"].clone()).collect::<Vec<_>>(),
        [json!(0), json!(1)]
    );
    Ok(())
}

/// A full last page without `_links.next` ends the paging (§7.2): 25 of 25 asked, and only the
/// missing `next` says it is the last one, so a second request is a failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn i22_all_confluence_absent_next_ends_paging() -> TestResult {
    let (h, runner) = confluence_harness(vec![ScriptPlan::new(
        vec![space_all(1)],
        result_end(json!(1)),
    )])
    .await?;
    let starts = mount_spaces(&h, 25).await?;
    let id = submit(&h, json!({ "source": SRC })).await?;
    h.queued(&id, 20_000).await.ok_or("never queued")?;
    assert_eq!(
        starts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone(),
        [Some("0".to_owned())]
    );
    let result = match runner.results().as_slice() {
        [HostCallResult::Ok(v)] => v.clone(),
        other => return Err(format!("unexpected answers: {:?}", outline(other)).into()),
    };
    assert_eq!(space_keys(&result).len(), 25);
    assert_eq!(script_calls(&h, &id).await?.len(), 1);
    let mock = h.mock("wiki").ok_or("no wiki mock")?;
    assert!(
        mock.received()
            .await
            .iter()
            .all(|r| r.url.path().starts_with("/wiki/"))
    );
    Ok(())
}

// ---- M18 Task 11: rules strip every page ---------------------------------------------------------

const ALLOW_ABC_DENY_SEC: &str = r#"
[[rules]]
instance = "jira-main"
target = "jira_project:ABC"
applies = "read"
effect = "allow"

[[rules]]
instance = "jira-main"
target = "jira_project:SEC"
applies = "read"
effect = "deny"
"#;

/// A search whose five issues alternate between a denied and an allowed project, served by
/// `startAt`/`maxResults`: ABC-1, SEC-2, SEC-3, ABC-4, ABC-5 (`total` 5).
struct Mixed(ResponseTemplate);

impl Respond for Mixed {
    fn respond(&self, r: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
        let start = usize::try_from(body["startAt"].as_u64().unwrap_or(0)).unwrap_or(0);
        let size = usize::try_from(body["maxResults"].as_u64().unwrap_or(50)).unwrap_or(50);
        let all = ["ABC-1", "SEC-2", "SEC-3", "ABC-4", "ABC-5"];
        let issues: Vec<Value> = all
            .iter()
            .enumerate()
            .skip(start)
            .take(size)
            .map(|(i, k)| json!({"id": (i + 1).to_string(), "key": k, "fields": {"summary": k}}))
            .collect();
        self.0.clone().set_body_raw(
            json!({"startAt": start, "maxResults": size, "total": all.len(), "issues": issues})
                .to_string(),
            "application/json",
        )
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn script_all_pages_stripped_and_total_consistent() -> TestResult {
    let runner = FakeScriptRunner::new(vec![ScriptPlan::new(
        vec![search_all(1, 2)],
        result_end(json!(1)),
    )]);
    let h = Harness::builder()
        .jira("jira-main")
        .scripts(runner.clone())
        .extra_config(ALLOW_ABC_DENY_SEC)
        .start()
        .await?;
    let mock = h.mock("jira-main").ok_or("no jira mock")?;
    Mock::given(method("POST"))
        .and(path(mock.path("/rest/api/2/search")))
        .respond_with(Mixed(mock.response(200)))
        .mount(mock.server())
        .await;
    let id = submit(&h, json!({ "source": SRC })).await?;
    h.queued(&id, 20_000).await.ok_or("never queued")?;
    let result = match runner.results().as_slice() {
        [HostCallResult::Ok(v)] => v.clone(),
        other => return Err(format!("unexpected answers: {:?}", outline(other)).into()),
    };
    // Every page is stripped, and what the script got is all it is told about: the items and a
    // total that counts them, from the first page to the last.
    assert_eq!(keys(&result), ["ABC-1", "ABC-4", "ABC-5"]);
    assert_eq!(result["total"], 3, "{result}");
    assert!(!result.to_string().contains("SEC-"), "{result}");

    // One record per page: each lists what its own page lost, and keeps the raw answer.
    let calls = script_calls(&h, &id).await?;
    assert_eq!(calls.len(), 3);
    assert_eq!(
        calls[0]["rule_drops"],
        json!({"items": ["SEC-2"], "refs": []})
    );
    assert_eq!(
        calls[1]["rule_drops"],
        json!({"items": ["SEC-3"], "refs": []})
    );
    assert!(calls[2].get("rule_drops").is_none(), "{}", calls[2]);
    assert!(calls[0].to_string().contains("SEC-2"), "the record is raw");

    // The release view counts the run's drops.
    let p = h.approver().open(&id).map_err(de)?.preview;
    match p.body {
        PreviewBody::Script {
            rule_dropped_items, ..
        } => assert_eq!(rule_dropped_items, 2),
        other => return Err(format!("not a script body: {other:?}").into()),
    }
    Ok(())
}
