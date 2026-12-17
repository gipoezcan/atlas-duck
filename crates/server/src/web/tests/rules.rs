use atlas_duck_audit::EventType;

use super::*;
use crate::runtime::UserCtx;

fn rule(instance: &str, target: &str, applies: &str, effect: &str) -> Value {
    json!({"instance": instance, "target": target, "applies": applies, "effect": effect})
}

async fn put_rules(h: &H, cookie: &str, csrf: &str, rules: Value) -> Response {
    admin_call(
        h,
        Method::PUT,
        "/api/me/rules",
        cookie,
        csrf,
        &json!({"rules": rules}).to_string(),
    )
    .await
}

async fn kinds(h: &H, user: &str) -> Vec<(u64, EventType)> {
    let rt = h
        .registry
        .runtime(&UserCtx::from_authenticated(&user_id_for(user)))
        .await
        .unwrap();
    rt.audit_store()
        .query(
            &atlas_duck_audit::types::AuditFilter::default(),
            atlas_duck_audit::types::AuditCursor::first(500),
        )
        .unwrap()
        .rows
        .iter()
        .map(|r| (r.seq, r.event_type))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn put_rules_records_config_changed_and_applies() {
    let h = H::new();
    let mock = jira_mock().await;
    put_work(&h, &mock.base_url());
    let (cookie, csrf) = h.session("alice", PW_CANARY).await;
    store_pat(&h, "alice", &mock);
    // Without a rule the read pends.
    let before = submit_read_envelope(&h, "alice").await;
    assert_eq!(before["status"], "pending", "{before}");

    let rules = json!([rule("work", "jira_project:ABC", "read", "allow")]);
    let res = put_rules(&h, &cookie, &csrf, rules.clone()).await;
    assert_eq!(res.status(), StatusCode::OK);
    let view = json_body(res).await;
    assert_eq!(view["admin"], json!([]));
    assert_eq!(view["user"][0]["rule"], rules[0]);
    assert_eq!(view["user"][0]["instance_known"], true);

    // Stored for the user and listed by GET.
    let uid = user_id_for("alice");
    assert_eq!(h.store.user_rules(&uid).unwrap().len(), 1);
    let got =
        json_body(admin_call(&h, Method::GET, "/api/me/rules", &cookie, &csrf, "").await).await;
    assert_eq!(got, view);

    // In the user's chain: CONFIG_CHANGED, then RULES_LOADED.
    let kinds = kinds(&h, "alice").await;
    let changed = kinds
        .iter()
        .filter(|(_, k)| *k == EventType::CONFIG_CHANGED);
    let changed = changed.map(|(s, _)| *s).max();
    let loaded = kinds.iter().filter(|(_, k)| *k == EventType::RULES_LOADED);
    let loaded = loaded.map(|(s, _)| *s).max();
    assert!(changed.is_some(), "CONFIG_CHANGED recorded");
    assert!(loaded > changed, "RULES_LOADED after CONFIG_CHANGED");

    // The rule is in force: an allowed read is released without a person (it reaches the
    // instance and never waits in the queue; the earlier pending read still does).
    let after = submit_read_envelope(&h, "alice").await;
    let id = after["request_id"].as_str().unwrap().to_owned();
    let mut fetched = false;
    for _ in 0..200 {
        fetched = mock
            .received()
            .await
            .iter()
            .any(|r| r.url.path() == "/rest/api/2/issue/ABC-1");
        if fetched {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(fetched, "the allowed read reached the instance");
    let queue = json_body(cmd(&h, &cookie, &csrf, "queue_list", json!({})).await).await;
    let ids: Vec<&str> = queue
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|q| q["request_id"].as_str())
        .collect();
    assert!(
        !ids.contains(&id.as_str()),
        "the allowed read was not queued: {ids:?}"
    );

    // Another user has no rules and sees none.
    let (cb, tb) = h.session("bob", "pw-bob").await;
    let bobs = json_body(admin_call(&h, Method::GET, "/api/me/rules", &cb, &tb, "").await).await;
    assert_eq!(bobs["user"], json!([]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_runtime_opened_later_gets_the_stored_rules() {
    let h = H::new();
    let mock = jira_mock().await;
    put_work(&h, &mock.base_url());
    let uid = user_id_for("alice");
    let (cookie, csrf) = h.session("alice", PW_CANARY).await;
    store_pat(&h, "alice", &mock);
    h.store
        .user_rules_replace(
            &uid,
            &[serde_json::from_value(rule("work", "jira_project:ABC", "read", "deny")).unwrap()],
            0,
        )
        .unwrap();
    h.store
        .admin_rule_put(
            &serde_json::from_value(rule("work", "jira_project:ZED", "read_write", "always_ask"))
                .unwrap(),
        )
        .unwrap();
    // The runtime opened now enforces the stored deny (not only the GET view): the read is
    // denied by the rule and never reaches the instance.
    let env = submit_read_envelope(&h, "alice").await;
    assert_eq!(env["status"], "failed", "{env}");
    assert_eq!(env["error"]["code"], "denied_by_rule", "{env}");
    assert_eq!(env["error"]["details"]["layer"], "user", "{env}");
    assert!(
        !mock
            .received()
            .await
            .iter()
            .any(|r| r.url.path() == "/rest/api/2/issue/ABC-1"),
        "a denied read never reaches the instance"
    );
    let got =
        json_body(admin_call(&h, Method::GET, "/api/me/rules", &cookie, &csrf, "").await).await;
    assert_eq!(got["user"][0]["rule"]["target"], "jira_project:ABC");
    assert_eq!(got["admin"][0]["rule"]["target"], "jira_project:ZED");
}

/// F1: an allow saved through the page (`PUT`) is recorded as the app's change, so a runtime opened
/// again keeps it in force.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_saved_allow_survives_a_runtime_reopen() {
    let h = H::new();
    let (cookie, csrf) = h.session("alice", PW_CANARY).await;
    let rules = json!([
        rule("work", "jira_project:ABC", "read", "allow"),
        rule("work", "jira_project:SEC", "read", "deny")
    ]);
    assert_eq!(
        put_rules(&h, &cookie, &csrf, rules.clone()).await.status(),
        StatusCode::OK
    );
    h.registry.close_all().await;
    let uid = user_id_for("alice");
    let rt = h
        .registry
        .runtime(&UserCtx::from_authenticated(&uid))
        .await
        .unwrap();
    let in_force = rt.rules_admin().view();
    assert!(!in_force.unconfirmed_allows);
    let got =
        json_body(admin_call(&h, Method::GET, "/api/me/rules", &cookie, &csrf, "").await).await;
    assert_eq!(got["unconfirmed_allows"], false);
    assert_eq!(got["user"].as_array().map(Vec::len), Some(2));
}

/// F1: a stored allow the app never recorded (the store was restored, or written outside the
/// page) stays off at the next open until the user saves the list again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stored_allow_without_the_apps_record_stays_off_until_confirmed() {
    let h = H::new();
    let (cookie, csrf) = h.session("alice", PW_CANARY).await;
    let uid = user_id_for("alice");
    let allow = rule("work", "jira_project:ABC", "read", "allow");
    h.store
        .user_rules_replace(&uid, &[serde_json::from_value(allow.clone()).unwrap()], 0)
        .unwrap();
    let rt = h
        .registry
        .runtime(&UserCtx::from_authenticated(&uid))
        .await
        .unwrap();
    assert!(rt.rules_admin().view().unconfirmed_allows);
    let got =
        json_body(admin_call(&h, Method::GET, "/api/me/rules", &cookie, &csrf, "").await).await;
    assert_eq!(got["unconfirmed_allows"], true, "{got}");
    assert_eq!(got["user"][0]["rule"], allow);

    // Saving the same list confirms it: recorded as the app's change, in force from then on.
    let res = put_rules(&h, &cookie, &csrf, json!([allow])).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await["unconfirmed_allows"], false);
    let got =
        json_body(admin_call(&h, Method::GET, "/api/me/rules", &cookie, &csrf, "").await).await;
    assert_eq!(got["unconfirmed_allows"], false);
}

/// The apply is refused and the rollback fails too: `rules/uncertain`, and GET shows the stored
/// (new) list, the one the next runtime start applies.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_rollback_is_uncertain_and_get_shows_what_is_stored() {
    let h = H::new();
    let (cookie, csrf) = h.session("alice", PW_CANARY).await;
    let uid = user_id_for("alice");
    let old = rule("work", "jira_project:ABC", "read", "allow");
    let new = rule("work", "jira_project:ZED", "write", "deny");
    assert_eq!(
        put_rules(&h, &cookie, &csrf, json!([old])).await.status(),
        StatusCode::OK
    );
    // The apply is refused (config.toml newer than this binary) ...
    let path = crate::users::user_dir(&h.registry.deps().data_dir, &uid).join("config.toml");
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(
        &path,
        text.replace("schema_version = 1", "schema_version = 99"),
    )
    .unwrap();
    // ... and putting the old rule back fails: a store double for the rollback.
    rusqlite::Connection::open(&h.db)
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER no_rollback BEFORE INSERT ON user_rules
             WHEN NEW.target = 'jira_project:ABC'
             BEGIN SELECT RAISE(ABORT, 'rollback fails'); END;",
        )
        .unwrap();
    let res = put_rules(&h, &cookie, &csrf, json!([new])).await;
    let (s, c) = code(res).await;
    assert_eq!(
        (s, c.as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, "rules/uncertain")
    );
    let got =
        json_body(admin_call(&h, Method::GET, "/api/me/rules", &cookie, &csrf, "").await).await;
    assert_eq!(got["user"].as_array().unwrap().len(), 1);
    assert_eq!(
        got["user"][0]["rule"], new,
        "the stored list is the new one"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_rules_are_refused_and_nothing_is_stored() {
    let h = H::new();
    let (cookie, csrf) = h.session("alice", PW_CANARY).await;
    let uid = user_id_for("alice");
    let ok = rule("work", "jira_project:ABC", "read", "allow");
    let cases = [
        (
            json!([rule("work", "jira_project:1BC", "read", "allow")]),
            "bad_target",
        ),
        (
            json!([rule("work", "jira_project:ABC", "read", "always_ask")]),
            "bad_effect",
        ),
        (json!([ok.clone(), ok.clone()]), "duplicate"),
        (
            json!([rule("", "jira_project:ABC", "read", "allow")]),
            "bad_instance",
        ),
        (
            json!([rule(&"x".repeat(65), "jira_project:ABC", "read", "allow")]),
            "bad_instance",
        ),
        (
            json!(
                (0..201)
                    .map(|i| rule("work", &format!("jira_project:P{i}"), "read", "allow"))
                    .collect::<Vec<_>>()
            ),
            "too_many",
        ),
    ];
    for (rules, reason) in cases {
        let res = put_rules(&h, &cookie, &csrf, rules).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{reason}");
        let body = json_body(res).await;
        assert_eq!(body["error"]["code"], "rules/invalid", "{reason}");
        assert_eq!(body["error"]["reason"], reason);
        assert!(h.store.user_rules(&uid).unwrap().is_empty(), "{reason}");
    }
    // A malformed body is a bad request, not a rules refusal.
    for body in [
        r#"{"rules": [{"instance": "work"}]}"#,
        r#"{"rules": [], "x": 1}"#,
        "[]",
    ] {
        let res = admin_call(&h, Method::PUT, "/api/me/rules", &cookie, &csrf, body).await;
        let (s, c) = code(res).await;
        assert_eq!(
            (s, c.as_str()),
            (StatusCode::BAD_REQUEST, "api/bad_request"),
            "{body}"
        );
    }
    assert!(
        !kinds(&h, "alice")
            .await
            .iter()
            .any(|(_, k)| *k == EventType::CONFIG_CHANGED)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_routes_need_admin_role() {
    let h = H::new();
    let mock = jira_mock().await;
    put_work(&h, &mock.base_url());
    let new = rule("work", "jira_project:abc", "read", "deny");
    let (alice, at) = h.session("alice", PW_CANARY).await;
    for (m, uri) in [
        (Method::GET, "/api/admin/rules"),
        (Method::POST, "/api/admin/rules"),
        (Method::DELETE, "/api/admin/rules/0123456789abcdef"),
    ] {
        let (s, c) = code(admin_call(&h, m, uri, &alice, &at, &new.to_string()).await).await;
        assert_eq!(
            (s, c.as_str()),
            (StatusCode::FORBIDDEN, "auth/role_required"),
            "{uri}"
        );
    }
    assert!(h.store.admin_rules_list().unwrap().is_empty());

    let (cookie, csrf) = h.session("bob", "pw-bob").await;
    let post = |body: String| {
        let (cookie, csrf, h) = (cookie.clone(), csrf.clone(), &h);
        async move { admin_call(h, Method::POST, "/api/admin/rules", &cookie, &csrf, &body).await }
    };
    let res = post(new.to_string()).await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let created = json_body(res).await;
    assert_eq!(created["rule"]["target"], "jira_project:ABC", "normalized");
    assert_eq!(created["instance_known"], true);
    let id = created["id"].as_str().unwrap().to_owned();

    // Refusals: a repeat, an effect the admin layer forbids, an unknown instance, a bad key.
    for (body, status, error, reason) in [
        (
            new.to_string(),
            StatusCode::CONFLICT,
            "rules/duplicate",
            None,
        ),
        (
            rule("work", "jira_project:ABC", "read", "allow").to_string(),
            StatusCode::BAD_REQUEST,
            "rules/invalid",
            Some("bad_effect"),
        ),
        (
            rule("nope", "jira_project:ABC", "read", "deny").to_string(),
            StatusCode::BAD_REQUEST,
            "rules/invalid",
            Some("bad_instance"),
        ),
        (
            rule("work", "jira_project:1BC", "read", "deny").to_string(),
            StatusCode::BAD_REQUEST,
            "rules/invalid",
            Some("bad_target"),
        ),
        (
            r#"{"instance": "work"}"#.to_owned(),
            StatusCode::BAD_REQUEST,
            "api/bad_request",
            None,
        ),
    ] {
        let res = post(body.clone()).await;
        assert_eq!(res.status(), status, "{body}");
        let b = json_body(res).await;
        assert_eq!(b["error"]["code"], error, "{body}");
        if let Some(r) = reason {
            assert_eq!(b["error"]["reason"], r, "{body}");
        }
    }
    assert_eq!(h.store.admin_rules_list().unwrap().len(), 1);

    let listed =
        json_body(admin_call(&h, Method::GET, "/api/admin/rules", &cookie, &csrf, "").await).await;
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert_eq!(listed[0]["id"], id);
    let uri = format!("/api/admin/rules/{id}");
    let res = admin_call(&h, Method::DELETE, &uri, &cookie, &csrf, "").await;
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let (s, c) = code(admin_call(&h, Method::DELETE, &uri, &cookie, &csrf, "").await).await;
    assert_eq!((s, c.as_str()), (StatusCode::NOT_FOUND, "rules/not_found"));
    assert!(h.store.admin_rules_list().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_sees_no_user_rules() {
    let h = H::new();
    let mock = jira_mock().await;
    put_work(&h, &mock.base_url());
    let (alice, at) = h.session("alice", PW_CANARY).await;
    store_pat(&h, "alice", &mock);
    let mine = rule("work", "jira_project:ZED", "read", "allow");
    assert_eq!(
        put_rules(&h, &alice, &at, json!([mine])).await.status(),
        StatusCode::OK
    );
    let (bob, bt) = h.session("bob", "pw-bob").await;
    let res = admin_call(
        &h,
        Method::POST,
        "/api/admin/rules",
        &bob,
        &bt,
        &rule("work", "jira_project:ABC", "read", "deny").to_string(),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let listed = admin_call(&h, Method::GET, "/api/admin/rules", &bob, &bt, "").await;
    let text = json_body(listed).await.to_string();
    assert!(text.contains("ABC"), "{text}");
    assert!(!text.contains("ZED"), "no user rule: {text}");

    // The user's page shows the admin rule read-only, and the admin rule binds the open runtime
    // at once: the read is denied before it reaches the instance.
    let got = json_body(admin_call(&h, Method::GET, "/api/me/rules", &alice, &at, "").await).await;
    assert_eq!(got["admin"][0]["rule"]["target"], "jira_project:ABC");
    assert_eq!(got["user"][0]["rule"]["target"], "jira_project:ZED");
    let env = submit_read_envelope(&h, "alice").await;
    assert_eq!(env["error"]["code"], "denied_by_rule", "{env}");
    assert_eq!(env["error"]["details"]["layer"], "admin", "{env}");
    assert!(
        !mock
            .received()
            .await
            .iter()
            .any(|r| r.url.path() == "/rest/api/2/issue/ABC-1")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_apply_puts_the_previous_rules_back() {
    let h = H::new();
    let (cookie, csrf) = h.session("alice", PW_CANARY).await;
    let uid = user_id_for("alice");
    let first = json!([rule("work", "jira_project:ABC", "read", "allow")]);
    assert_eq!(
        put_rules(&h, &cookie, &csrf, first.clone()).await.status(),
        StatusCode::OK
    );
    // A config.toml newer than this binary: core refuses the change (read-only).
    let rt = h
        .registry
        .runtime(&UserCtx::from_authenticated(&uid))
        .await
        .unwrap();
    let path = crate::users::user_dir(&h.registry.deps().data_dir, &uid).join("config.toml");
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(
        &path,
        text.replace("schema_version = 1", "schema_version = 99"),
    )
    .unwrap();
    drop(rt);
    let second = json!([rule("work", "jira_project:ZED", "write", "deny")]);
    let (s, c) = code(put_rules(&h, &cookie, &csrf, second).await).await;
    assert_eq!((s, c.as_str()), (StatusCode::CONFLICT, "rules/read_only"));
    let stored = h.store.user_rules(&uid).unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(
        stored[0].target.to_string(),
        "jira_project:ABC",
        "previous list restored"
    );
}

#[tokio::test]
async fn rules_api_refuses_bearer_and_needs_csrf() {
    let h = H::new();
    let (cookie, csrf) = h.session("alice", PW_CANARY).await;
    let uid = user_id_for("alice");
    let body = json!({"rules": [rule("work", "jira_project:ABC", "read", "allow")]}).to_string();
    for method in [Method::GET, Method::PUT] {
        let req = Request::builder()
            .method(method.clone())
            .uri("/api/me/rules")
            .header(header::AUTHORIZATION, "Bearer adk_abcdefgh_secret")
            .header(
                header::COOKIE,
                format!("__Host-atlas_duck_session={cookie}"),
            )
            .header("x-csrf-token", &csrf)
            .header(header::ORIGIN, ORIGIN)
            .body(Body::from(body.clone()))
            .unwrap();
        let (s, c) = code(h.send(req).await).await;
        assert_eq!(
            (s, c.as_str()),
            (StatusCode::FORBIDDEN, "auth/bearer_not_accepted"),
            "{method}"
        );
    }
    // A real API key is refused the same way.
    let key = secrecy::ExposeSecret::expose_secret(
        &h.state
            .api_keys
            .create(
                &UserCtx::from_authenticated(&uid),
                "agent",
                &["read".to_owned()],
                None,
            )
            .unwrap()
            .key,
    )
    .to_owned();
    let req = Request::builder()
        .method(Method::PUT)
        .uri("/api/me/rules")
        .header(header::AUTHORIZATION, format!("Bearer {key}"))
        .header(header::ORIGIN, ORIGIN)
        .body(Body::from(body.clone()))
        .unwrap();
    let (s, c) = code(h.send(req).await).await;
    assert_eq!(
        (s, c.as_str()),
        (StatusCode::FORBIDDEN, "auth/bearer_not_accepted")
    );
    // Session without the token, with a wrong token, or from another origin.
    let send = |csrf: Option<&str>, origin: Option<&str>| {
        let mut b = Request::builder()
            .method(Method::PUT)
            .uri("/api/me/rules")
            .header(header::CONTENT_TYPE, "application/json")
            .header(
                header::COOKIE,
                format!("__Host-atlas_duck_session={cookie}"),
            );
        if let Some(c) = csrf {
            b = b.header("x-csrf-token", c);
        }
        if let Some(o) = origin {
            b = b.header(header::ORIGIN, o);
        }
        h.send(b.body(Body::from(body.clone())).unwrap())
    };
    for token in [None, Some("wrong")] {
        let (s, c) = code(send(token, Some(ORIGIN)).await).await;
        assert_eq!(
            (s, c.as_str()),
            (StatusCode::FORBIDDEN, "auth/csrf_mismatch")
        );
    }
    let (s, c) = code(send(Some(&csrf), Some("https://evil.example.test")).await).await;
    assert_eq!(
        (s, c.as_str()),
        (StatusCode::FORBIDDEN, "auth/origin_mismatch")
    );
    assert!(
        h.store.user_rules(&uid).unwrap().is_empty(),
        "nothing stored"
    );
}

#[tokio::test]
async fn rules_bodies_are_bounded() {
    let h = H::new();
    let (cookie, csrf) = h.session("alice", PW_CANARY).await;
    let big = format!(
        r#"{{"rules": [], "pad": "{}"}}"#,
        "x".repeat(super::super::BODY_LIMIT)
    );
    let res = admin_call(&h, Method::PUT, "/api/me/rules", &cookie, &csrf, &big).await;
    assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

// ---- ADR 0008: unmasked allow rules ----

fn unmasked(instance: &str, target: &str, applies: &str) -> Value {
    json!({"instance": instance, "target": target, "applies": applies, "effect": "allow",
           "unmasked": true})
}

fn key(instance: &str, target: &str, applies: &str) -> Value {
    json!({"instance": instance, "target": target, "applies": applies})
}

async fn put_ack(h: &H, cookie: &str, csrf: &str, rules: Value, ack: Value) -> Response {
    admin_call(
        h,
        Method::PUT,
        "/api/me/rules",
        cookie,
        csrf,
        &json!({"rules": rules, "acknowledged_unmasked": ack}).to_string(),
    )
    .await
}

async fn get_json(h: &H, path: &str, (cookie, csrf): &(String, String)) -> (StatusCode, Value) {
    let res = admin_call(h, Method::GET, path, cookie, csrf, "").await;
    (res.status(), json_body(res).await)
}

/// `(kind, payload)` of the records of `user`'s chain.
async fn chain_of(h: &H, user: &str) -> Vec<(EventType, Value)> {
    let rt = h
        .registry
        .runtime(&UserCtx::from_authenticated(&user_id_for(user)))
        .await
        .unwrap();
    h.chain_kinds(&rt)
}

fn anchor_bodies(h: &H, kind: &str) -> Vec<Value> {
    h.store
        .anchor_all()
        .unwrap()
        .into_iter()
        .filter(|r| r.kind == kind)
        .map(|r| serde_json::from_slice(&r.body_jcs).unwrap())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unmasked_flag_needs_its_acknowledgement_and_is_stored_and_recorded() {
    let h = H::new();
    let (cookie, csrf) = h.session("alice", PW_CANARY).await;
    let uid = user_id_for("alice");
    let rules = json!([
        rule("work", "jira_project:ABC", "read", "deny"),
        unmasked("work", "confluence_space:DOCS", "read_write")
    ]);

    // No acknowledgement: 400 with its own code and the keys, nothing stored or recorded.
    let res = put_rules(&h, &cookie, &csrf, rules.clone()).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body = json_body(res).await;
    assert_eq!(
        body["error"]["code"], "rules/unmasked_unacknowledged",
        "{body}"
    );
    assert_eq!(
        body["error"]["details"]["keys"],
        json!([key("work", "confluence_space:DOCS", "read_write")])
    );
    assert!(h.store.user_rules(&uid).unwrap().is_empty());
    assert!(h.store.unmasked_rules().unwrap().is_empty());

    // An acknowledgement of another rule does not count, and an empty list does not either.
    for ack in [
        json!([]),
        json!([key("work", "confluence_space:DOCS", "read")]),
    ] {
        let res = put_ack(&h, &cookie, &csrf, rules.clone(), ack).await;
        let (s, c) = code(res).await;
        assert_eq!(
            (s, c.as_str()),
            (StatusCode::BAD_REQUEST, "rules/unmasked_unacknowledged")
        );
    }
    assert!(h.store.user_rules(&uid).unwrap().is_empty());

    // Acknowledged: saved, the flag is in the view, the store and the chain's CONFIG_CHANGED.
    let ack = json!([
        key("work", "confluence_space:DOCS", "read_write"),
        key("work", "jira_project:NOPE", "read")
    ]);
    let res = put_ack(&h, &cookie, &csrf, rules.clone(), ack).await;
    assert_eq!(res.status(), StatusCode::OK);
    let view = json_body(res).await;
    assert_eq!(view["unmasked_allowed"], true);
    assert_eq!(view["user"][0]["rule"], rules[0]);
    assert_eq!(view["user"][1]["rule"]["unmasked"], true, "{view}");
    let stored = h.store.user_rules(&uid).unwrap();
    assert!(!stored[0].unmasked && stored[1].unmasked);
    let rows = h.store.unmasked_rules().unwrap();
    assert_eq!((rows.len(), rows[0].since), (1, T0));
    let changed: Vec<Value> = chain_of(&h, "alice")
        .await
        .into_iter()
        .filter(|(k, _)| *k == EventType::CONFIG_CHANGED)
        .map(|(_, p)| p)
        .collect();
    assert_eq!(
        changed.last().unwrap()["acknowledged_unmasked"],
        json!([key("work", "confluence_space:DOCS", "read_write")]),
        "only the key of a newly-on flag is recorded: {changed:?}"
    );
    // GET shows the same view, with the switch.
    let got = get_json(&h, "/api/me/rules", &(cookie.clone(), csrf.clone())).await;
    assert_eq!(got, (StatusCode::OK, view.clone()));

    // A flag that stays on needs no acknowledgement and keeps its time.
    h.clock.advance(600);
    let more = json!([
        rules[1].clone(),
        rule("work", "jira_project:ZED", "write", "deny")
    ]);
    let res = put_rules(&h, &cookie, &csrf, more).await;
    let (s, body) = (res.status(), json_body(res).await);
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(h.store.unmasked_rules().unwrap()[0].since, T0);
    // Turning it off needs none either; turning it on again asks again.
    let off = json!([rule("work", "confluence_space:DOCS", "read_write", "allow")]);
    assert_eq!(
        put_rules(&h, &cookie, &csrf, off).await.status(),
        StatusCode::OK
    );
    assert!(h.store.unmasked_rules().unwrap().is_empty());
    let (s, c) = code(put_rules(&h, &cookie, &csrf, rules.clone()).await).await;
    assert_eq!(
        (s, c.as_str()),
        (StatusCode::BAD_REQUEST, "rules/unmasked_unacknowledged")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_flag_is_refused_where_it_means_nothing() {
    let h = H::new();
    let (cookie, csrf) = h.session("alice", PW_CANARY).await;
    let uid = user_id_for("alice");
    for bad in [
        json!({"instance": "work", "target": "jira_project:ABC", "applies": "read",
               "effect": "deny", "unmasked": true}),
        json!({"instance": "work", "target": "jira_project:ABC", "applies": "write",
               "effect": "allow", "unmasked": true}),
    ] {
        let ack = json!([key(
            "work",
            "jira_project:ABC",
            bad["applies"].as_str().unwrap()
        )]);
        let res = put_ack(&h, &cookie, &csrf, json!([bad]), ack).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        let body = json_body(res).await;
        assert_eq!(body["error"]["code"], "rules/invalid", "{body}");
        assert_eq!(body["error"]["reason"], "unmasked_not_allowed", "{body}");
    }
    // A malformed flag is a malformed request.
    let res = admin_call(
        &h,
        Method::PUT,
        "/api/me/rules",
        &cookie,
        &csrf,
        &json!({"rules": [{"instance": "work", "target": "jira_project:ABC", "applies": "read",
                           "effect": "allow", "unmasked": "yes"}]})
        .to_string(),
    )
    .await;
    assert_eq!(code(res).await.1, "api/bad_request");
    assert!(h.store.user_rules(&uid).unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_the_switch_off_a_new_flag_is_refused_and_an_existing_one_is_kept() {
    let h = H::new();
    let (cookie, csrf) = h.session("alice", PW_CANARY).await;
    let uid = user_id_for("alice");
    let flagged = unmasked("work", "confluence_space:DOCS", "read");
    let ack = json!([key("work", "confluence_space:DOCS", "read")]);
    let first = put_ack(&h, &cookie, &csrf, json!([flagged.clone()]), ack.clone()).await;
    assert_eq!(first.status(), StatusCode::OK);
    h.registry.close_all().await;
    // The same server data, restarted with ATLAS_DUCK_UNMASKED_RULES=disabled.
    let (dir, db, clock) = (h.dir, h.db, h.clock);
    let store: Arc<dyn ServerStore> = Arc::new(SqliteStore::open(&db).unwrap());
    let off = Opts {
        unmasked_off: true,
        ..Opts::default()
    };
    let h = H::over_with(dir, db, store, clock, off);

    let got = get_json(&h, "/api/me/rules", &(cookie.clone(), csrf.clone())).await;
    assert_eq!(got.0, StatusCode::OK, "{got:?}");
    assert_eq!(got.1["unmasked_allowed"], false);
    assert_eq!(
        got.1["user"][0]["rule"]["unmasked"], true,
        "the flag is kept"
    );

    // Keeping the flag (and adding another rule) works without an acknowledgement.
    let keep = json!([
        flagged.clone(),
        rule("work", "jira_project:ZED", "write", "deny")
    ]);
    assert_eq!(
        put_rules(&h, &cookie, &csrf, keep).await.status(),
        StatusCode::OK
    );
    assert!(h.store.user_rules(&uid).unwrap()[0].unmasked);

    // A flag newly on is refused, acknowledged or not, and nothing changes.
    let before = h.store.user_rules(&uid).unwrap();
    let newly = json!([flagged, unmasked("work", "jira_project:ABC", "read")]);
    let both = json!([
        key("work", "confluence_space:DOCS", "read"),
        key("work", "jira_project:ABC", "read")
    ]);
    for ack in [json!([]), both] {
        let res = put_ack(&h, &cookie, &csrf, newly.clone(), ack).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        let body = json_body(res).await;
        assert_eq!(body["error"]["code"], "rules/invalid", "{body}");
        assert_eq!(body["error"]["reason"], "unmasked_disabled", "{body}");
    }
    assert_eq!(h.store.user_rules(&uid).unwrap(), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_unmasked_list_is_for_admins_and_auditors_and_every_listing_is_recorded() {
    let h = H::new();
    let alice = h.session("alice", PW_CANARY).await;
    let bob = h.session("bob", "pw-bob").await; // admin (and a user with rules of his own)
    let audrey = h.session("vera", "pw-vera").await; // auditor
    let ada = h.session("ada", "pw-ada").await; // admin and auditor
    let put = |s: &(String, String), rules: Value, ack: Value| {
        let (c, t) = s.clone();
        let h = &h;
        async move { put_ack(h, &c, &t, rules, ack).await.status() }
    };
    h.clock.advance(100);
    assert_eq!(
        put(
            &alice,
            json!([
                unmasked("work", "jira_project:ZED", "read"),
                unmasked("work", "confluence_space:DOCS", "read_write"),
                rule("work", "jira_project:SECRET", "read", "allow")
            ]),
            json!([
                key("work", "jira_project:ZED", "read"),
                key("work", "confluence_space:DOCS", "read_write")
            ])
        )
        .await,
        StatusCode::OK
    );
    h.clock.advance(100);
    assert_eq!(
        put(
            &bob,
            json!([unmasked("work", "jira_project:ABC", "read")]),
            json!([key("work", "jira_project:ABC", "read")])
        )
        .await,
        StatusCode::OK
    );

    // A plain user has neither route; nothing is recorded for the refusals.
    for path in ["/api/admin/unmasked-rules", "/api/auditor/unmasked-rules"] {
        let (s, v) = get_json(&h, path, &alice).await;
        assert_eq!(
            (s, v["error"]["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("auth/role_required")),
            "{path}"
        );
    }
    // An admin has no auditor route and an auditor no admin route.
    assert_eq!(
        get_json(&h, "/api/auditor/unmasked-rules", &bob).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_json(&h, "/api/admin/unmasked-rules", &audrey).await.0,
        StatusCode::FORBIDDEN
    );
    assert!(anchor_bodies(&h, "unmasked_rules_listed").is_empty());
    assert!(
        chain_of(&h, "bob")
            .await
            .iter()
            .all(|(k, _)| *k != EventType::UNMASKED_RULES_LISTED)
    );

    // The admin's list: every user's unmasked rules, ordered, and nothing else.
    let (s, v) = get_json(&h, "/api/admin/unmasked-rules", &bob).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let since = |secs: i64| crate::clock::rfc3339(T0 + secs);
    assert_eq!(
        v,
        json!({"rules": [
            {"username": "alice", "display_name": Value::Null, "instance": "work",
             "target": "confluence_space:DOCS", "applies": "read_write", "since": since(100)},
            {"username": "alice", "display_name": Value::Null, "instance": "work",
             "target": "jira_project:ZED", "applies": "read", "since": since(100)},
            {"username": "bob", "display_name": Value::Null, "instance": "work",
             "target": "jira_project:ABC", "applies": "read", "since": since(200)}
        ]})
    );
    let text = v.to_string();
    assert!(
        !text.contains("SECRET") && !text.contains("user_id"),
        "{text}"
    );
    // Recorded in bob's chain and in the anchor chain, before the answer.
    let listed: Vec<Value> = chain_of(&h, "bob")
        .await
        .into_iter()
        .filter(|(k, _)| *k == EventType::UNMASKED_RULES_LISTED)
        .map(|(_, p)| p)
        .collect();
    assert_eq!(listed, [json!({"role": "admin", "count": 3})]);
    assert_eq!(
        anchor_bodies(&h, "unmasked_rules_listed"),
        [json!({"viewer_user_id": user_id_for("bob"), "role": "admin"})]
    );
    // Alice's chain is not touched by the listing.
    assert!(
        chain_of(&h, "alice")
            .await
            .iter()
            .all(|(k, _)| *k != EventType::UNMASKED_RULES_LISTED)
    );

    // The auditor's list is the same rows, recorded with role auditor in her own chain.
    let (s, a) = get_json(&h, "/api/auditor/unmasked-rules", &audrey).await;
    assert_eq!((s, &a), (StatusCode::OK, &v));
    let listed: Vec<Value> = chain_of(&h, "vera")
        .await
        .into_iter()
        .filter(|(k, _)| *k == EventType::UNMASKED_RULES_LISTED)
        .map(|(_, p)| p)
        .collect();
    assert_eq!(listed, [json!({"role": "auditor", "count": 3})]);

    // A session with both roles records the role of the route it called.
    assert_eq!(
        get_json(&h, "/api/admin/unmasked-rules", &ada).await.0,
        StatusCode::OK
    );
    assert_eq!(
        get_json(&h, "/api/auditor/unmasked-rules", &ada).await.0,
        StatusCode::OK
    );
    let roles: Vec<Value> = chain_of(&h, "ada")
        .await
        .into_iter()
        .filter(|(k, _)| *k == EventType::UNMASKED_RULES_LISTED)
        .map(|(_, p)| p["role"].clone())
        .collect();
    let mut roles = roles;
    roles.sort_by_key(ToString::to_string);
    assert_eq!(roles, ["admin", "auditor"]);

    // A deactivated user is no longer listed.
    h.store
        .user_deactivate(&user_id_for("alice"), T0 + 300, "admin", T0 + 400)
        .unwrap();
    let (_, v) = get_json(&h, "/api/admin/unmasked-rules", &bob).await;
    let users: Vec<&str> = v["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["username"].as_str().unwrap())
        .collect();
    assert_eq!(users, ["bob"]);
    let listed = chain_of(&h, "bob")
        .await
        .into_iter()
        .filter(|(k, _)| *k == EventType::UNMASKED_RULES_LISTED)
        .map(|(_, p)| p["count"].clone())
        .collect::<Vec<_>>();
    let mut listed = listed;
    listed.sort_by_key(ToString::to_string);
    assert_eq!(listed, [1, 3]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unrecorded_listing_answers_503_and_no_data() {
    let h = H::new();
    let alice = h.session("alice", PW_CANARY).await;
    let bob = h.session("bob", "pw-bob").await;
    let audrey = h.session("vera", "pw-vera").await;
    let ack = json!([key("work", "jira_project:ZED", "read")]);
    let res = put_ack(
        &h,
        &alice.0,
        &alice.1,
        json!([unmasked("work", "jira_project:ZED", "read")]),
        ack,
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);

    // The viewer's chain cannot take the record.
    for (who, name, path) in [
        (&bob, "bob", "/api/admin/unmasked-rules"),
        (&audrey, "vera", "/api/auditor/unmasked-rules"),
    ] {
        let rt = h
            .registry
            .runtime(&UserCtx::from_authenticated(&user_id_for(name)))
            .await
            .unwrap();
        rt.fail_next_append
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let res = admin_call(&h, Method::GET, path, &who.0, &who.1, "").await;
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
        let text = json_body(res).await.to_string();
        assert!(text.contains("audit/read_not_recorded"), "{text}");
        assert!(!text.contains("alice") && !text.contains("ZED"), "{text}");
    }
    assert!(anchor_bodies(&h, "unmasked_rules_listed").is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listing_the_anchor_chain_cannot_record_answers_503_and_no_data() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("server.db");
    let memory = Arc::new(crate::store::memory::MemoryStore::new());
    let h = H::over(dir, db, memory.clone(), ManualClock::at(T0));
    let alice = h.session("alice", PW_CANARY).await;
    let bob = h.session("bob", "pw-bob").await;
    let ack = json!([key("work", "jira_project:ZED", "read")]);
    let res = put_ack(
        &h,
        &alice.0,
        &alice.1,
        json!([unmasked("work", "jira_project:ZED", "read")]),
        ack,
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    memory.fail_anchor_appends(true);
    let res = admin_call(
        &h,
        Method::GET,
        "/api/admin/unmasked-rules",
        &bob.0,
        &bob.1,
        "",
    )
    .await;
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    let text = json_body(res).await.to_string();
    assert!(text.contains("audit/read_not_recorded"), "{text}");
    assert!(!text.contains("alice") && !text.contains("ZED"), "{text}");
    memory.fail_anchor_appends(false);
    let res = admin_call(
        &h,
        Method::GET,
        "/api/admin/unmasked-rules",
        &bob.0,
        &bob.1,
        "",
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
}
