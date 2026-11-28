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
        .user_rules_replace(&uid, &[serde_json::from_value(allow.clone()).unwrap()])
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
