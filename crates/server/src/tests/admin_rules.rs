//! `admin rules list|add|remove` over the connection handler (M18 T15): the admin layer's
//! effects, the instance check, the anchor row and the apply at once in an open runtime.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use atlas_duck_audit::EventType;
use serde_json::{Value, json};

use super::client::{Parsed, parse};
use super::tests::{T, call, harness, within};
use super::*;
use crate::errors::ApiError;
use crate::runtime::UserRuntime;

fn rule(instance: &str, target: &str, effect: &str) -> Value {
    json!({"op": "rules_add", "instance": instance, "target": target,
           "applies": "read", "effect": effect})
}

fn anchor_rows(t: &T, kind: &str) -> Vec<Value> {
    t.env
        .store
        .anchor_all()
        .unwrap()
        .into_iter()
        .filter(|r| r.kind == kind)
        .map(|r| serde_json::from_slice(&r.body_jcs).unwrap())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_rules_add_list_remove_via_socket() {
    let t = harness();
    // The target is normalized by core (lower-case keys are accepted, stored upper-case).
    let added = call(&t.ctx, rule("work", "jira_project:abc", "deny")).await;
    assert!(added.ok, "{added:?}");
    let row = added.data.unwrap();
    assert_eq!(row["rule"]["target"], "jira_project:ABC");
    assert_eq!(row["rule"]["effect"], "deny");
    assert_eq!(row["instance_known"], true);
    let id = row["id"].as_str().unwrap().to_owned();
    let second = call(&t.ctx, rule("work", "confluence_space:DOCS", "always_ask")).await;
    assert!(second.ok, "{second:?}");

    let listed = call(&t.ctx, json!({"op": "rules_list"})).await;
    let rows = listed.data.unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 2, "{rows}");
    assert!(rows.as_array().unwrap().iter().any(|r| r["id"] == id));

    // The same rule again, and an unknown id.
    let dup = call(&t.ctx, rule("work", "jira_project:ABC", "deny")).await;
    assert_eq!(dup.error.as_deref(), Some(ApiError::RULES_DUPLICATE.code));
    let gone = call(
        &t.ctx,
        json!({"op": "rules_remove", "id": "0000000000000000"}),
    )
    .await;
    assert_eq!(gone.error.as_deref(), Some(ApiError::RULES_NOT_FOUND.code));

    let removed = call(&t.ctx, json!({"op": "rules_remove", "id": id})).await;
    assert!(removed.ok, "{removed:?}");
    let listed = call(&t.ctx, json!({"op": "rules_list"})).await;
    assert_eq!(listed.data.unwrap().as_array().unwrap().len(), 1);
    assert_eq!(t.env.store.admin_rules_list().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_rule_unknown_instance_refused() {
    let t = harness();
    for instance in ["nope", ""] {
        let r = call(&t.ctx, rule(instance, "jira_project:ABC", "deny")).await;
        assert_eq!(r.error.as_deref(), Some(ApiError::RULES_INVALID.code));
    }
    assert!(t.env.store.admin_rules_list().unwrap().is_empty());
    assert!(anchor_rows(&t, "RULE_ADDED").is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_allow_refused() {
    let t = harness();
    let r = call(&t.ctx, rule("work", "jira_project:ABC", "allow")).await;
    assert_eq!(r.error.as_deref(), Some(ApiError::RULES_INVALID.code));
    let bad_key = call(&t.ctx, rule("work", "jira_project:a b", "deny")).await;
    assert_eq!(bad_key.error.as_deref(), Some(ApiError::RULES_INVALID.code));
    // An effect or scope that is no word at all is a malformed request.
    let r = call(&t.ctx, rule("work", "jira_project:ABC", "maybe")).await;
    assert_eq!(r.error.as_deref(), Some("admin/bad_request"));
    assert!(t.env.store.admin_rules_list().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_rule_appends_anchor_row() {
    let t = harness();
    let added = call(&t.ctx, rule("work", "jira_project:ABC", "deny")).await;
    let id = added.data.unwrap()["id"].as_str().unwrap().to_owned();
    assert_eq!(
        anchor_rows(&t, "RULE_ADDED"),
        [
            json!({"rule_id": id, "instance": "work", "target": "jira_project:ABC",
                "applies": "read", "effect": "deny"})
        ]
    );
    // A refused add and a failed removal leave no row.
    call(&t.ctx, rule("work", "jira_project:ABC", "deny")).await;
    call(
        &t.ctx,
        json!({"op": "rules_remove", "id": "0000000000000000"}),
    )
    .await;
    assert_eq!(anchor_rows(&t, "RULE_ADDED").len(), 1);
    assert!(anchor_rows(&t, "RULE_REMOVED").is_empty());
    call(&t.ctx, json!({"op": "rules_remove", "id": id})).await;
    assert_eq!(anchor_rows(&t, "RULE_REMOVED").len(), 1);
    // The anchor chain still verifies.
    assert!(crate::anchor::verify(t.env.store.as_ref()).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_rule_change_is_refused_when_its_anchor_row_cannot_be_written() {
    let t = harness();
    let added = call(&t.ctx, rule("work", "jira_project:ABC", "deny")).await;
    let id = added.data.unwrap()["id"].as_str().unwrap().to_owned();

    t.env.memory.fail_anchor_appends(true);
    let refused = call(&t.ctx, rule("work", "jira_project:XYZ", "deny")).await;
    assert_eq!(
        refused.error.as_deref(),
        Some(ApiError::STORE_UNAVAILABLE.code),
        "{refused:?}"
    );
    let refused = call(&t.ctx, json!({"op": "rules_remove", "id": id})).await;
    assert_eq!(
        refused.error.as_deref(),
        Some(ApiError::STORE_UNAVAILABLE.code),
        "{refused:?}"
    );
    // Nothing changed: the one rule is still stored and no row was written.
    let stored = t.env.store.admin_rules_list().unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].target.to_string(), "jira_project:ABC");
    assert_eq!(anchor_rows(&t, "RULE_ADDED").len(), 1);
    assert!(anchor_rows(&t, "RULE_REMOVED").is_empty());

    // Once anchoring works again both changes go through.
    t.env.memory.fail_anchor_appends(false);
    let added = call(&t.ctx, rule("work", "jira_project:XYZ", "deny")).await;
    assert!(added.ok, "{added:?}");
    let removed = call(&t.ctx, json!({"op": "rules_remove", "id": id})).await;
    assert!(removed.ok, "{removed:?}");
    assert_eq!(t.env.store.admin_rules_list().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_rule_applies_to_open_runtime_at_once() {
    let t = harness();
    let a = t.env.user("alice");
    let rt = within(t.ctx.registry.open_user(&a)).await.unwrap();
    assert!(rt.rules_admin().view().admin.is_empty());
    let count = |rt: &UserRuntime, kind: EventType| -> usize {
        rt.audit_store()
            .query(
                &atlas_duck_audit::types::AuditFilter::default(),
                atlas_duck_audit::types::AuditCursor::first(500),
            )
            .unwrap()
            .rows
            .iter()
            .filter(|r| r.event_type == kind)
            .count()
    };
    let (loaded, changed) = (
        count(&rt, EventType::RULES_LOADED),
        count(&rt, EventType::CONFIG_CHANGED),
    );

    let added = call(&t.ctx, rule("work", "jira_project:ABC", "deny")).await;
    assert!(added.ok, "{added:?}");
    let admin = rt.rules_admin().view().admin;
    assert_eq!(admin.len(), 1, "applied before the answer");
    assert_eq!(admin[0].rule.target.to_string(), "jira_project:ABC");
    // The user's own chain records the effective set (RULES_LOADED), never the admin's edit as
    // a change of the user's own configuration.
    assert_eq!(count(&rt, EventType::RULES_LOADED), loaded + 1);
    assert_eq!(count(&rt, EventType::CONFIG_CHANGED), changed);

    let id = added.data.unwrap()["id"].as_str().unwrap().to_owned();
    let removed = call(&t.ctx, json!({"op": "rules_remove", "id": id})).await;
    assert!(removed.ok);
    assert!(rt.rules_admin().view().admin.is_empty());
    within(t.ctx.registry.close_all()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_reload_answers_uncertain_and_keeps_the_rule() {
    let t = harness();
    let a = t.env.user("alice");
    let rt = within(t.ctx.registry.open_user(&a)).await.unwrap();
    // The runtime's config.toml cannot be rewritten: a directory sits where the file was.
    let path = crate::users::user_dir(&t.ctx.registry.deps().data_dir, &a).join("config.toml");
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();

    let added = call(&t.ctx, rule("work", "jira_project:ABC", "deny")).await;
    assert_eq!(added.error.as_deref(), Some(ApiError::RULES_UNCERTAIN.code));
    // Stored, anchored and listed: not rolled back.
    assert_eq!(t.env.store.admin_rules_list().unwrap().len(), 1);
    assert_eq!(anchor_rows(&t, "RULE_ADDED").len(), 1);
    let listed = call(&t.ctx, json!({"op": "rules_list"})).await;
    let rows = listed.data.unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert!(
        rt.rules_admin().view().admin.is_empty(),
        "not applied in the broken runtime"
    );

    // Removal reports the same, and the rule is gone from the store.
    let id = rows[0]["id"].as_str().unwrap().to_owned();
    let removed = call(&t.ctx, json!({"op": "rules_remove", "id": id})).await;
    assert_eq!(
        removed.error.as_deref(),
        Some(ApiError::RULES_UNCERTAIN.code)
    );
    assert!(t.env.store.admin_rules_list().unwrap().is_empty());
    std::fs::remove_dir(&path).unwrap();
    within(t.ctx.registry.close_all()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rule_of_a_removed_instance_stays_listed_and_removable() {
    let t = harness();
    let added = call(&t.ctx, rule("work", "jira_project:ABC", "deny")).await;
    let id = added.data.unwrap()["id"].as_str().unwrap().to_owned();
    let gone = call(&t.ctx, json!({"op": "instances_remove", "alias": "work"})).await;
    assert!(gone.ok, "{gone:?}");
    let listed = call(&t.ctx, json!({"op": "rules_list"}))
        .await
        .data
        .unwrap();
    assert_eq!(listed[0]["instance_known"], false, "{listed}");
    assert_eq!(listed[0]["id"], id);
    // Adding a rule for the removed alias is refused; removing the old one works.
    let again = call(&t.ctx, rule("work", "jira_project:XYZ", "deny")).await;
    assert_eq!(again.error.as_deref(), Some(ApiError::RULES_INVALID.code));
    let removed = call(&t.ctx, json!({"op": "rules_remove", "id": id})).await;
    assert!(removed.ok, "{removed:?}");
    assert!(t.env.store.admin_rules_list().unwrap().is_empty());
}

#[test]
fn rules_cli_argument_table() {
    use atlas_duck_core::rules::{Applies, Effect};
    let a = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let run = |v: &[&str]| match parse(&a(v)) {
        Some(Parsed::Run(r)) => Some(r),
        _ => None,
    };
    assert_eq!(run(&["rules", "list"]), Some(Request::RulesList(NoArgs {})));
    assert_eq!(
        run(&["rules", "unmasked"]),
        Some(Request::RulesUnmasked(NoArgs {}))
    );
    assert_eq!(
        run(&["rules", "remove", "--id", "abc"]),
        Some(Request::RulesRemove(IdArg { id: "abc".into() }))
    );
    let want = Some(Request::RulesAdd(RuleArgs {
        instance: "work".into(),
        target: "jira_project:ABC".into(),
        applies: Applies::ReadWrite,
        effect: Effect::AlwaysAsk,
    }));
    assert_eq!(
        run(&[
            "rules",
            "add",
            "--instance",
            "work",
            "--target",
            "jira_project:ABC",
            "--applies",
            "read_write",
            "--effect",
            "always_ask"
        ]),
        want
    );
    // Flag order is free.
    assert_eq!(
        run(&[
            "rules",
            "add",
            "--effect",
            "always_ask",
            "--applies",
            "read_write",
            "--target",
            "jira_project:ABC",
            "--instance",
            "work"
        ]),
        want
    );
    for bad in [
        &["rules"][..],
        &["rules", "list", "--x"],
        &["rules", "unmasked", "--x"],
        &["rules", "unmasked", "extra"],
        &["rules", "remove"],
        &["rules", "remove", "--id"],
        &["rules", "add", "--instance", "work"],
        &[
            "rules",
            "add",
            "--instance",
            "work",
            "--target",
            "jira_project:ABC",
            "--applies",
            "sometimes",
            "--effect",
            "deny",
        ],
        &[
            "rules",
            "add",
            "--instance",
            "a",
            "--instance",
            "b",
            "--target",
            "jira_project:ABC",
            "--applies",
            "read",
            "--effect",
            "deny",
        ],
    ] {
        assert_eq!(parse(&a(bad)), None, "{bad:?}");
    }
}

fn unmasked_rule(instance: &str, target: &str) -> atlas_duck_core::rules::Rule {
    serde_json::from_value(json!({
        "instance": instance, "target": target, "applies": "read", "effect": "allow",
        "unmasked": true,
    }))
    .unwrap()
}

/// ADR 0008: `rules unmasked` lists the stored rows of users who are not deactivated, and its
/// listing is anchored (role `admin`, viewer `cli`) before the rows are answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rules_unmasked_lists_rows_and_anchors_the_listing() {
    use crate::store::UserRecord;
    let t = harness();
    for (id, name) in [("a", "alice"), ("b", "bob")] {
        t.env
            .store
            .upsert_user(&UserRecord {
                user_id: id.into(),
                username: name.into(),
                display_name: Some(format!("{name} Display")),
                roles: vec!["user".into()],
                data_key_wrapped: "{}".into(),
                created_at: 1,
            })
            .unwrap();
    }
    let now = 1_800_000_000;
    t.env
        .store
        .user_rules_replace("b", &[unmasked_rule("work", "jira_project:ABC")], now)
        .unwrap();
    t.env
        .store
        .user_rules_replace("a", &[unmasked_rule("work", "confluence_space:DOCS")], now)
        .unwrap();

    let listed = call(&t.ctx, json!({"op": "rules_unmasked"})).await;
    assert!(listed.ok, "{listed:?}");
    let rows = listed.data.unwrap();
    assert_eq!(
        rows,
        json!({"rules": [
            {"username": "alice", "display_name": "alice Display", "instance": "work",
             "target": "confluence_space:DOCS", "applies": "read",
             "since": crate::clock::rfc3339(now)},
            {"username": "bob", "display_name": "bob Display", "instance": "work",
             "target": "jira_project:ABC", "applies": "read",
             "since": crate::clock::rfc3339(now)}
        ]})
    );
    assert!(!rows.to_string().contains("user_id"));
    assert_eq!(
        anchor_rows(&t, "unmasked_rules_listed"),
        [json!({"viewer": "cli", "role": "admin"})]
    );
    assert!(crate::anchor::verify(t.env.store.as_ref()).is_ok());

    // A deactivated user drops out of the list.
    t.env
        .store
        .user_deactivate("a", now, "admin", now + 1)
        .unwrap();
    let listed = call(&t.ctx, json!({"op": "rules_unmasked"})).await;
    let users: Vec<Value> = listed.data.unwrap()["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["username"].clone())
        .collect();
    assert_eq!(users, ["bob"]);

    // Without the anchor row there are no rows either.
    t.env.memory.fail_anchor_appends(true);
    let refused = call(&t.ctx, json!({"op": "rules_unmasked"})).await;
    assert_eq!(
        refused.error.as_deref(),
        Some(ApiError::AUDIT_READ_NOT_RECORDED.code),
        "{refused:?}"
    );
    assert!(refused.data.is_none());
    assert_eq!(anchor_rows(&t, "unmasked_rules_listed").len(), 2);
}
