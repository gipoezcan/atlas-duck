#![cfg(feature = "testing")]
//! M18 Task 13: `RulesAdmin`, the desktop's rules page.

mod common;

use atlas_duck_audit::EventType;
use atlas_duck_core::config::{ConfigState, load_config};
use atlas_duck_core::rules::{Applies, Effect, Rule, RuleError, RulesAdminError, Target, rule_id};
use atlas_duck_core::testing::Harness;
use common::TestResult;
use serde_json::{Value, json};

const EXISTING: &str = r#"
[[rules]]
instance = "jira-main"
target = "jira_project:OLD"
applies = "read"
effect = "deny"

[[rules]]
instance = "gone"
target = "confluence_space:DOC"
applies = "write"
effect = "allow"

[[admin_rules]]
instance = "jira-main"
target = "jira_project:SEC"
applies = "read_write"
effect = "deny"
"#;

async fn harness(extra: &str) -> Result<Harness, common::TestError> {
    Harness::builder()
        .jira("jira-main")
        .extra_config(extra)
        .start()
        .await
}

fn rule(instance: &str, key: &str, applies: Applies, effect: Effect) -> Rule {
    Rule {
        instance: instance.into(),
        target: Target::JiraProject(key.into()),
        applies,
        effect,
    }
}

async fn config_changed(h: &Harness) -> Result<Vec<Value>, common::TestError> {
    Ok(h.events_of(EventType::CONFIG_CHANGED)
        .await?
        .into_iter()
        .filter(|p| p["key"] == "rules")
        .collect())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn view_marks_unknown_instance() -> TestResult {
    let h = harness(EXISTING).await?;
    let v = h.core().rules_admin().view();
    assert_eq!(v.admin.len(), 1);
    assert!(v.admin[0].instance_known);
    assert_eq!(v.user.len(), 2);
    assert!(v.user[0].instance_known);
    assert!(!v.user[1].instance_known);
    assert_eq!(v.user[0].id, rule_id(&v.user[0].rule));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn set_user_rules_writes_records_and_reloads() -> TestResult {
    let h = harness(EXISTING).await?;
    let new = vec![
        rule("jira-main", "ABC", Applies::ReadWrite, Effect::Allow),
        rule("jira-main", "XYZ", Applies::Write, Effect::Deny),
    ];
    let v = h.core().rules_admin().set_user_rules(new.clone()).await?;
    assert_eq!(
        v.user.iter().map(|r| r.rule.clone()).collect::<Vec<_>>(),
        new
    );
    assert_eq!(v.admin.len(), 1, "admin rules are untouched");

    // The file holds the new tables and keeps the admin ones.
    let ConfigState::Writable(cfg) = load_config(&h.config_path())? else {
        panic!("config not writable");
    };
    let set = atlas_duck_core::config::rules::rule_set(&ConfigState::Writable(cfg))?;
    assert_eq!(set.user, new);
    assert_eq!(set.admin.len(), 1);

    // The engine enforces them now.
    assert_eq!(h.engine().rules().user, new);

    // CONFIG_CHANGED {source: app, key: rules, old, new}, then RULES_LOADED.
    let changes = config_changed(&h).await?;
    assert_eq!(changes.len(), 1);
    let c = &changes[0];
    assert_eq!(c["source"], json!("app"));
    assert_eq!(c["applied"], json!(true));
    assert_eq!(c["old"].as_array().map(Vec::len), Some(2));
    assert_eq!(
        c["new"][0],
        json!({"instance": "jira-main", "target": "jira_project:ABC",
               "applies": "read_write", "effect": "allow"})
    );
    let loaded = h.events_of(EventType::RULES_LOADED).await?;
    assert_eq!(loaded.len(), 2, "the start's record and the change's");
    assert_eq!(loaded[1]["user"].as_array().map(Vec::len), Some(2));

    // Clearing the list removes the tables.
    let v = h.core().rules_admin().set_user_rules(Vec::new()).await?;
    assert!(v.user.is_empty());
    assert!(h.engine().rules().user.is_empty());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn set_user_rules_refuses_duplicate_and_bad_key() -> TestResult {
    let h = harness(EXISTING).await?;
    let admin = h.core().rules_admin();
    let r = rule("jira-main", "ABC", Applies::Read, Effect::Allow);

    let dup = admin.set_user_rules(vec![r.clone(), r.clone()]).await;
    assert_eq!(dup, Err(RulesAdminError::Invalid(RuleError::Duplicate(1))));

    let ask = rule("jira-main", "ABC", Applies::Read, Effect::AlwaysAsk);
    assert!(matches!(
        admin.set_user_rules(vec![ask]).await,
        Err(RulesAdminError::Invalid(RuleError::BadEffect { .. }))
    ));

    let empty = rule("", "ABC", Applies::Read, Effect::Allow);
    assert_eq!(
        admin.set_user_rules(vec![r.clone(), empty]).await,
        Err(RulesAdminError::BadInstance(1))
    );

    // A key that does not parse never becomes a Target, so the wire form is refused too.
    let wire = json!({"instance": "jira-main", "target": "jira_project:bad key",
                      "applies": "read", "effect": "allow"});
    assert!(serde_json::from_value::<Rule>(wire).is_err());
    let normalized = json!({"instance": "jira-main", "target": " jira_project: abc ",
                            "applies": "read", "effect": "allow"});
    let parsed: Rule = serde_json::from_value(normalized)?;
    assert_eq!(parsed.target, Target::JiraProject("ABC".into()));

    // Nothing was written or recorded by the refusals.
    assert_eq!(h.engine().rules().user.len(), 2);
    assert!(config_changed(&h).await?.is_empty());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rules_is_a_reserved_app_change_key() -> TestResult {
    let h = harness("").await?;
    let refused = h
        .core()
        .settings()
        .record_app_change("rules", json!([]), json!([]));
    assert!(refused.is_err());
    assert!(config_changed(&h).await?.is_empty());
    Ok(())
}
