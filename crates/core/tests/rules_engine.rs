#![cfg(feature = "testing")]
//! M18 Task 7: the engine's rule set, its reload and the `RULES_LOADED` record.

mod common;

use atlas_duck_audit::EventType;
use atlas_duck_core::rules::{ByRule, Layer, MatchedRule, RuleSet};
use atlas_duck_core::testing::Harness;
use common::TestResult;
use serde_json::{Value, json};

const USER_RULE: &str = r#"
[[rules]]
instance = "jira-main"
target = "jira_project:ABC"
applies = "read"
effect = "allow"
"#;

const ADMIN_RULE: &str = r#"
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

fn hex(set: &RuleSet) -> String {
    set.sha256().iter().map(|b| format!("{b:02x}")).collect()
}

fn append_config(h: &Harness, text: &str) -> TestResult {
    let path = h.config_path();
    let mut now = std::fs::read_to_string(&path)?;
    now.push('\n');
    now.push_str(text);
    std::fs::write(&path, now)?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn open_appends_rules_loaded_with_hash() -> TestResult {
    let h = harness(&format!("{USER_RULE}{ADMIN_RULE}")).await?;
    let set = h.engine().rules();
    assert_eq!(set.user.len(), 1);
    assert_eq!(set.admin.len(), 1);
    let records = h.events_of(EventType::RULES_LOADED).await?;
    assert_eq!(records.len(), 1);
    let p = &records[0];
    assert_eq!(p["rule_set_sha256"], json!(hex(&set)));
    assert_eq!(p["user"].as_array().map(Vec::len), Some(1));
    assert_eq!(p["admin"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        p["user"][0],
        json!({"instance": "jira-main", "target": "jira_project:ABC",
               "applies": "read", "effect": "allow"})
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn open_without_rules_records_the_empty_set() -> TestResult {
    let h = harness("").await?;
    assert!(h.engine().rules().is_empty());
    let records = h.events_of(EventType::RULES_LOADED).await?;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["admin"], json!([]));
    assert_eq!(records[0]["user"], json!([]));
    assert_eq!(
        records[0]["rule_set_sha256"],
        json!(hex(&RuleSet::default()))
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_with_same_rules_appends_nothing() -> TestResult {
    let h = harness(USER_RULE).await?;
    h.core().reload_rules().await?;
    h.core().reload_rules().await?;
    assert_eq!(h.events_of(EventType::RULES_LOADED).await?.len(), 1);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_with_changed_rules_appends_and_swaps() -> TestResult {
    let h = harness(USER_RULE).await?;
    let before = h.engine().rules();
    append_config(&h, ADMIN_RULE)?;
    h.core().reload_rules().await?;
    let after = h.engine().rules();
    assert_ne!(before.sha256(), after.sha256());
    assert_eq!(after.admin.len(), 1);
    // The earlier Arc is a snapshot: a request in flight keeps the set it started with.
    assert!(before.admin.is_empty());
    let records = h.events_of(EventType::RULES_LOADED).await?;
    assert_eq!(records.len(), 2);
    assert_eq!(records[1]["rule_set_sha256"], json!(hex(&after)));
    assert_eq!(records[1]["admin"].as_array().map(Vec::len), Some(1));
    // Reloading the same file again appends nothing more.
    h.core().reload_rules().await?;
    assert_eq!(h.events_of(EventType::RULES_LOADED).await?.len(), 2);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_rules_keep_previous_set_and_append_nothing() -> TestResult {
    let h = harness(&format!("{USER_RULE}{ADMIN_RULE}")).await?;
    let before = h.engine().rules();
    let path = h.config_path();
    let text = std::fs::read_to_string(&path)?;
    // An admin rule with a bad effect makes the whole table set malformed.
    std::fs::write(
        &path,
        text.replace("effect = \"deny\"", "effect = \"nonsense\""),
    )?;
    h.core().reload_rules().await?;
    assert_eq!(*h.engine().rules(), *before);
    assert_eq!(h.engine().rules().admin.len(), 1);
    assert_eq!(h.events_of(EventType::RULES_LOADED).await?.len(), 1);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unreadable_config_keeps_previous_set_and_append_nothing() -> TestResult {
    let h = harness(ADMIN_RULE).await?;
    let path = h.config_path();
    std::fs::write(&path, "this is = = not toml")?;
    h.core().reload_rules().await?;
    assert_eq!(h.engine().rules().admin.len(), 1);
    assert_eq!(h.events_of(EventType::RULES_LOADED).await?.len(), 1);
    Ok(())
}

#[test]
fn by_rule_json_names_layer_rule_and_set_hash() -> TestResult {
    let rule: atlas_duck_core::rules::Rule = serde_json::from_value(json!({
        "instance": "jira-main", "target": "jira_project:ABC",
        "applies": "read", "effect": "allow"
    }))?;
    let set = RuleSet {
        admin: vec![],
        user: vec![rule.clone()],
    };
    let by = ByRule::from_matched(
        &MatchedRule {
            layer: Layer::User,
            rule: rule.clone(),
        },
        &set,
    );
    assert_eq!(by.rule_set_sha256, hex(&set));
    let v: Value = by.json();
    assert_eq!(
        v,
        json!({"layer": "user",
               "rule": {"instance": "jira-main", "target": "jira_project:ABC",
                        "applies": "read", "effect": "allow"},
               "rule_set_sha256": hex(&set)})
    );
    Ok(())
}
