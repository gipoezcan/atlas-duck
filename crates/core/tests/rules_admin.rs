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
    // The harness's own seed record of the config's rules, then the change.
    assert_eq!(changes.len(), 2);
    let c = &changes[1];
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
    assert_eq!(
        config_changed(&h).await?.len(),
        1,
        "only the harness's seed record"
    );
    Ok(())
}

// ---- F1: allow rules written outside the app --------------------------------------------------

const FILE_ALLOW_AND_DENY: &str = r#"
[[rules]]
instance = "jira-main"
target = "jira_project:ABC"
applies = "read_write"
effect = "allow"

[[rules]]
instance = "jira-main"
target = "jira_project:SEC"
applies = "read_write"
effect = "deny"
"#;

fn user_effects(h: &Harness) -> Vec<Effect> {
    h.engine().rules().user.iter().map(|r| r.effect).collect()
}

async fn untrusted(extra: &str) -> Result<Harness, common::TestError> {
    Harness::builder()
        .jira("jira-main")
        .extra_config(extra)
        .untrusted_rules()
        .start()
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allow_rules_written_outside_the_app_are_ignored_until_confirmed() -> TestResult {
    let mut h = untrusted(FILE_ALLOW_AND_DENY).await?;
    // The allow is not in force, the deny is.
    assert_eq!(user_effects(&h), vec![Effect::Deny]);
    let view = h.core().rules_admin().view();
    assert_eq!(view.user.len(), 2, "the page lists what the file holds");
    assert!(view.unconfirmed_allows);
    assert!(!view.unreadable);

    // One `CONFIG_CHANGED {source: file, applied: false}` with the file's list, never an app one.
    let changes = config_changed(&h).await?;
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0]["source"], json!("file"));
    assert_eq!(changes[0]["applied"], json!(false));
    assert_eq!(changes[0]["old"], json!([]));
    assert_eq!(changes[0]["new"].as_array().map(Vec::len), Some(2));
    // RULES_LOADED documents the set in force: the deny only.
    let loaded = h.events_of(EventType::RULES_LOADED).await?;
    assert_eq!(loaded[0]["user"].as_array().map(Vec::len), Some(1));

    // The same file at the next start records nothing more.
    h.restart().await?;
    assert_eq!(user_effects(&h), vec![Effect::Deny]);
    assert_eq!(config_changed(&h).await?.len(), 1);
    // A reload (an edit made while the app runs) does not honour the allow either.
    h.core().reload_rules().await?;
    assert_eq!(user_effects(&h), vec![Effect::Deny]);
    assert_eq!(config_changed(&h).await?.len(), 1);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allow_rules_saved_through_the_app_survive_restart() -> TestResult {
    let mut h = harness("").await?;
    let allow = rule("jira-main", "ABC", Applies::ReadWrite, Effect::Allow);
    let deny = rule("jira-main", "SEC", Applies::ReadWrite, Effect::Deny);
    h.core()
        .rules_admin()
        .set_user_rules(vec![allow.clone(), deny.clone()])
        .await?;
    assert_eq!(h.engine().rules().user, vec![allow.clone(), deny.clone()]);
    assert!(!h.core().rules_admin().view().unconfirmed_allows);

    h.restart().await?;
    assert_eq!(h.engine().rules().user, vec![allow.clone(), deny.clone()]);
    h.reopen_and_restart().await?;
    assert_eq!(h.engine().rules().user, vec![allow, deny]);
    // Only the app's own record: nothing says the file was changed outside.
    assert!(
        config_changed(&h)
            .await?
            .iter()
            .all(|c| c["source"] == json!("app"))
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirming_rules_honours_the_allows() -> TestResult {
    let mut h = untrusted(FILE_ALLOW_AND_DENY).await?;
    assert_eq!(user_effects(&h), vec![Effect::Deny]);
    // The page's Confirm button saves the file's current list.
    let listed: Vec<Rule> = h
        .core()
        .rules_admin()
        .view()
        .user
        .into_iter()
        .map(|r| r.rule)
        .collect();
    let view = h
        .core()
        .rules_admin()
        .set_user_rules(listed.clone())
        .await?;
    assert!(!view.unconfirmed_allows);
    assert_eq!(h.engine().rules().user, listed);

    // The confirmation is the app's record, and it holds across a restart.
    h.restart().await?;
    assert_eq!(h.engine().rules().user, listed);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_that_differs_from_the_apps_last_list_keeps_its_denies_only() -> TestResult {
    let mut h = harness(FILE_ALLOW_AND_DENY).await?;
    assert_eq!(h.engine().rules().user.len(), 2, "seeded as the app's list");
    // The agent appends one more allow to the file.
    let path = h.config_path();
    let mut text = std::fs::read_to_string(&path)?;
    text.push_str(
        "\n[[rules]]\ninstance = \"jira-main\"\ntarget = \"jira_project:XYZ\"\napplies = \"write\"\neffect = \"allow\"\n",
    );
    std::fs::write(&path, text)?;
    h.restart().await?;
    assert_eq!(user_effects(&h), vec![Effect::Deny]);
    let changes = config_changed(&h).await?;
    let last = &changes[changes.len() - 1];
    assert_eq!(last["source"], json!("file"));
    // `old` is the app's last list, `new` the file's.
    assert_eq!(last["old"].as_array().map(Vec::len), Some(2));
    assert_eq!(last["new"].as_array().map(Vec::len), Some(3));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unreadable_rule_tables_are_reported_and_saving_the_list_fails_closed() -> TestResult {
    let h = harness(ADMIN_DENY).await?;
    let path = h.config_path();
    let text = std::fs::read_to_string(&path)?;
    std::fs::write(
        &path,
        text.replace("effect = \"deny\"", "effect = \"nonsense\""),
    )?;
    let view = h.core().rules_admin().view();
    assert!(view.unreadable);
    assert!(!view.unconfirmed_allows);
    // The admin table stays malformed after the save: the previous set stays in force and the
    // save says so.
    let saved = h
        .core()
        .rules_admin()
        .set_user_rules(vec![rule("jira-main", "ABC", Applies::Read, Effect::Deny)])
        .await;
    assert_eq!(saved, Err(RulesAdminError::Unreadable));
    assert_eq!(h.engine().rules().admin.len(), 1);
    assert!(h.engine().rules().user.is_empty());
    Ok(())
}

const ADMIN_DENY: &str = r#"
[[admin_rules]]
instance = "jira-main"
target = "jira_project:SEC"
applies = "read_write"
effect = "deny"
"#;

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
