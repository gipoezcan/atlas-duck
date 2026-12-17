#![cfg(feature = "testing")]
//! M18 Task 13: `RulesAdmin`, the desktop's rules page.

mod common;

use atlas_duck_audit::EventType;
use atlas_duck_core::config::{ConfigState, load_config};
use atlas_duck_core::rules::{
    Applies, Effect, Rule, RuleError, RuleKey, RulesAdminError, Target, rule_id,
};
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
        unmasked: false,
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
    let v = h
        .core()
        .rules_admin()
        .set_user_rules(new.clone(), Vec::new())
        .await?;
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
    let v = h
        .core()
        .rules_admin()
        .set_user_rules(Vec::new(), Vec::new())
        .await?;
    assert!(v.user.is_empty());
    assert!(h.engine().rules().user.is_empty());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn set_user_rules_refuses_duplicate_and_bad_key() -> TestResult {
    let h = harness(EXISTING).await?;
    let admin = h.core().rules_admin();
    let r = rule("jira-main", "ABC", Applies::Read, Effect::Allow);

    let dup = admin
        .set_user_rules(vec![r.clone(), r.clone()], Vec::new())
        .await;
    assert_eq!(dup, Err(RulesAdminError::Invalid(RuleError::Duplicate(1))));

    let ask = rule("jira-main", "ABC", Applies::Read, Effect::AlwaysAsk);
    assert!(matches!(
        admin.set_user_rules(vec![ask], Vec::new()).await,
        Err(RulesAdminError::Invalid(RuleError::BadEffect { .. }))
    ));

    let empty = rule("", "ABC", Applies::Read, Effect::Allow);
    assert_eq!(
        admin
            .set_user_rules(vec![r.clone(), empty], Vec::new())
            .await,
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
        .set_user_rules(vec![allow.clone(), deny.clone()], Vec::new())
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
        .set_user_rules(listed.clone(), Vec::new())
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
        .set_user_rules(
            vec![rule("jira-main", "ABC", Applies::Read, Effect::Deny)],
            Vec::new(),
        )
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

// ADR 0008: the acknowledgement of a newly unmasked allow rule.

fn unmasked(r: Rule) -> Rule {
    Rule {
        unmasked: true,
        ..r
    }
}

fn key(k: &str, applies: Applies) -> RuleKey {
    RuleKey {
        instance: "jira-main".into(),
        target: Target::JiraProject(k.into()),
        applies,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn newly_unmasked_rule_needs_its_acknowledgement() -> TestResult {
    let h = harness("").await?;
    let admin = h.core().rules_admin();
    let masked = rule("jira-main", "XYZ", Applies::Read, Effect::Allow);
    let open = unmasked(rule("jira-main", "ABC", Applies::ReadWrite, Effect::Allow));
    let other = unmasked(rule("jira-main", "DEF", Applies::Read, Effect::Allow));
    let list = vec![masked.clone(), open.clone(), other.clone()];
    // No key, or a key for another rule: refused with every missing key, nothing written.
    for ack in [
        Vec::new(),
        vec![key("ABC", Applies::Read)],
        vec![key("ABC", Applies::ReadWrite)],
    ] {
        let refused = admin.set_user_rules(list.clone(), ack.clone()).await;
        let mut missing = vec![key("ABC", Applies::ReadWrite), key("DEF", Applies::Read)];
        missing.retain(|k| !ack.contains(k));
        assert_eq!(
            refused,
            Err(RulesAdminError::UnmaskedUnacknowledged(missing)),
            "{ack:?}"
        );
    }
    assert!(config_changed(&h).await?.is_empty(), "nothing recorded");
    assert!(h.engine().rules().user.is_empty(), "nothing in force");
    assert!(!std::fs::read_to_string(h.config_path())?.contains("unmasked"));
    // With both keys (and an extra one that matches nothing newly on): saved.
    let extra = key("XYZ", Applies::Read);
    let ack = vec![
        key("DEF", Applies::Read),
        extra.clone(),
        key("ABC", Applies::ReadWrite),
    ];
    let view = admin.set_user_rules(list.clone(), ack).await?;
    assert!(view.unmasked_allowed);
    assert_eq!(
        view.user
            .iter()
            .map(|r| r.rule.unmasked)
            .collect::<Vec<_>>(),
        vec![false, true, true]
    );
    assert_eq!(h.engine().rules().user, list);
    let text = std::fs::read_to_string(h.config_path())?;
    assert_eq!(text.matches("unmasked = true").count(), 2, "{text}");
    // CONFIG_CHANGED records the keys that acknowledged a newly-on flag, beside `new`, in the
    // order of the list; the extra key is not recorded.
    let changes = config_changed(&h).await?;
    let [c] = changes.as_slice() else {
        return Err(format!("{} rules records", changes.len()).into());
    };
    assert_eq!(
        c["acknowledged_unmasked"],
        json!([
            {"instance": "jira-main", "target": "jira_project:ABC", "applies": "read_write"},
            {"instance": "jira-main", "target": "jira_project:DEF", "applies": "read"},
        ])
    );
    assert_eq!(c["new"][1]["unmasked"], json!(true));
    assert!(c["new"][0].get("unmasked").is_none());
    assert!(
        c["new"]
            .as_array()
            .is_some_and(|a| a.iter().all(|r| r.get("acknowledged_unmasked").is_none()))
    );

    // A flag that stays on needs no new key; a change without a newly-on flag records none.
    let view = admin
        .set_user_rules(vec![open.clone(), masked.clone()], Vec::new())
        .await?;
    assert_eq!(view.user.len(), 2);
    let changes = config_changed(&h).await?;
    assert_eq!(changes.len(), 2);
    assert!(changes[1].get("acknowledged_unmasked").is_none());

    // Turning the flag off needs nothing; turning it on again needs the key again.
    let off = Rule {
        unmasked: false,
        ..open.clone()
    };
    admin.set_user_rules(vec![off], Vec::new()).await?;
    assert_eq!(
        admin.set_user_rules(vec![open.clone()], Vec::new()).await,
        Err(RulesAdminError::UnmaskedUnacknowledged(vec![key(
            "ABC",
            Applies::ReadWrite
        )]))
    );
    Ok(())
}

/// A flag that an agent wrote into `config.toml` is not in force (the provenance guard ignores
/// the list's allows): confirming that list on the page asks for the acknowledgement.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirming_a_file_with_an_unmasked_rule_needs_the_acknowledgement() -> TestResult {
    let h = untrusted(
        "\n[[rules]]\ninstance = \"jira-main\"\ntarget = \"jira_project:ABC\"\napplies = \"read\"\neffect = \"allow\"\nunmasked = true\n",
    )
    .await?;
    let listed: Vec<Rule> = h
        .core()
        .rules_admin()
        .view()
        .user
        .into_iter()
        .map(|r| r.rule)
        .collect();
    assert!(listed[0].unmasked);
    assert_eq!(
        h.core()
            .rules_admin()
            .set_user_rules(listed.clone(), Vec::new())
            .await,
        Err(RulesAdminError::UnmaskedUnacknowledged(vec![key(
            "ABC",
            Applies::Read
        )]))
    );
    let view = h
        .core()
        .rules_admin()
        .set_user_rules(listed.clone(), vec![key("ABC", Applies::Read)])
        .await?;
    assert!(!view.unconfirmed_allows);
    assert_eq!(h.engine().rules().user, listed);
    Ok(())
}

/// The deployment switch off: a newly-on flag is refused (whatever is acknowledged), a flag that
/// is already on may stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn switch_off_refuses_a_newly_on_flag_but_keeps_an_existing_one() -> TestResult {
    let h = Harness::builder()
        .jira("jira-main")
        .unmasked_rules(false)
        .extra_config(
            "\n[[rules]]\ninstance = \"jira-main\"\ntarget = \"jira_project:ABC\"\napplies = \"read\"\neffect = \"allow\"\nunmasked = true\n",
        )
        .start()
        .await?;
    let admin = h.core().rules_admin();
    assert!(!admin.view().unmasked_allowed);
    let existing = unmasked(rule("jira-main", "ABC", Applies::Read, Effect::Allow));
    let new = unmasked(rule("jira-main", "DEF", Applies::Read, Effect::Allow));
    assert_eq!(
        admin
            .set_user_rules(vec![existing.clone(), new], vec![key("DEF", Applies::Read)])
            .await,
        Err(RulesAdminError::UnmaskedDisabled)
    );
    assert_eq!(
        config_changed(&h).await?.len(),
        1,
        "only the harness's seed"
    );
    let masked = rule("jira-main", "XYZ", Applies::Read, Effect::Deny);
    let view = admin
        .set_user_rules(vec![existing.clone(), masked.clone()], Vec::new())
        .await?;
    assert!(!view.unmasked_allowed);
    assert_eq!(h.engine().rules().user, vec![existing, masked]);
    Ok(())
}

#[test]
fn unmasked_errors_serialize_with_their_kind_and_keys() -> Result<(), serde_json::Error> {
    let e = RulesAdminError::UnmaskedUnacknowledged(vec![key("ABC", Applies::Read)]);
    assert_eq!(
        serde_json::to_value(&e)?,
        json!({"kind": "unmasked_unacknowledged",
               "keys": [{"instance": "jira-main", "target": "jira_project:ABC", "applies": "read"}]})
    );
    assert_eq!(
        serde_json::to_value(RulesAdminError::UnmaskedDisabled)?,
        json!({"kind": "unmasked_disabled"})
    );
    assert_eq!(
        serde_json::to_value(RulesAdminError::Invalid(RuleError::UnmaskedNotAllowed(2)))?,
        json!({"kind": "invalid", "reason": "unmasked_not_allowed", "index": 2})
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn set_user_rules_refuses_unmasked_where_not_allowed() -> TestResult {
    let h = harness("").await?;
    let write = unmasked(rule("jira-main", "ABC", Applies::Write, Effect::Allow));
    assert_eq!(
        h.core()
            .rules_admin()
            .set_user_rules(vec![write], vec![key("ABC", Applies::Write)])
            .await,
        Err(RulesAdminError::Invalid(RuleError::UnmaskedNotAllowed(0)))
    );
    Ok(())
}

/// ADR 0008 (provenance): the flag is part of the rule the guard compares, so an edit of
/// `config.toml` that only sets `unmasked` turns every user allow off until the user confirms.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_edit_setting_unmasked_makes_the_allows_unconfirmed() -> TestResult {
    let mut h = harness(FILE_ALLOW_AND_DENY).await?;
    assert_eq!(h.engine().rules().user.len(), 2, "seeded as the app's list");
    let path = h.config_path();
    let text = std::fs::read_to_string(&path)?;
    let edited = text.replacen(
        "effect = \"allow\"\n",
        "effect = \"allow\"\nunmasked = true\n",
        1,
    );
    assert_ne!(edited, text);
    std::fs::write(&path, edited)?;
    h.restart().await?;
    assert_eq!(user_effects(&h), vec![Effect::Deny]);
    assert!(h.core().rules_admin().view().unconfirmed_allows);
    let changes = config_changed(&h).await?;
    let last = &changes[changes.len() - 1];
    assert_eq!(last["source"], json!("file"));
    assert_eq!(last["applied"], json!(false));
    assert_eq!(last["new"][0]["unmasked"], json!(true));
    // A reload while running does the same.
    h.core().reload_rules().await?;
    assert_eq!(user_effects(&h), vec![Effect::Deny]);
    Ok(())
}
