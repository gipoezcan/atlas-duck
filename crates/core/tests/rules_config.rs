//! M18: the `[[rules]]` / `[[admin_rules]]` config accessors.

use atlas_duck_core::config::rules::{KEY_ADMIN_RULES, KEY_RULES, rule_set, write_user_rules};
use atlas_duck_core::config::{ConfigState, parse_config};
use atlas_duck_core::rules::{Applies, Effect, Rule, Target};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn cfg(body: &str) -> ConfigState {
    parse_config(format!("schema_version = 1\n{body}").as_bytes())
}

fn doc_of(state: &ConfigState) -> Result<toml_edit::DocumentMut, &'static str> {
    match state {
        ConfigState::Writable(c) => Ok(c.document().clone()),
        _ => Err("config not writable"),
    }
}

#[test]
fn rule_set_reads_rules_and_admin_rules_tables() -> TestResult {
    let state = cfg(r#"
[[rules]]
instance = "jira-main"
target = "jira_project:abc"
applies = "read_write"
effect = "allow"

[[admin_rules]]
instance = "wiki"
target = "confluence_space:DOC"
applies = "write"
effect = "always_ask"
"#);
    let set = rule_set(&state)?;
    assert_eq!(
        set.user,
        vec![Rule {
            instance: "jira-main".into(),
            target: Target::JiraProject("ABC".into()),
            applies: Applies::ReadWrite,
            effect: Effect::Allow,
            unmasked: false,
        }]
    );
    assert_eq!(
        set.admin,
        vec![Rule {
            instance: "wiki".into(),
            target: Target::ConfluenceSpace("DOC".into()),
            applies: Applies::Write,
            effect: Effect::AlwaysAsk,
            unmasked: false,
        }]
    );
    Ok(())
}

#[test]
fn absent_tables_give_empty_set() -> TestResult {
    assert!(rule_set(&cfg(""))?.is_empty());
    assert!(rule_set(&ConfigState::Absent)?.is_empty());
    Ok(())
}

#[test]
fn malformed_entry_names_table_and_index_not_value() {
    let state = cfg(r#"
[[rules]]
instance = "j"
target = "jira_project:ABC"
applies = "read"
effect = "allow"

[[rules]]
instance = "SECRET-INSTANCE"
target = "jira_project:SECRET KEY"
applies = "read"
effect = "allow"
"#);
    let Err(err) = rule_set(&state) else {
        panic!("malformed entry must be an error");
    };
    assert_eq!(err.table, KEY_RULES);
    assert_eq!(err.index, Some(1));
    let text = err.to_string();
    assert!(text.contains("rules[1]"), "{text}");
    assert!(!text.contains("SECRET"), "{text}");

    // An effect the layer does not allow is malformed as well.
    let admin_allow = cfg(r#"
[[admin_rules]]
instance = "j"
target = "jira_project:ABC"
applies = "read"
effect = "allow"
"#);
    let Err(err) = rule_set(&admin_allow) else {
        panic!("admin allow must be an error");
    };
    assert_eq!((err.table, err.index), (KEY_ADMIN_RULES, Some(0)));
}

#[test]
fn write_user_rules_round_trips_and_keeps_other_tables() -> TestResult {
    let state = cfg(r#"
[limits]
candidate_cache_mb = 64

[[rules]]
instance = "old"
target = "jira_project:OLD"
applies = "read"
effect = "deny"

[[admin_rules]]
instance = "j"
target = "jira_project:ADM"
applies = "write"
effect = "deny"
"#);
    let mut doc = doc_of(&state)?;
    let new = vec![
        Rule {
            instance: "j".into(),
            target: Target::JiraProject("ABC".into()),
            applies: Applies::ReadWrite,
            effect: Effect::Allow,
            unmasked: false,
        },
        Rule {
            instance: "w".into(),
            target: Target::ConfluenceSpace("~ME".into()),
            applies: Applies::Read,
            effect: Effect::Deny,
            unmasked: false,
        },
    ];
    write_user_rules(&mut doc, &new);
    let text = doc.to_string();
    let reread = parse_config(text.as_bytes());
    let set = rule_set(&reread)?;
    assert_eq!(set.user, new);
    assert_eq!(set.admin.len(), 1);
    assert!(text.contains("candidate_cache_mb = 64"), "{text}");

    write_user_rules(&mut doc, &[]);
    let set = rule_set(&parse_config(doc.to_string().as_bytes()))?;
    assert!(set.user.is_empty());
    assert_eq!(set.admin.len(), 1);
    Ok(())
}

/// ADR 0008: `unmasked = true` is read and written back; a rule without it is written without
/// the key.
#[test]
fn unmasked_round_trips_and_is_written_only_when_set() -> TestResult {
    let state = cfg(r#"
[[rules]]
instance = "j"
target = "jira_project:ABC"
applies = "read_write"
effect = "allow"
unmasked = true

[[rules]]
instance = "j"
target = "jira_project:XYZ"
applies = "read"
effect = "allow"
unmasked = false
"#);
    let set = rule_set(&state)?;
    assert!(set.user[0].unmasked);
    assert!(!set.user[1].unmasked);
    let mut doc = doc_of(&state)?;
    write_user_rules(&mut doc, &set.user);
    let text = doc.to_string();
    assert_eq!(text.matches("unmasked").count(), 1, "{text}");
    assert!(text.contains("unmasked = true"), "{text}");
    assert_eq!(rule_set(&parse_config(text.as_bytes()))?.user, set.user);
    Ok(())
}

/// A non-bool `unmasked`, or `unmasked = true` where it is not allowed (a deny, a write-only or
/// an admin rule), is malformed: the whole set fails closed.
#[test]
fn unmasked_where_not_allowed_or_not_a_bool_is_malformed() {
    for (table, applies, effect, value) in [
        ("rules", "read", "allow", "\"yes\""),
        ("rules", "read", "allow", "1"),
        ("rules", "write", "allow", "true"),
        ("rules", "read", "deny", "true"),
        ("admin_rules", "read", "deny", "true"),
        ("admin_rules", "read", "always_ask", "true"),
    ] {
        let state = cfg(&format!(
            "[[{table}]]\ninstance = \"j\"\ntarget = \"jira_project:ABC\"\napplies = \"{applies}\"\neffect = \"{effect}\"\nunmasked = {value}\n"
        ));
        let Err(err) = rule_set(&state) else {
            panic!("{table} {applies} {effect} unmasked = {value} must be malformed");
        };
        assert_eq!(err.index, Some(0));
    }
    // `unmasked = false` is accepted anywhere.
    let state = cfg(
        "[[admin_rules]]\ninstance = \"j\"\ntarget = \"jira_project:ABC\"\napplies = \"read\"\neffect = \"deny\"\nunmasked = false\n",
    );
    assert!(rule_set(&state).is_ok());
}
