//! Who wrote the user's allow rules (M18 final review F1).
//!
//! On the desktop the agent runs as the same OS user and can append `[[rules]] effect = "allow"`
//! to `config.toml`; without a check the next start would auto-approve what that rule covers.
//! An instance edit made in the file needs a native confirmation, a rule needs this guard:
//!
//! - Deny rules (user `deny`, admin `deny` / `always_ask`) are always honoured: they only restrict.
//! - The user's `allow` rules are honoured only when the file's user list equals the list of the
//!   most recent `CONFIG_CHANGED {source: "app", key: "rules", applied: true}` of the user's audit
//!   chain (`Core::set_user_rules`' record), compared as an ordered list of normalized rules (the
//!   same order, because the app writes the list it was given in that order). An app record that
//!   a `config_write_failed` corrective record voided does not count. With no such record (or one
//!   pruned by the retention), or a different list, every user allow is ignored (the denies stay),
//!   and `CONFIG_CHANGED {source: "file", key: "rules", old: <last app list or []>, new: <file
//!   list>, applied: false}` is recorded once: not again while the newest rules record already
//!   says the same.
//! - Saving the list on the rules page (`set_user_rules`, which the page's Confirm button calls
//!   with the file's current list) records the app change and so makes the list honoured.
//!
//! Only a file with a user allow is checked at all: with none there is nothing to ignore.

use atlas_duck_audit::{AuditCursor, AuditFilter, EventType, NewEvent, Store};
use serde_json::Value;

use super::{Effect, Rule, RuleSet};
use crate::audit_port::AuditPort;
use crate::config::rules::KEY_RULES;
use crate::payloads::{self, ConfigSource};
use crate::settings::REASON_CONFIG_WRITE_FAILED;

/// `CONFIG_CHANGED` rows read per page, and in total: older records are treated as pruned.
const PAGE: u32 = 100;
const MAX_ROWS: usize = 2_000;

/// The result of [`check`].
#[derive(Debug)]
pub(crate) struct Checked {
    /// The rule set to enforce: the file's, without the user allows when they are unconfirmed.
    pub set: RuleSet,
    /// `CONFIG_CHANGED {source: file, key: rules, applied: false}` to append, when the allows are
    /// ignored and no such record says so yet.
    pub record: Option<NewEvent>,
}

/// What the user's chain says about the rules.
#[derive(Default)]
struct History {
    /// The `new` list of the newest `source: file` record, if that is the newest rules record.
    last_file_new: Option<Value>,
    /// The list of the newest app record that was not voided.
    last_app: Option<Vec<Rule>>,
}

fn history(store: &Store, port: &dyn AuditPort) -> Option<History> {
    let filter = AuditFilter {
        event_types: vec![EventType::CONFIG_CHANGED],
        ..AuditFilter::default()
    };
    let mut cursor = AuditCursor::first(PAGE);
    let mut hist = History::default();
    let mut newest_seen = false;
    let mut voided: Vec<Value> = Vec::new();
    let mut examined = 0usize;
    loop {
        let page = store.query(&filter, cursor).ok()?;
        for header in &page.rows {
            examined += 1;
            let Ok(plain) = port.read_payload(header.seq) else {
                continue;
            };
            let Ok(p) = serde_json::from_slice::<Value>(&plain) else {
                continue;
            };
            if p.get("key").and_then(Value::as_str) != Some(KEY_RULES) {
                continue;
            }
            let source = p.get("source").and_then(Value::as_str);
            let applied = p.get("applied").and_then(Value::as_bool) == Some(true);
            let new = p.get("new").cloned().unwrap_or(Value::Null);
            if !newest_seen {
                newest_seen = true;
                if source == Some("file") {
                    hist.last_file_new = Some(new.clone());
                }
            }
            if source != Some("app") {
                continue;
            }
            if !applied {
                if p.get("reason").and_then(Value::as_str) == Some(REASON_CONFIG_WRITE_FAILED) {
                    voided.push(new);
                }
                continue;
            }
            if let Some(i) = voided.iter().position(|v| *v == new) {
                voided.remove(i);
                continue;
            }
            // The newest record that stands: a list that does not parse confirms nothing.
            hist.last_app = serde_json::from_value::<Vec<Rule>>(new).ok();
            return Some(hist);
        }
        match page.next {
            Some(next) if examined < MAX_ROWS => cursor = next,
            _ => return Some(hist),
        }
    }
}

/// `set` without the user's allow rules.
pub(crate) fn without_user_allows(mut set: RuleSet) -> RuleSet {
    set.user.retain(|r| r.effect != Effect::Allow);
    set
}

/// Applies the provenance rule to `file` (the rule set `config.toml` holds). Blocking: reads and
/// decrypts the user's `CONFIG_CHANGED` rows.
pub(crate) fn check(store: &Store, port: &dyn AuditPort, file: RuleSet) -> Checked {
    if !file.user.iter().any(|r| r.effect == Effect::Allow) {
        return Checked {
            set: file,
            record: None,
        };
    }
    // A chain that cannot be read confirms nothing (fail closed).
    let hist = history(store, port);
    let confirmed = hist
        .as_ref()
        .and_then(|h| h.last_app.as_ref())
        .is_some_and(|app| *app == file.user);
    if confirmed {
        return Checked {
            set: file,
            record: None,
        };
    }
    tracing::warn!(event = "rules_allow_unconfirmed");
    let new = serde_json::to_value(&file.user).unwrap_or(Value::Null);
    let already = hist
        .as_ref()
        .and_then(|h| h.last_file_new.as_ref())
        .is_some_and(|last| *last == new);
    let record = (!already).then(|| {
        let old = hist
            .and_then(|h| h.last_app)
            .map_or(Value::Array(Vec::new()), |a| {
                serde_json::to_value(a).unwrap_or(Value::Null)
            });
        payloads::config_changed(ConfigSource::File, KEY_RULES, &old, &new, false)
    });
    Checked {
        set: without_user_allows(file),
        record,
    }
}
