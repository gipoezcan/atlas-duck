//! `RulesAdmin`: the desktop's view of the user's rules and their one write path.
//!
//! The desktop has no admin layer UI: [`RulesView::admin`] lists the `[[admin_rules]]` tables
//! read-only (normally empty), [`RulesAdmin::set_user_rules`] replaces `[[rules]]`.
//!
//! Order of a change (audit before effect, like the Settings window's file-backed changes): the
//! input is validated, then `CONFIG_CHANGED {source: app, key: "rules", old, new, applied: true}`
//! commits, then `config.toml` is written (a failed write appends the corrective `applied: false`
//! record, `reason: "config_write_failed"`), then `Core::reload_rules` swaps the engine's set and
//! appends `RULES_LOADED`. The swap happens before that append (fail safe), so a failed append is
//! reported as [`RulesAdminError::NotRecorded`]: the new rules are in force, only their
//! `RULES_LOADED` record is missing (the next reload or start retries it). Callers show that to
//! the user instead of swallowing it.

use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use atlas_duck_audit::AuditError;
use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};
use serde_json::Value;

use super::{Layer, Rule, RuleError, RuleSet, rule_id, validate};
use crate::config::instances::MAX_ALIAS_CHARS;
use crate::config::rules::{KEY_RULES, rule_set, write_user_rules};
use crate::config::{ConfigState, ConfigWriteError, load_config, update_config};
use crate::core::Core;
use crate::engine::Engine;
use crate::payloads::{self, ConfigSource};
use crate::settings::REASON_CONFIG_WRITE_FAILED;

/// The most user rules one `set_user_rules` takes (keeps the `CONFIG_CHANGED` record small).
pub const MAX_USER_RULES: usize = 200;

/// One rule as the page lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleRow {
    /// [`rule_id`]: the id history rows and records name the rule by.
    pub id: String,
    pub rule: Rule,
    /// The rule's instance alias is in the instance table (a rule for an instance that was
    /// removed or is not added yet stays listed and can be removed).
    pub instance_known: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RulesView {
    pub admin: Vec<RuleRow>,
    pub user: Vec<RuleRow>,
}

/// Why `set_user_rules` did not (completely) succeed. No text: kinds and indices only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RulesAdminError {
    /// Refused by [`validate`] for `Layer::User` (an effect the layer forbids, a duplicate).
    Invalid(RuleError),
    /// The rule at this index names an empty or over-long instance alias.
    BadInstance(usize),
    /// More than [`MAX_USER_RULES`] rules.
    TooMany,
    /// `config.toml` is newer than this binary or cannot be read: nothing was changed.
    ReadOnly,
    /// The core runs without a `config.toml` path.
    NoConfigFile,
    /// The shutdown began: nothing was changed.
    ShuttingDown,
    /// `CONFIG_CHANGED` could not be appended: nothing was changed.
    Audit(AuditError),
    /// `config.toml` could not be written after `CONFIG_CHANGED` committed; the corrective
    /// record was appended (best effort). The previous rules stay in force.
    Write,
    /// The change applied (file written, rules swapped) but the `RULES_LOADED` record could not
    /// be appended; it is retried by the next reload.
    NotRecorded(AuditError),
}

impl RulesAdminError {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Invalid(_) => "invalid",
            Self::BadInstance(_) => "bad_instance",
            Self::TooMany => "too_many",
            Self::ReadOnly => "read_only",
            Self::NoConfigFile => "no_config_file",
            Self::ShuttingDown => "shutting_down",
            Self::Audit(_) => "audit",
            Self::Write => "write_failed",
            Self::NotRecorded(_) => "not_recorded",
        }
    }
}

impl std::fmt::Display for RulesAdminError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.kind())
    }
}

impl std::error::Error for RulesAdminError {}

/// `{kind, reason?, index?}`: `reason` (`bad_target`, `bad_effect`, `duplicate`) and `index`
/// (the offending rule) for `invalid` / `bad_instance`; never an `AuditError` message.
impl Serialize for RulesAdminError {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(None)?;
        m.serialize_entry("kind", self.kind())?;
        match self {
            Self::Invalid(RuleError::BadTarget(_)) => m.serialize_entry("reason", "bad_target")?,
            Self::Invalid(RuleError::BadEffect { .. }) => {
                m.serialize_entry("reason", "bad_effect")?;
            }
            Self::Invalid(RuleError::Duplicate(i)) => {
                m.serialize_entry("reason", "duplicate")?;
                m.serialize_entry("index", i)?;
            }
            Self::BadInstance(i) => m.serialize_entry("index", i)?,
            _ => {}
        }
        m.end()
    }
}

/// The desktop's rules page. `set_user_rules` is async because the rule set swap and its
/// `RULES_LOADED` record are (`Core::reload_rules`); `view` is a short synchronous read.
#[async_trait]
pub trait RulesAdmin: Send + Sync {
    fn view(&self) -> RulesView;

    /// Replaces the user's rules with `rules` (target keys are normalized by their parser).
    /// `Ok` carries the view after the change.
    async fn set_user_rules(&self, rules: Vec<Rule>) -> Result<RulesView, RulesAdminError>;
}

fn rows(rules: &[Rule], known: &[String]) -> Vec<RuleRow> {
    rules
        .iter()
        .map(|r| RuleRow {
            id: rule_id(r),
            instance_known: known.contains(&r.instance),
            rule: r.clone(),
        })
        .collect()
}

fn rules_json(rules: &[Rule]) -> Value {
    serde_json::to_value(rules).unwrap_or_else(|_| Value::Array(Vec::new()))
}

/// The file's rule set; the set in force when the file's tables cannot be read.
fn current_set(path: Option<&Path>, engine: &Engine) -> RuleSet {
    let from_file = path
        .and_then(|p| load_config(p).ok())
        .and_then(|cfg| rule_set(&cfg).ok());
    from_file.unwrap_or_else(|| (*engine.rules()).clone())
}

/// The blocking half of a change: the records and the file write.
fn write_rules(engine: &Engine, path: &Path, new: &[Rule]) -> Result<(), RulesAdminError> {
    let cfg = load_config(path).map_err(|_| RulesAdminError::Write)?;
    if matches!(
        cfg,
        ConfigState::ReadOnly { .. } | ConfigState::Unreadable { .. }
    ) {
        return Err(RulesAdminError::ReadOnly);
    }
    let old = rule_set(&cfg).map_or_else(|_| engine.rules().user.clone(), |s| s.user);
    let (old_json, new_json) = (rules_json(&old), rules_json(new));
    let port = engine.port();
    let ev = payloads::config_changed(ConfigSource::App, KEY_RULES, &old_json, &new_json, true);
    port.append(ev).map_err(RulesAdminError::Audit)?;
    let written = update_config(path, |doc| {
        write_user_rules(doc, new);
        Ok::<(), ()>(())
    });
    match written {
        Ok(Ok(())) => Ok(()),
        failed => {
            let mut undo =
                payloads::config_changed(ConfigSource::App, KEY_RULES, &old_json, &new_json, false);
            if let Value::Object(o) = &mut undo.payload {
                o.insert("reason".into(), REASON_CONFIG_WRITE_FAILED.into());
            }
            if port.append(undo).is_err() {
                tracing::warn!("a failed config.toml write could not be recorded");
            }
            Err(match failed {
                Err(ConfigWriteError::ReadOnly | ConfigWriteError::Unreadable) => {
                    RulesAdminError::ReadOnly
                }
                _ => RulesAdminError::Write,
            })
        }
    }
}

#[async_trait]
impl RulesAdmin for Core {
    fn view(&self) -> RulesView {
        let known: Vec<String> = self
            .engine
            .instances()
            .list()
            .iter()
            .map(|i| i.alias.clone())
            .collect();
        let set = current_set(self.rules_path.as_deref(), &self.engine);
        RulesView {
            admin: rows(&set.admin, &known),
            user: rows(&set.user, &known),
        }
    }

    async fn set_user_rules(&self, rules: Vec<Rule>) -> Result<RulesView, RulesAdminError> {
        if rules.len() > MAX_USER_RULES {
            return Err(RulesAdminError::TooMany);
        }
        if let Some(i) = rules
            .iter()
            .position(|r| r.instance.is_empty() || r.instance.chars().count() > MAX_ALIAS_CHARS)
        {
            return Err(RulesAdminError::BadInstance(i));
        }
        validate(&rules, Layer::User).map_err(RulesAdminError::Invalid)?;
        let _job = self
            .settings
            .enter()
            .map_err(|_| RulesAdminError::ShuttingDown)?;
        let path = self
            .rules_path
            .clone()
            .ok_or(RulesAdminError::NoConfigFile)?;
        let engine: Arc<Engine> = self.engine.clone();
        tokio::task::spawn_blocking(move || write_rules(&engine, &path, &rules))
            .await
            .unwrap_or(Err(RulesAdminError::Write))?;
        self.reload_rules()
            .await
            .map_err(RulesAdminError::NotRecorded)?;
        Ok(self.view())
    }
}
