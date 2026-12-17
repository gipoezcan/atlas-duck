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
//! the user instead of swallowing it. A reload that cannot read `config.toml` (another rules
//! table is malformed) keeps the previous set and is [`RulesAdminError::Unreadable`].
//!
//! The user's allow rules are honoured only when this `CONFIG_CHANGED {source: app}` record
//! exists for the same list (the provenance guard, `rules::provenance`): saving is also how a
//! list written outside the app is confirmed (the page's Confirm button saves the file's list).
//!
//! ADR 0008: a rule whose `unmasked` flag is newly on (no unmasked rule with the same instance,
//! target, applies and effect is in force) needs its [`RuleKey`] in `acknowledged_unmasked`, and
//! the deployment switch must allow unmasked rules; otherwise nothing is recorded or written.
//! "In force" rather than the file's list: a flag an agent wrote into `config.toml` is not in
//! force (the provenance guard ignores that list's allows), so confirming the file's list asks
//! for the acknowledgement too. The keys that acknowledged a newly-on flag are recorded in the
//! `CONFIG_CHANGED` record (`acknowledged_unmasked`, beside `new`).

use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use atlas_duck_audit::AuditError;
use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};
use serde_json::Value;

use super::{Effect, Layer, Rule, RuleError, RuleKey, RuleSet, rule_id, validate};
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
    /// The file lists user allow rules that are not in force: the app never recorded them (they
    /// were written outside it), so they stay off until the user confirms the list by saving it.
    pub unconfirmed_allows: bool,
    /// The rule tables of `config.toml` could not be read: the rules in force are not the file's
    /// (all requests ask at the start; a running core keeps its previous set).
    pub unreadable: bool,
    /// ADR 0008: the deployment allows unmasked allow rules (always on the desktop). While it is
    /// off an unmasked rule's reads are masked and no flag can be newly turned on.
    pub unmasked_allowed: bool,
}

/// Why [`Core::reload_rules`] did not swap in the file's rules.
#[derive(Debug)]
pub enum RulesReloadError {
    /// `config.toml` cannot be read; the previous set stays in force.
    Unreadable,
    /// A `[[rules]]` or `[[admin_rules]]` table is malformed; the previous set stays in force.
    Invalid,
    /// The set was swapped, but its records could not be appended (retried by the next reload).
    Audit(AuditError),
}

impl std::fmt::Display for RulesReloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable => f.write_str("config.toml cannot be read"),
            Self::Invalid => f.write_str("the rule tables of config.toml are malformed"),
            Self::Audit(e) => write!(f, "audit store: {e}"),
        }
    }
}

impl std::error::Error for RulesReloadError {}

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
    /// The list was saved and recorded, but `config.toml` has a part that cannot be read (another
    /// rules table is malformed), so the rules in force did not change.
    Unreadable,
    /// ADR 0008: these rules' `unmasked` flag is newly on without an acknowledgement in the same
    /// request: nothing was changed.
    UnmaskedUnacknowledged(Vec<RuleKey>),
    /// ADR 0008: a flag is newly on while the deployment does not allow unmasked rules: nothing
    /// was changed.
    UnmaskedDisabled,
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
            Self::Unreadable => "unreadable",
            Self::UnmaskedUnacknowledged(_) => "unmasked_unacknowledged",
            Self::UnmaskedDisabled => "unmasked_disabled",
        }
    }
}

impl std::fmt::Display for RulesAdminError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.kind())
    }
}

impl std::error::Error for RulesAdminError {}

/// `{kind, reason?, index?, keys?}`: `reason` (`bad_target`, `bad_effect`, `duplicate`,
/// `unmasked_not_allowed`) and `index` (the offending rule) for `invalid` / `bad_instance`;
/// `keys` (the unacknowledged rules, [`RuleKey`] wire form) for `unmasked_unacknowledged`; never
/// an `AuditError` message.
impl Serialize for RulesAdminError {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(None)?;
        m.serialize_entry("kind", self.kind())?;
        match self {
            Self::Invalid(e) => {
                m.serialize_entry("reason", e.reason())?;
                match e {
                    RuleError::Duplicate(i) | RuleError::UnmaskedNotAllowed(i) => {
                        m.serialize_entry("index", i)?;
                    }
                    RuleError::BadTarget(_) | RuleError::BadEffect { .. } => {}
                }
            }
            Self::BadInstance(i) => m.serialize_entry("index", i)?,
            Self::UnmaskedUnacknowledged(keys) => m.serialize_entry("keys", keys)?,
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
    /// `acknowledged_unmasked` names the rules whose `unmasked` flag the user acknowledged in
    /// this request (ADR 0008); a key that matches no newly-on flag is ignored. `Ok` carries the
    /// view after the change.
    async fn set_user_rules(
        &self,
        rules: Vec<Rule>,
        acknowledged_unmasked: Vec<RuleKey>,
    ) -> Result<RulesView, RulesAdminError>;
}

/// ADR 0008: the keys of the rules of `new` whose `unmasked` flag is newly on (`in_force` has no
/// unmasked rule with the same instance, target, applies and effect), in the order of `new`.
fn newly_unmasked(new: &[Rule], in_force: &[Rule]) -> Vec<RuleKey> {
    new.iter()
        .filter(|r| r.unmasked && !in_force.iter().any(|o| o.unmasked && o.same_rule(r)))
        .map(Rule::key)
        .collect()
}

/// The acknowledgement check of a change: the keys to record in `CONFIG_CHANGED`
/// (`acknowledged_unmasked`), or why the change is refused.
fn check_unmasked(
    new: &[Rule],
    in_force: &[Rule],
    acknowledged: &[RuleKey],
    allowed: bool,
) -> Result<Vec<RuleKey>, RulesAdminError> {
    let newly = newly_unmasked(new, in_force);
    if newly.is_empty() {
        return Ok(newly);
    }
    if !allowed {
        return Err(RulesAdminError::UnmaskedDisabled);
    }
    let missing: Vec<RuleKey> = newly
        .iter()
        .filter(|k| !acknowledged.contains(k))
        .cloned()
        .collect();
    if missing.is_empty() {
        Ok(newly)
    } else {
        Err(RulesAdminError::UnmaskedUnacknowledged(missing))
    }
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

/// The file's rule set and whether it could be read; the set in force when it cannot.
fn current_set(path: Option<&Path>, engine: &Engine) -> (RuleSet, bool) {
    let Some(path) = path else {
        return ((*engine.rules()).clone(), false);
    };
    let from_file = load_config(path).ok().and_then(|cfg| {
        if matches!(cfg, ConfigState::Unreadable { .. }) {
            return None;
        }
        rule_set(&cfg).ok()
    });
    match from_file {
        Some(set) => (set, false),
        None => ((*engine.rules()).clone(), true),
    }
}

/// The blocking half of a change: the records and the file write. `acknowledged` goes into the
/// `CONFIG_CHANGED` record (omitted when empty).
fn write_rules(
    engine: &Engine,
    path: &Path,
    new: &[Rule],
    acknowledged: &[RuleKey],
) -> Result<(), RulesAdminError> {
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
    let mut ev = payloads::config_changed(ConfigSource::App, KEY_RULES, &old_json, &new_json, true);
    if !acknowledged.is_empty()
        && let (Value::Object(o), Ok(keys)) = (&mut ev.payload, serde_json::to_value(acknowledged))
    {
        o.insert(payloads::KEY_ACKNOWLEDGED_UNMASKED.into(), keys);
    }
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
        let (set, unreadable) = current_set(self.rules_path.as_deref(), &self.engine);
        let in_force = self.engine.rules();
        let unconfirmed_allows = !unreadable
            && set
                .user
                .iter()
                .any(|r| r.effect == Effect::Allow && !in_force.user.contains(r));
        RulesView {
            admin: rows(&set.admin, &known),
            user: rows(&set.user, &known),
            unconfirmed_allows,
            unreadable,
            unmasked_allowed: self.engine.unmasked_rules(),
        }
    }

    async fn set_user_rules(
        &self,
        rules: Vec<Rule>,
        acknowledged_unmasked: Vec<RuleKey>,
    ) -> Result<RulesView, RulesAdminError> {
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
        let acknowledged = check_unmasked(
            &rules,
            &self.engine.rules().user,
            &acknowledged_unmasked,
            self.engine.unmasked_rules(),
        )?;
        let _job = self
            .settings
            .enter()
            .map_err(|_| RulesAdminError::ShuttingDown)?;
        let path = self
            .rules_path
            .clone()
            .ok_or(RulesAdminError::NoConfigFile)?;
        let engine: Arc<Engine> = self.engine.clone();
        tokio::task::spawn_blocking(move || write_rules(&engine, &path, &rules, &acknowledged))
            .await
            .unwrap_or(Err(RulesAdminError::Write))?;
        self.reload_rules().await.map_err(|e| match e {
            RulesReloadError::Audit(e) => RulesAdminError::NotRecorded(e),
            RulesReloadError::Unreadable | RulesReloadError::Invalid => RulesAdminError::Unreadable,
        })?;
        Ok(self.view())
    }
}
