//! The Settings window's rules section (M18): `rules_get {}` and `rules_set {rules,
//! acknowledged_unmasked?}`. Granted to `settings` only.
//!
//! Core decides, this layer maps. `rules_set` replaces the user's rules (the desktop has no admin
//! layer UI; admin rules from `config.toml` come back read-only in `rules_get`). Every rule
//! arrives in its wire form (`target` is `jira_project:KEY` / `confluence_space:KEY`, parsed and
//! upper-cased by core's `Target`); a list that does not parse or is too long is
//! `invalid_argument {rules}`.
//! Core validates the list, records `CONFIG_CHANGED {key: "rules"}`, writes `config.toml` and
//! reloads the engine's rule set. A failure after the file was written (`not_recorded`: the
//! `RULES_LOADED` record could not be appended) is an error the page shows, and the windows
//! re-read in every case, like after any settings call.
//!
//! ADR 0008: `acknowledged_unmasked` (default empty) lists the rules (`{instance, target,
//! applies}`) whose `unmasked` flag the user acknowledged in the warning dialog; core refuses a
//! newly-on flag without one (`unmasked_unacknowledged`, with the missing `keys`). A list that
//! does not parse is `invalid_argument {acknowledged_unmasked}`.

use atlas_duck_core::decision::wire::refuse;
use atlas_duck_core::rules::{MAX_USER_RULES, Rule, RuleKey, RulesAdmin, RulesView};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use tauri::{AppHandle, Runtime};

use super::dto::Args;
use super::settings::conclude_settings_apply;
use super::{CommandError, blocking, core, finish};

/// `rules_get {}` (read-only).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesGetArgs {}

/// At most [`MAX_USER_RULES`] rules in their wire form; a list past that, a value that is no list
/// and a rule that does not parse (an unknown key, a target that is no `jira_project:KEY` /
/// `confluence_space:KEY`, an effect that is not `allow`, `deny` or `always_ask`) are refused with
/// `field: "rules"` before core is asked. An empty list is valid: it removes every user rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleList(Vec<Rule>);

impl RuleList {
    pub fn into_vec(self) -> Vec<Rule> {
        self.0
    }
}

impl<'de> Deserialize<'de> for RuleList {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let bad = || refuse::<D::Error>("rules");
        let Value::Array(items) = Value::deserialize(d).map_err(|_| bad())? else {
            return Err(bad());
        };
        if items.len() > MAX_USER_RULES {
            return Err(bad());
        }
        items
            .into_iter()
            .map(|item| Rule::deserialize(item).map_err(|_| bad()))
            .collect::<Result<_, _>>()
            .map(RuleList)
    }
}

/// ADR 0008: the acknowledged rule keys, at most [`MAX_USER_RULES`]; a value that is no list, a
/// list past that or a key that does not parse is refused with `field: "acknowledged_unmasked"`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AckList(Vec<RuleKey>);

impl AckList {
    pub fn into_vec(self) -> Vec<RuleKey> {
        self.0
    }
}

impl<'de> Deserialize<'de> for AckList {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let bad = || refuse::<D::Error>("acknowledged_unmasked");
        let Value::Array(items) = Value::deserialize(d).map_err(|_| bad())? else {
            return Err(bad());
        };
        if items.len() > MAX_USER_RULES {
            return Err(bad());
        }
        items
            .into_iter()
            .map(|item| RuleKey::deserialize(item).map_err(|_| bad()))
            .collect::<Result<_, _>>()
            .map(AckList)
    }
}

/// `rules_set {rules, acknowledged_unmasked?}`: the whole list of the user's rules and the
/// acknowledgements of newly unmasked ones.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesSetArgs {
    pub rules: RuleList,
    /// Optional; absent (or null) is no acknowledgement. An `Option`, not `#[serde(default)]`:
    /// a default around a bounded newtype breaks the refused-field naming (`ci/check-commands`).
    pub acknowledged_unmasked: Option<AckList>,
}

/// `rules_set` over core's `RulesAdmin`: its errors pass through nested (`{"kind": "rules",
/// "error": {..}}`).
pub async fn rules_set_dto(
    admin: &dyn RulesAdmin,
    rules: Vec<Rule>,
    acknowledged_unmasked: Vec<RuleKey>,
) -> Result<RulesView, CommandError> {
    admin
        .set_user_rules(rules, acknowledged_unmasked)
        .await
        .map_err(CommandError::Rules)
}

/// `rules_get {}`: the rules as Settings shows them, user and (read-only) admin.
#[tauri::command]
pub async fn rules_get<R: Runtime>(
    app: AppHandle<R>,
    args: Args<RulesGetArgs>,
) -> Result<RulesView, CommandError> {
    let Args(RulesGetArgs {}) = args;
    let response = match core(&app) {
        // Reads `config.toml`: the blocking pool.
        Ok(core) => blocking(move || Ok(core.rules_admin().view())).await,
        Err(e) => Err(e),
    };
    finish(&app, response)
}

/// `rules_set {rules, acknowledged_unmasked?}`: replaces the user's rules; answers the view
/// after the change.
#[tauri::command]
pub async fn rules_set<R: Runtime>(
    app: AppHandle<R>,
    args: Args<RulesSetArgs>,
) -> Result<RulesView, CommandError> {
    let Args(RulesSetArgs {
        rules,
        acknowledged_unmasked,
    }) = args;
    let (rules, acknowledged) = (
        rules.into_vec(),
        acknowledged_unmasked
            .map(AckList::into_vec)
            .unwrap_or_default(),
    );
    let response = match core(&app) {
        Ok(core) => rules_set_dto(core.rules_admin(), rules, acknowledged).await,
        Err(e) => Err(e),
    };
    // The windows re-read whatever core answered: it can commit and then answer `not_recorded`.
    conclude_settings_apply(&app, response, false)
}
