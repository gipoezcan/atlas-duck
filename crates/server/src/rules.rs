//! Admin rules (M18): the admin layer of the allow/deny rules (`deny` and `always_ask` only). The
//! `admin_rules` table of the server store is the one list of every user; each user runtime gets
//! it as `[[admin_rules]]` in its generated `config.toml` (see `instances::config_toml`), read by
//! core's own parser.
//!
//! The same functions serve the web routes and the admin CLI. A change is recorded in the anchor
//! chain's operational log first (never in a user's chain, SM-2.5; a failed append refuses the
//! change and nothing is changed), then the store changes and every open runtime reloads
//! its rules at once; a runtime opened later gets them from `write_config`. Admins never see
//! which requests a rule decided and there are no per-rule counters.

use atlas_duck_core::config::instances::MAX_ALIAS_CHARS;
use atlas_duck_core::rules::{Applies, Effect, Layer, Rule, RuleRow, Target, rule_id, validate};
use serde::{Deserialize, Serialize};

use crate::errors::ApiError;
use crate::runtime::Registry;
use crate::store::{ServerStore, StoreError};

/// One rules edit at a time, admin and user alike: a reload reads the config the store's lists
/// were written to, and the rollback of a failed user edit must not undo a later edit.
pub static EDIT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// `POST /api/admin/rules` body (and the CLI's flags). The target stays text so that a target
/// core refuses is `rules/invalid` (`bad_target`), not a malformed request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    pub instance: String,
    pub target: String,
    pub applies: Applies,
    pub effect: Effect,
}

fn store_err(_: StoreError) -> ApiError {
    ApiError::STORE_UNAVAILABLE
}

/// The rule of a request: the target normalized by core's parser.
pub fn parse_spec(spec: RuleSpec) -> Result<Rule, ApiError> {
    Ok(Rule {
        instance: spec.instance,
        target: Target::parse(&spec.target)
            .map_err(|_| ApiError::RULES_INVALID.with_reason("bad_target"))?,
        applies: spec.applies,
        effect: spec.effect,
        unmasked: false,
    })
}

fn row(r: Rule, known: &[String]) -> RuleRow {
    RuleRow {
        id: rule_id(&r),
        instance_known: known.contains(&r.instance),
        rule: r,
    }
}

fn aliases(store: &dyn ServerStore) -> Result<Vec<String>, ApiError> {
    Ok(store
        .instance_list()
        .map_err(store_err)?
        .into_iter()
        .map(|i| i.alias)
        .collect())
}

/// The admin rules with their ids. Only the admin layer: never a user's rules (SM-2.5).
pub fn list(store: &dyn ServerStore) -> Result<Vec<RuleRow>, ApiError> {
    let known = aliases(store)?;
    Ok(store
        .admin_rules_list()
        .map_err(store_err)?
        .into_iter()
        .map(|r| row(r, &known))
        .collect())
}

/// Records an admin rules change in the anchor chain's operational log. Called BEFORE the change
/// is made (audit before effect): a failed append is answered `store/unavailable` and the caller
/// changes nothing.
fn operational(
    store: &dyn ServerStore,
    registry: &Registry,
    kind: &str,
    r: &Rule,
) -> Result<(), ApiError> {
    let body = serde_json::json!({
        "rule_id": rule_id(r),
        "instance": r.instance,
        "target": r.target.to_string(),
        "applies": r.applies.as_str(),
        "effect": r.effect.as_str(),
    });
    let now = registry.deps().clock.now();
    crate::anchor::append_operational(store, now, kind, &body)
        .map(drop)
        .map_err(|_| {
            tracing::error!(event = "anchor_append_failed", kind);
            ApiError::STORE_UNAVAILABLE
        })
}

/// Adds an admin rule: the effect must be `deny` or `always_ask`, the instance must exist
/// (`rules/invalid`, reasons `bad_effect`, `bad_instance`), a rule that exists is
/// `rules/duplicate`. Every open runtime applies it before this returns; when one could not
/// confirm it the rule stays stored and the answer is `rules/uncertain`.
pub async fn add(
    store: &dyn ServerStore,
    registry: &Registry,
    rule: Rule,
) -> Result<RuleRow, ApiError> {
    validate(std::slice::from_ref(&rule), Layer::Admin)
        .map_err(|e| ApiError::RULES_INVALID.with_reason(e.reason()))?;
    let known = aliases(store)?;
    if rule.instance.is_empty()
        || rule.instance.chars().count() > MAX_ALIAS_CHARS
        || !known.contains(&rule.instance)
    {
        return Err(ApiError::RULES_INVALID.with_reason("bad_instance"));
    }
    let _edit = EDIT.lock().await;
    // A rule that exists leaves no anchor row; the row of a new one is appended before it is
    // stored, and a failed append changes nothing.
    let id = rule_id(&rule);
    if store
        .admin_rules_list()
        .map_err(store_err)?
        .iter()
        .any(|r| rule_id(r) == id)
    {
        return Err(ApiError::RULES_DUPLICATE);
    }
    operational(store, registry, crate::anchor::KIND_RULE_ADDED, &rule)?;
    match store.admin_rule_put(&rule) {
        Ok(()) => {}
        Err(StoreError::Duplicate) => return Err(ApiError::RULES_DUPLICATE),
        Err(e) => return Err(store_err(e)),
    }
    // The stored rule is the intended state and is not rolled back: a running session that could
    // not confirm it gets it at its next open.
    if registry.rules_changed().await > 0 {
        return Err(ApiError::RULES_UNCERTAIN);
    }
    Ok(row(rule, &known))
}

/// Removes the admin rule with this id (`rules/not_found` when none has it); every open runtime
/// applies the change before this returns.
pub async fn remove(
    store: &dyn ServerStore,
    registry: &Registry,
    id: &str,
) -> Result<(), ApiError> {
    let _edit = EDIT.lock().await;
    let Some(rule) = store
        .admin_rules_list()
        .map_err(store_err)?
        .into_iter()
        .find(|r| rule_id(r) == id)
    else {
        return Err(ApiError::RULES_NOT_FOUND);
    };
    operational(store, registry, crate::anchor::KIND_RULE_REMOVED, &rule)?;
    if !store.admin_rule_delete(id).map_err(store_err)? {
        return Err(ApiError::RULES_NOT_FOUND);
    }
    if registry.rules_changed().await > 0 {
        return Err(ApiError::RULES_UNCERTAIN);
    }
    Ok(())
}

/// ADR 0008: one row of the unmasked-rules list as the admin and auditor routes and the admin CLI
/// answer it. No user id and nothing else about the user's rules or releases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnmaskedRuleView {
    pub username: String,
    pub display_name: Option<String>,
    pub instance: String,
    pub target: Target,
    pub applies: Applies,
    /// When the user turned the flag on, RFC 3339 UTC.
    pub since: String,
}

/// Every unmasked allow rule of the users who are not deactivated, ordered by username,
/// instance, target. The viewer records the listing before it is answered (`UNMASKED_RULES_LISTED`
/// and the anchor row `unmasked_rules_listed`); this only reads the server store, never a user's
/// chain.
pub fn unmasked_list(store: &dyn ServerStore) -> Result<Vec<UnmaskedRuleView>, ApiError> {
    Ok(store
        .unmasked_rules()
        .map_err(store_err)?
        .into_iter()
        .map(|r| UnmaskedRuleView {
            username: r.username,
            display_name: r.display_name,
            instance: r.instance,
            target: r.target,
            applies: r.applies,
            since: crate::clock::rfc3339(r.since),
        })
        .collect())
}
