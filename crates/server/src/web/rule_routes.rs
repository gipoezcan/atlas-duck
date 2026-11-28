//! `GET/PUT /api/me/rules` (M18 T14): the session user's allow/deny rules. Session + CSRF + Origin
//! through the `/api` guard, which also refuses any bearer under `/api/me/` (an agent never edits
//! the rules that bind it). `GET` answers core's `RulesView` (the admin layer read-only, then the
//! user's rules with their ids).
//!
//! `PUT {rules}` replaces the user's whole list. Order: validate (core's own checks, nothing
//! stored on a refusal), store the list (`user_rules_replace`), then the user's runtime applies it
//! (`RulesAdmin::set_user_rules`: `CONFIG_CHANGED` in the user's chain, `config.toml`, the rule
//! set swap and `RULES_LOADED`). A runtime that refuses or fails before the change took effect
//! gets the previous list put back in the store, so the store and the runtime never disagree.
//! The one outcome that keeps the new list is core's `not_recorded` (in force, only the
//! `RULES_LOADED` record missing): answered as 503 `rules/not_recorded`, and the page reads the
//! rules again. A runtime opened later gets both layers from `write_config`.

use atlas_duck_core::config::instances::MAX_ALIAS_CHARS;
use atlas_duck_core::rules::{
    Applies, Effect, Layer, MAX_USER_RULES, Rule, RuleError, RuleRow, RulesAdminError, RulesView,
    Target, rule_id, validate,
};
use axum::Json;
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use super::AppState;
use super::auth_routes::body_bytes;
use super::extract::SessionUser;
use crate::errors::ApiError;
// One edit at a time, admin edits included: the rollback of a failed apply must not undo a later
// edit.
use crate::rules::EDIT;

/// A rule as sent: the target stays text so that a target core refuses is `rules/invalid`
/// (`bad_target`), not a malformed request.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleBody {
    instance: String,
    target: String,
    applies: Applies,
    effect: Effect,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PutBody {
    rules: Vec<RuleBody>,
}

fn parse_rules(rules: Vec<RuleBody>) -> Result<Vec<Rule>, ApiError> {
    rules
        .into_iter()
        .map(|r| {
            Ok(Rule {
                instance: r.instance,
                target: Target::parse(&r.target)
                    .map_err(|_| ApiError::RULES_INVALID.with_reason("bad_target"))?,
                applies: r.applies,
                effect: r.effect,
            })
        })
        .collect()
}

/// The rules as the store holds them: the truth the next runtime start applies (after a failed
/// apply the engine may still run the previous list; see `rules/uncertain`).
pub async fn get(State(st): State<AppState>, user: SessionUser) -> Result<Response, ApiError> {
    let store_err = |_| ApiError::STORE_UNAVAILABLE;
    let known: Vec<String> = st
        .store
        .instance_list()
        .map_err(store_err)?
        .into_iter()
        .map(|i| i.alias)
        .collect();
    let rows = |rules: Vec<Rule>| -> Vec<RuleRow> {
        rules
            .into_iter()
            .map(|r| RuleRow {
                id: rule_id(&r),
                instance_known: known.contains(&r.instance),
                rule: r,
            })
            .collect()
    };
    // What the user's runtime has in force says whether stored allow rules are off (written
    // outside the app, or the store was restored): the page then offers to confirm them.
    let runtime = st.registry.runtime(&user.ctx()).await?;
    let in_force = runtime.rules_admin().view();
    let view = RulesView {
        admin: rows(st.store.admin_rules_list().map_err(store_err)?),
        user: rows(
            st.store
                .user_rules(user.ctx().user_id())
                .map_err(store_err)?,
        ),
        unconfirmed_allows: in_force.unconfirmed_allows,
        unreadable: in_force.unreadable,
    };
    Ok(Json(view).into_response())
}

/// The core's refusal of the input, before anything is stored. It intentionally mirrors the
/// checks of core's `set_user_rules` (`validate` and the instance and count bounds) so that a
/// refusal happens before the store is written.
fn check(rules: &[Rule]) -> Result<(), ApiError> {
    if rules.len() > MAX_USER_RULES {
        return Err(ApiError::RULES_INVALID.with_reason("too_many"));
    }
    if rules
        .iter()
        .any(|r| r.instance.is_empty() || r.instance.chars().count() > MAX_ALIAS_CHARS)
    {
        return Err(ApiError::RULES_INVALID.with_reason("bad_instance"));
    }
    validate(rules, Layer::User).map_err(|e| {
        ApiError::RULES_INVALID.with_reason(match e {
            RuleError::BadTarget(_) => "bad_target",
            RuleError::BadEffect { .. } => "bad_effect",
            RuleError::Duplicate(_) => "duplicate",
        })
    })
}

fn runtime_error(e: &RulesAdminError) -> ApiError {
    match e {
        RulesAdminError::Invalid(RuleError::BadTarget(_)) => {
            ApiError::RULES_INVALID.with_reason("bad_target")
        }
        RulesAdminError::Invalid(RuleError::BadEffect { .. }) => {
            ApiError::RULES_INVALID.with_reason("bad_effect")
        }
        RulesAdminError::Invalid(RuleError::Duplicate(_)) => {
            ApiError::RULES_INVALID.with_reason("duplicate")
        }
        RulesAdminError::BadInstance(_) => ApiError::RULES_INVALID.with_reason("bad_instance"),
        RulesAdminError::TooMany => ApiError::RULES_INVALID.with_reason("too_many"),
        RulesAdminError::ReadOnly => ApiError::RULES_READ_ONLY,
        RulesAdminError::NotRecorded(_) => ApiError::RULES_NOT_RECORDED,
        // The runtime kept its previous rules: the page cannot know which list is in force.
        RulesAdminError::Unreadable => ApiError::RULES_UNCERTAIN,
        RulesAdminError::NoConfigFile
        | RulesAdminError::ShuttingDown
        | RulesAdminError::Audit(_)
        | RulesAdminError::Write => ApiError::STORE_UNAVAILABLE,
    }
}

pub async fn put(
    State(st): State<AppState>,
    user: SessionUser,
    req: Request,
) -> Result<Response, ApiError> {
    let bytes = body_bytes(req.into_body()).await?;
    let body: PutBody = serde_json::from_slice(&bytes).map_err(|_| ApiError::BAD_REQUEST)?;
    if body.rules.len() > MAX_USER_RULES {
        return Err(ApiError::RULES_INVALID.with_reason("too_many"));
    }
    let rules = parse_rules(body.rules)?;
    check(&rules)?;
    let ctx = user.ctx();
    let user_id = ctx.user_id().to_owned();
    let rt = st.registry.runtime(&ctx).await?;
    // Store, apply and rollback run in a task of their own: a client that goes away (the handler
    // future is dropped) cannot stop them halfway.
    let task = tokio::spawn(async move {
        let _edit = EDIT.lock().await;
        let store_err = |_| ApiError::STORE_UNAVAILABLE;
        let previous = st.store.user_rules(&user_id).map_err(store_err)?;
        st.store
            .user_rules_replace(&user_id, &rules)
            .map_err(store_err)?;
        match rt.rules_admin().set_user_rules(rules).await {
            Ok(view) => Ok(view),
            Err(RulesAdminError::NotRecorded(e)) => {
                tracing::warn!(event = "rules_not_recorded", error = %e);
                Err(ApiError::RULES_NOT_RECORDED)
            }
            Err(e) => {
                if st.store.user_rules_replace(&user_id, &previous).is_err() {
                    // The store keeps the new list and the next runtime start applies it.
                    tracing::error!(event = "rules_rollback_failed", user_id = %user_id);
                    return Err(ApiError::RULES_UNCERTAIN);
                }
                Err(runtime_error(&e))
            }
        }
    });
    match task.await {
        Ok(Ok(view)) => Ok(Json(view).into_response()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(ApiError::INTERNAL),
    }
}
