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
    Applies, Effect, Layer, MAX_USER_RULES, Rule, RuleError, RulesAdminError, RulesView, Target,
    validate,
};
use axum::Json;
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use super::AppState;
use super::auth_routes::body_bytes;
use super::extract::SessionUser;
use crate::errors::ApiError;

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

/// One edit at a time: the rollback of a failed apply must not undo a later edit.
static EDIT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub async fn get(State(st): State<AppState>, user: SessionUser) -> Result<Response, ApiError> {
    let rt = st.registry.runtime(&user.ctx()).await?;
    let view: RulesView = rt.rules_admin().view();
    Ok(Json(view).into_response())
}

/// The core's refusal of the input, before anything is stored.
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
    let _edit = EDIT.lock().await;
    let store_err = |_| ApiError::STORE_UNAVAILABLE;
    let previous = st.store.user_rules(&user_id).map_err(store_err)?;
    st.store
        .user_rules_replace(&user_id, &rules)
        .map_err(store_err)?;
    match rt.rules_admin().set_user_rules(rules).await {
        Ok(view) => Ok(Json(view).into_response()),
        Err(RulesAdminError::NotRecorded(e)) => {
            tracing::warn!(event = "rules_not_recorded", error = %e);
            Err(ApiError::RULES_NOT_RECORDED)
        }
        Err(e) => {
            if st.store.user_rules_replace(&user_id, &previous).is_err() {
                tracing::error!(event = "rules_rollback_failed", user_id = %user_id);
            }
            Err(runtime_error(&e))
        }
    }
}
