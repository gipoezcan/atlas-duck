//! `GET/PUT /api/me/rules` (M18 T14): the session user's allow/deny rules. Session + CSRF + Origin
//! through the `/api` guard, which also refuses any bearer under `/api/me/` (an agent never edits
//! the rules that bind it). `GET` answers core's `RulesView` (the admin layer read-only, then the
//! user's rules with their ids).
//!
//! `PUT {rules, acknowledged_unmasked?}` replaces the user's whole list. Order: validate (core's own
//! checks, nothing stored on a refusal), check the `unmasked` flags against the stored previous list
//! (ADR 0008: `rules/unmasked_unacknowledged` with `details.keys`, or `rules/invalid` reason
//! `unmasked_disabled`, nothing stored), store the list (`user_rules_replace`), then the user's runtime applies it
//! (`RulesAdmin::set_user_rules`: `CONFIG_CHANGED` in the user's chain, `config.toml`, the rule
//! set swap and `RULES_LOADED`). A runtime that refuses or fails before the change took effect
//! gets the previous list put back in the store, so the store and the runtime never disagree.
//! The one outcome that keeps the new list is core's `not_recorded` (in force, only the
//! `RULES_LOADED` record missing): answered as 503 `rules/not_recorded`, and the page reads the
//! rules again. A runtime opened later gets both layers from `write_config`.
//!
//! `GET /api/admin/unmasked-rules` and `GET /api/auditor/unmasked-rules` (ADR 0008) list every
//! user's unmasked allow rules from the server store, recorded before they are answered.

use atlas_duck_core::config::instances::MAX_ALIAS_CHARS;
use atlas_duck_core::rules::{
    Applies, Effect, Layer, MAX_USER_RULES, Rule, RuleKey, RuleRow, RulesAdminError, RulesView,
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
    /// ADR 0008: only a user allow rule that covers reads may set it (`rules/invalid`,
    /// `unmasked_not_allowed`).
    #[serde(default)]
    unmasked: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PutBody {
    rules: Vec<RuleBody>,
    /// ADR 0008: the rules whose `unmasked` flag the user acknowledged in this request.
    #[serde(default)]
    acknowledged_unmasked: Vec<RuleKey>,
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
                unmasked: r.unmasked,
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
        unmasked_allowed: in_force.unmasked_allowed,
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
    validate(rules, Layer::User).map_err(|e| ApiError::RULES_INVALID.with_reason(e.reason()))
}

/// `rules/unmasked_unacknowledged` with the rules that lack their acknowledgement.
fn unacknowledged(keys: &[RuleKey]) -> ApiError {
    ApiError::RULES_UNMASKED_UNACKNOWLEDGED.with_details(serde_json::json!({ "keys": keys }))
}

/// ADR 0008, before the store is written: a flag that is newly on (the stored previous list has no
/// unmasked rule with the same instance, target, applies and effect) is refused while the
/// deployment switch is off, and needs its key in `acknowledged`. Core checks the same against the
/// rules in force (`set_user_rules`), which can differ from the store after a restore or a file
/// edit.
fn check_unmasked(
    rules: &[Rule],
    previous: &[Rule],
    acknowledged: &[RuleKey],
    allowed: bool,
) -> Result<(), ApiError> {
    let newly: Vec<RuleKey> = rules
        .iter()
        .filter(|r| {
            r.unmasked
                && !previous.iter().any(|p| {
                    p.unmasked
                        && p.instance == r.instance
                        && p.target == r.target
                        && p.applies == r.applies
                        && p.effect == r.effect
                })
        })
        .map(Rule::key)
        .collect();
    if newly.is_empty() {
        return Ok(());
    }
    if !allowed {
        return Err(ApiError::RULES_INVALID.with_reason("unmasked_disabled"));
    }
    let missing: Vec<RuleKey> = newly
        .into_iter()
        .filter(|k| !acknowledged.contains(k))
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(unacknowledged(&missing))
    }
}

fn runtime_error(e: &RulesAdminError) -> ApiError {
    match e {
        RulesAdminError::Invalid(e) => ApiError::RULES_INVALID.with_reason(e.reason()),
        RulesAdminError::UnmaskedUnacknowledged(keys) => unacknowledged(keys),
        RulesAdminError::UnmaskedDisabled => {
            ApiError::RULES_INVALID.with_reason("unmasked_disabled")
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
    let acknowledged = body.acknowledged_unmasked;
    check(&rules)?;
    let ctx = user.ctx();
    let user_id = ctx.user_id().to_owned();
    let rt = st.registry.runtime(&ctx).await?;
    let allowed = rt.rules_admin().view().unmasked_allowed;
    // Store, apply and rollback run in a task of their own: a client that goes away (the handler
    // future is dropped) cannot stop them halfway.
    let task = tokio::spawn(async move {
        let _edit = EDIT.lock().await;
        let store_err = |_| ApiError::STORE_UNAVAILABLE;
        let previous = st.store.user_rules(&user_id).map_err(store_err)?;
        check_unmasked(&rules, &previous, &acknowledged, allowed)?;
        st.store
            .user_rules_replace(&user_id, &rules, st.clock.now())
            .map_err(store_err)?;
        match rt.rules_admin().set_user_rules(rules, acknowledged).await {
            Ok(view) => Ok(view),
            Err(RulesAdminError::NotRecorded(e)) => {
                tracing::warn!(event = "rules_not_recorded", error = %e);
                Err(ApiError::RULES_NOT_RECORDED)
            }
            Err(e) => {
                if st
                    .store
                    .user_rules_replace(&user_id, &previous, st.clock.now())
                    .is_err()
                {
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

/// ADR 0008: the list of every user's unmasked allow rules for a viewer with `role`. The listing
/// is recorded before it is answered, in the viewer's own chain (`UNMASKED_RULES_LISTED
/// {role, count}`, through the viewer's runtime) and in the anchor chain's operational log
/// (`unmasked_rules_listed {viewer_user_id, role}`); either failure is 503
/// `audit/read_not_recorded` and no data.
async fn unmasked_listing(
    st: &AppState,
    viewer: &SessionUser,
    role: &'static str,
) -> Result<Response, ApiError> {
    let rules = crate::rules::unmasked_list(st.store.as_ref())?;
    let rt = st
        .registry
        .runtime(&viewer.ctx())
        .await
        .map_err(|_| ApiError::AUDIT_READ_NOT_RECORDED)?;
    rt.append_server_record(
        atlas_duck_audit::EventType::UNMASKED_RULES_LISTED,
        crate::audit_kinds::unmasked_rules_listed(role, rules.len()),
    )
    .await
    .map_err(|_| ApiError::AUDIT_READ_NOT_RECORDED)?;
    st.anchor
        .operational(
            crate::anchor::KIND_UNMASKED_RULES_LISTED,
            &serde_json::json!({"viewer_user_id": viewer.0.user_id, "role": role}),
        )
        .map_err(|_| ApiError::AUDIT_READ_NOT_RECORDED)?;
    Ok(Json(serde_json::json!({ "rules": rules })).into_response())
}

/// `GET /api/admin/unmasked-rules` (role `admin`), recorded with role `admin` whatever other
/// roles the session holds.
pub async fn unmasked_admin(
    State(st): State<AppState>,
    user: SessionUser,
) -> Result<Response, ApiError> {
    user.require_role(crate::login::ROLE_ADMIN)?;
    unmasked_listing(&st, &user, "admin").await
}

/// `GET /api/auditor/unmasked-rules` (role `auditor`, checked by the `/api` guard too).
pub async fn unmasked_auditor(
    State(st): State<AppState>,
    user: SessionUser,
) -> Result<Response, ApiError> {
    user.require_role(crate::auditor::ROLE)?;
    unmasked_listing(&st, &user, "auditor").await
}
