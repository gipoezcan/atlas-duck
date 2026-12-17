//! `admin rules list|add|remove|unmasked` (M18, ADR 0008): the same `crate::rules` functions as the admin routes.

use serde_json::Value;

use super::{AdminCtx, RuleArgs};
use crate::rules;

pub fn list(ctx: &AdminCtx) -> Result<Value, &'static str> {
    let rows = rules::list(ctx.store.as_ref()).map_err(|e| e.code)?;
    serde_json::to_value(rows).map_err(|_| "admin/internal")
}

pub async fn add(ctx: &AdminCtx, a: RuleArgs) -> Result<Value, &'static str> {
    let rule = rules::parse_spec(a).map_err(|e| e.code)?;
    let row = rules::add(ctx.store.as_ref(), &ctx.registry, rule)
        .await
        .map_err(|e| e.code)?;
    serde_json::to_value(row).map_err(|_| "admin/internal")
}

pub async fn remove(ctx: &AdminCtx, id: &str) -> Result<Value, &'static str> {
    rules::remove(ctx.store.as_ref(), &ctx.registry, id)
        .await
        .map_err(|e| e.code)?;
    Ok(serde_json::json!({"removed": id}))
}

/// `rules unmasked` (ADR 0008): the same rows as the admin and auditor routes. The socket has no
/// user identity, so the listing is recorded in the anchor chain only (kind
/// `unmasked_rules_listed`, `{viewer: "cli", role: "admin"}`), before the rows are answered; a
/// failed append answers `audit/read_not_recorded` and no data.
pub fn unmasked(ctx: &AdminCtx) -> Result<Value, &'static str> {
    let rows = rules::unmasked_list(ctx.store.as_ref()).map_err(|e| e.code)?;
    let now = ctx.registry.deps().clock.now();
    crate::anchor::append_operational(
        ctx.store.as_ref(),
        now,
        crate::anchor::KIND_UNMASKED_RULES_LISTED,
        &serde_json::json!({"viewer": "cli", "role": "admin"}),
    )
    .map_err(|_| crate::errors::ApiError::AUDIT_READ_NOT_RECORDED.code)?;
    Ok(serde_json::json!({ "rules": rows }))
}
