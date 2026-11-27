//! `admin rules list|add|remove` (M18): the same `crate::rules` functions as the admin routes.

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
