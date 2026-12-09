//! `GET/POST /api/admin/instances`, `DELETE /api/admin/instances/{alias}`, `POST
//! /api/admin/instances/{alias}/default` (make it its product's default; 200 with the
//! `InstanceView`, PATs untouched) (SM-4.1, SM-2.5):
//! session (+ CSRF for changes, by the `/api` guard) and role `admin`. The answers are
//! `InstanceView`s only: no PAT, user or audit data.
//!
//! `GET/POST /api/admin/rules`, `DELETE /api/admin/rules/{id}` (M18): the admin rule layer
//! (`deny` and `always_ask`). The answers are the admin rules only, never a user's rules, the
//! requests a rule decided or a counter.

use axum::Json;
use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use super::AppState;
use super::auth_routes::body_bytes;
use super::extract::SessionUser;
use crate::errors::ApiError;
use crate::instances::{self, InstanceSpec};
use crate::login::ROLE_ADMIN;
use crate::rules::{self, RuleSpec};

pub async fn list(State(st): State<AppState>, user: SessionUser) -> Result<Response, ApiError> {
    user.require_role(ROLE_ADMIN)?;
    Ok(Json(instances::list(st.store.as_ref())?).into_response())
}

pub async fn add(
    State(st): State<AppState>,
    user: SessionUser,
    req: Request,
) -> Result<Response, ApiError> {
    user.require_role(ROLE_ADMIN)?;
    let bytes = body_bytes(req.into_body()).await?;
    let spec: InstanceSpec =
        serde_json::from_slice(&bytes).map_err(|_| ApiError::INSTANCE_INVALID)?;
    let view = instances::add(st.store.as_ref(), &st.registry, spec).await?;
    Ok((StatusCode::CREATED, Json(view)).into_response())
}

pub async fn remove(
    State(st): State<AppState>,
    user: SessionUser,
    Path(alias): Path<String>,
) -> Result<Response, ApiError> {
    user.require_role(ROLE_ADMIN)?;
    instances::remove(st.store.as_ref(), &st.registry, &alias).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

pub async fn set_default(
    State(st): State<AppState>,
    user: SessionUser,
    Path(alias): Path<String>,
) -> Result<Response, ApiError> {
    user.require_role(ROLE_ADMIN)?;
    let view = instances::set_default(st.store.as_ref(), &st.registry, &alias).await?;
    Ok(Json(view).into_response())
}

pub async fn rules_list(
    State(st): State<AppState>,
    user: SessionUser,
) -> Result<Response, ApiError> {
    user.require_role(ROLE_ADMIN)?;
    Ok(Json(rules::list(st.store.as_ref())?).into_response())
}

pub async fn rules_add(
    State(st): State<AppState>,
    user: SessionUser,
    req: Request,
) -> Result<Response, ApiError> {
    user.require_role(ROLE_ADMIN)?;
    let bytes = body_bytes(req.into_body()).await?;
    let spec: RuleSpec = serde_json::from_slice(&bytes).map_err(|_| ApiError::BAD_REQUEST)?;
    let rule = rules::parse_spec(spec)?;
    // Store, anchor row and reload run in a task of their own: a client that goes away cannot
    // stop them halfway.
    let task = tokio::spawn(async move { rules::add(st.store.as_ref(), &st.registry, rule).await });
    match task.await {
        Ok(row) => Ok((StatusCode::CREATED, Json(row?)).into_response()),
        Err(_) => Err(ApiError::INTERNAL),
    }
}

pub async fn rules_remove(
    State(st): State<AppState>,
    user: SessionUser,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    user.require_role(ROLE_ADMIN)?;
    let task =
        tokio::spawn(async move { rules::remove(st.store.as_ref(), &st.registry, &id).await });
    match task.await {
        Ok(done) => {
            done?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        Err(_) => Err(ApiError::INTERNAL),
    }
}
