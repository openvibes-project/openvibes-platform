//! The audit retention policy: read and update.

use axum::{
    extract::{Json, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{SecondsFormat, Utc};

use crate::http::failure::Handled;
use crate::{
    access::guard::authenticated_permission,
    http::headers::parse_if_match_version,
    http::{
        AuthHttpState,
        problem::{ProblemDetails, problem_response},
    },
};

#[utoipa::path(
    get,
    path = "/api/v1/audit-retention",
    tag = "audit",
    responses(
        (status = 200, description = "Current audit retention policy", body = crate::AuditRetentionPolicy, headers(("ETag" = String, description = "Policy version"))),
        (status = 401, description = "Authentication required", body = crate::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission denied", body = crate::ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "Read unavailable", body = crate::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub(crate) async fn authenticated_audit_retention(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
) -> Handled {
    let (scope, user_id) =
        authenticated_permission(&state, &headers, crate::Permission::AuditRead, false).await?;
    if !matches!(scope, platform_store::console_read::AgentScope::Global) {
        return Ok(problem_response(ProblemDetails::new(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "Access is not available",
        )));
    }
    let client = state.pool.get().await?;
    let policy = platform_store::audit::retention_policy(&client).await?;
    platform_store::audit::record(
        &client,
        &user_id,
        "audit.accessed",
        Some("audit_retention"),
        "success",
    )
    .await?;
    Ok(retention_policy_response(policy))
}

#[utoipa::path(
    put,
    path = "/api/v1/audit-retention",
    tag = "audit",
    request_body = crate::UpdateAuditRetentionRequest,
    params(
        ("If-Match" = String, Header, description = "Quoted policy version from ETag"),
        ("Origin" = String, Header, description = "Must exactly match configured origin"),
        ("X-CSRF-Token" = String, Header, description = "Session synchronizer token")
    ),
    responses(
        (status = 200, description = "Updated retention policy", body = crate::AuditRetentionPolicy, headers(("ETag" = String, description = "New policy version"))),
        (status = 400, description = "Invalid retention value or request", body = crate::ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = crate::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Origin, CSRF, or permission check failed", body = crate::ProblemDetails, content_type = "application/problem+json"),
        (status = 412, description = "Policy version is stale", body = crate::ProblemDetails, content_type = "application/problem+json"),
        (status = 428, description = "If-Match is required", body = crate::ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "Update unavailable", body = crate::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub(crate) async fn update_authenticated_audit_retention(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    payload: Result<
        Json<crate::UpdateAuditRetentionRequest>,
        axum::extract::rejection::JsonRejection,
    >,
) -> Handled {
    let (scope, user_id) = authenticated_permission(
        &state,
        &headers,
        crate::Permission::AuditRetentionManage,
        true,
    )
    .await?;
    if !matches!(scope, platform_store::console_read::AgentScope::Global) {
        return Ok(problem_response(ProblemDetails::new(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "Access is not available",
        )));
    }
    let expected_version = match parse_if_match_version(&headers) {
        Ok(Some(version)) => version,
        Ok(None) => {
            return Ok(problem_response(ProblemDetails::new(
                StatusCode::PRECONDITION_REQUIRED,
                "precondition_required",
                "If-Match is required",
            )));
        }
        Err(()) => {
            return Ok(problem_response(ProblemDetails::new(
                StatusCode::BAD_REQUEST,
                "invalid_precondition",
                "If-Match must contain one quoted policy version",
            )));
        }
    };
    let Json(payload) = match payload {
        Ok(payload) => payload,
        Err(_) => {
            return Ok(problem_response(ProblemDetails::new(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Retention request is invalid",
            )));
        }
    };
    if !(1..=36_500).contains(&payload.retention_days) {
        return Ok(problem_response(ProblemDetails::new(
            StatusCode::BAD_REQUEST,
            "invalid_retention",
            "Retention must be between 1 and 36500 days",
        )));
    }
    let mut client = state.pool.get().await?;
    match platform_store::audit::update_retention_policy(
        &mut client,
        payload.retention_days as i32,
        expected_version,
        &user_id,
        Utc::now(),
    )
    .await?
    {
        Some(policy) => Ok(retention_policy_response(policy)),
        None => Ok(problem_response(ProblemDetails::new(
            StatusCode::PRECONDITION_FAILED,
            "stale_policy",
            "Audit retention policy changed; reload before saving",
        ))),
    }
}

fn retention_policy_response(policy: platform_store::audit::RetentionPolicy) -> Response {
    let etag = format!("\"{}\"", policy.version);
    let mut response = (
        StatusCode::OK,
        Json(crate::AuditRetentionPolicy {
            retention_days: policy.retention_days.try_into().unwrap_or_default(),
            version: policy.version.try_into().unwrap_or_default(),
            updated_at: policy.updated_at.to_rfc3339_opts(SecondsFormat::Secs, true),
            updated_by: policy.updated_by,
        }),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(value) = HeaderValue::from_str(&etag) {
        response.headers_mut().insert(header::ETAG, value);
    }
    response
}
