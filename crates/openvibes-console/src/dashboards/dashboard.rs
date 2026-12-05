//! Dashboards over `/api/v1`: list, create, read, update, delete and share.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use chrono::Utc;
use platform_store::dashboards::{self as store, Refusal, Visibility};

use super::responses::{bad_request, checked, invalid, refused, view, with_etag};
use crate::http::failure::Handled;
use crate::{
    DashboardPage, Permission, PermissionScope, ProblemDetails, SaveDashboardRequest,
    ShareDashboardRequest, access::guard::session_user, http::AuthHttpState,
    http::headers::parse_if_match_version, http::problem::problem_response,
};

#[utoipa::path(get, path = "/api/v1/dashboards", tag = "dashboards",
    responses((status = 200, description = "Own and shared dashboards", body = crate::DashboardPage), (status = 401, description = "Authentication required", body = ProblemDetails, content_type = "application/problem+json"), (status = 403, description = "Bearer tokens and missing permissions are refused", body = ProblemDetails, content_type = "application/problem+json"), (status = 503, description = "Unavailable", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn list_dashboards(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
) -> Handled {
    let user = session_user(&state, &headers, false).await?;
    let client = state.pool.get().await?;
    let items = store::list_visible(&client, &user.user_id).await?;
    Ok(Json(DashboardPage {
        items: items.into_iter().map(|d| view(d, &user.user_id)).collect(),
    })
    .into_response())
}

#[utoipa::path(post, path = "/api/v1/dashboards", tag = "dashboards", request_body = crate::SaveDashboardRequest,
    responses((status = 201, description = "Created", body = crate::DashboardView), (status = 400, description = "Invalid body", body = ProblemDetails, content_type = "application/problem+json"), (status = 422, description = "Invalid name or layout, or 100 dashboards already", body = ProblemDetails, content_type = "application/problem+json"), (status = 401, description = "Authentication required", body = ProblemDetails, content_type = "application/problem+json"), (status = 403, description = "Bearer tokens and missing permissions are refused", body = ProblemDetails, content_type = "application/problem+json"), (status = 503, description = "Unavailable", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn create_dashboard(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    payload: Result<Json<SaveDashboardRequest>, JsonRejection>,
) -> Handled {
    let user = session_user(&state, &headers, true).await?;
    let Ok(Json(request)) = payload else {
        return Ok(bad_request());
    };
    let name = match checked(&request) {
        Ok(name) => name,
        Err(errors) => return Ok(invalid(errors)),
    };
    let mut client = state.pool.get().await?;
    match store::create(
        &mut client,
        &user.user_id,
        &name,
        &request.layout,
        Utc::now(),
    )
    .await?
    {
        Ok(dashboard) => Ok(with_etag(
            StatusCode::CREATED,
            view(dashboard, &user.user_id),
        )),
        Err(refusal) => Ok(refused(refusal)),
    }
}

#[utoipa::path(get, path = "/api/v1/dashboards/{dashboard_id}", tag = "dashboards", params(("dashboard_id" = String, Path)),
    responses((status = 200, description = "The dashboard", body = crate::DashboardView), (status = 404, description = "Not found or not visible", body = ProblemDetails, content_type = "application/problem+json"), (status = 401, description = "Authentication required", body = ProblemDetails, content_type = "application/problem+json"), (status = 403, description = "Bearer tokens and missing permissions are refused", body = ProblemDetails, content_type = "application/problem+json"), (status = 503, description = "Unavailable", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn get_dashboard(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Handled {
    let user = session_user(&state, &headers, false).await?;
    let client = state.pool.get().await?;
    match store::get_visible(&client, &user.user_id, &id).await? {
        Some(dashboard) => Ok(with_etag(StatusCode::OK, view(dashboard, &user.user_id))),
        None => Ok(refused(Refusal::NotFound)),
    }
}

#[utoipa::path(put, path = "/api/v1/dashboards/{dashboard_id}", tag = "dashboards", params(("dashboard_id" = String, Path), ("If-Match" = String, Header, description = "Quoted version from ETag")), request_body = crate::SaveDashboardRequest,
    responses((status = 200, description = "Saved", body = crate::DashboardView), (status = 400, description = "Invalid body or If-Match", body = ProblemDetails, content_type = "application/problem+json"), (status = 404, description = "Not found or not visible", body = ProblemDetails, content_type = "application/problem+json"), (status = 412, description = "Stale version", body = ProblemDetails, content_type = "application/problem+json"), (status = 422, description = "Invalid name or layout", body = ProblemDetails, content_type = "application/problem+json"), (status = 428, description = "If-Match is required", body = ProblemDetails, content_type = "application/problem+json"), (status = 401, description = "Authentication required", body = ProblemDetails, content_type = "application/problem+json"), (status = 403, description = "Bearer tokens and missing permissions are refused", body = ProblemDetails, content_type = "application/problem+json"), (status = 503, description = "Unavailable", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn update_dashboard(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Result<Json<SaveDashboardRequest>, JsonRejection>,
) -> Handled {
    let user = session_user(&state, &headers, true).await?;
    let expected = match parse_if_match_version(&headers) {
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
                "If-Match must contain one quoted version",
            )));
        }
    };
    let Ok(Json(request)) = payload else {
        return Ok(bad_request());
    };
    let name = match checked(&request) {
        Ok(name) => name,
        Err(errors) => return Ok(invalid(errors)),
    };
    let mut client = state.pool.get().await?;
    match store::update(
        &mut client,
        &user.user_id,
        &id,
        &name,
        &request.layout,
        expected,
        Utc::now(),
    )
    .await?
    {
        Ok(dashboard) => Ok(with_etag(StatusCode::OK, view(dashboard, &user.user_id))),
        Err(refusal) => Ok(refused(refusal)),
    }
}

#[utoipa::path(delete, path = "/api/v1/dashboards/{dashboard_id}", tag = "dashboards", params(("dashboard_id" = String, Path)),
    responses((status = 204, description = "Deleted"), (status = 404, description = "Not found or not visible", body = ProblemDetails, content_type = "application/problem+json"), (status = 401, description = "Authentication required", body = ProblemDetails, content_type = "application/problem+json"), (status = 403, description = "Bearer tokens and missing permissions are refused", body = ProblemDetails, content_type = "application/problem+json"), (status = 503, description = "Unavailable", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn delete_dashboard(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Handled {
    let user = session_user(&state, &headers, true).await?;
    let mut client = state.pool.get().await?;
    match store::delete(&mut client, &user.user_id, &id).await? {
        Ok(()) => Ok(StatusCode::NO_CONTENT.into_response()),
        Err(refusal) => Ok(refused(refusal)),
    }
}

#[utoipa::path(put, path = "/api/v1/dashboards/{dashboard_id}/sharing", tag = "dashboards", params(("dashboard_id" = String, Path)), request_body = crate::ShareDashboardRequest,
    responses((status = 200, description = "Sharing changed", body = crate::DashboardView), (status = 404, description = "Not found or not visible", body = ProblemDetails, content_type = "application/problem+json"), (status = 422, description = "Unknown role, a role the caller does not hold, or no role", body = ProblemDetails, content_type = "application/problem+json"), (status = 401, description = "Authentication required", body = ProblemDetails, content_type = "application/problem+json"), (status = 403, description = "Bearer tokens and missing permissions are refused", body = ProblemDetails, content_type = "application/problem+json"), (status = 503, description = "Unavailable", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn share_dashboard(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Result<Json<ShareDashboardRequest>, JsonRejection>,
) -> Handled {
    let user = session_user(&state, &headers, true).await?;
    let Ok(Json(request)) = payload else {
        return Ok(bad_request());
    };
    let Some(visibility) = Visibility::parse(&request.visibility) else {
        return Ok(bad_request());
    };
    let holds = |permission| {
        user.capabilities
            .iter()
            .any(|c| c.permission == permission && c.scope == PermissionScope::Global)
    };
    // Making a dashboard private again is always the owner's right.
    let allowed = match visibility {
        Visibility::Private => true,
        Visibility::Roles => holds(Permission::DashboardsShare),
        Visibility::Everyone => holds(Permission::DashboardsPublish),
    };
    if !allowed {
        return Ok(problem_response(ProblemDetails::new(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "Access is not available",
        )));
    }
    let mut client = state.pool.get().await?;
    match store::set_sharing(
        &mut client,
        &user.user_id,
        &id,
        visibility,
        &request.role_ids,
        Utc::now(),
    )
    .await?
    {
        Ok(dashboard) => Ok(with_etag(StatusCode::OK, view(dashboard, &user.user_id))),
        Err(refusal) => Ok(refused(refusal)),
    }
}
