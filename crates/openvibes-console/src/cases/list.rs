use axum::{
    Json,
    extract::{Path, Query, State, rejection::JsonRejection, rejection::QueryRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::Utc;
use platform_store::console_cases::{
    self as store, AssigneeFilter, CaseChange, CaseFilters, NewCase, Refusal,
};

use super::permissions::{manager, may_assign, reader};
use super::request::{blank_is_absent, decode_cursor, encode_cursor, precondition, title};
use super::responses::{
    answer, bad_request, detail_answer, permission_denied, refused, removed_field,
};
use super::types::{CaseListParams, CasePage, CreateCaseRequest, UpdateCaseRequest};
use super::views::summary_view;
use crate::http::failure::Handled;
use crate::{ProblemDetails, http::AuthHttpState, http::problem::problem_response};

#[utoipa::path(get, path = "/api/v1/cases", tag = "cases", params(CaseListParams),
    responses((status = 200, description = "The cases the caller can see, newest change first", body = crate::cases::CasePage),
        (status = 400, description = "Invalid query or cursor", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Bearer tokens and missing permissions are refused", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "Unavailable", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn list_cases(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    query: Result<Query<CaseListParams>, QueryRejection>,
) -> Handled {
    let (scope, user_id) = reader(&state, &headers).await?;
    let Ok(Query(params)) = query else {
        return Ok(bad_request("invalid_query", "Case query is invalid"));
    };
    let limit = params.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Ok(bad_request("invalid_query", "limit must be 1 to 100"));
    }
    if params
        .status
        .as_deref()
        .is_some_and(|status| !matches!(status, "open" | "investigating" | "closed" | "all"))
    {
        return Ok(bad_request(
            "invalid_query",
            "status must be open, investigating, closed or all",
        ));
    }
    if params
        .severity
        .as_deref()
        .is_some_and(|severity| !matches!(severity, "critical" | "high" | "medium" | "low"))
    {
        return Ok(bad_request(
            "invalid_query",
            "severity must be critical, high, medium or low",
        ));
    }
    if params.q.as_deref().is_some_and(|q| q.chars().count() > 120) {
        return Ok(bad_request("invalid_query", "q is at most 120 characters"));
    }
    let assignee = match params.assignee.as_deref() {
        None => AssigneeFilter::Anyone,
        Some("none") => AssigneeFilter::Nobody,
        Some("me") => AssigneeFilter::User(user_id.clone()),
        Some(id) => AssigneeFilter::User(id.to_ascii_lowercase()),
    };
    let after = match params.cursor.as_deref().map(decode_cursor) {
        Some(None) => return Ok(bad_request("invalid_cursor", "cursor is invalid")),
        Some(cursor) => cursor,
        None => None,
    };
    let filters = CaseFilters {
        status: params.status,
        severity: params.severity,
        assignee,
        q: params.q,
    };
    let mut client = state.pool.get().await?;
    // Accepted risk that has run out, and resolved evidence that has come
    // back, reopen their case before anyone looks.
    store::reopen_due(&mut client, Utc::now()).await?;
    // One extra row says whether another page follows.
    let mut rows = store::list(
        &client,
        &scope,
        &user_id,
        &filters,
        after.as_ref(),
        i64::from(limit) + 1,
    )
    .await?;
    let more = rows.len() > usize::from(limit);
    rows.truncate(usize::from(limit));
    let next_cursor = more.then(|| rows.last().map(encode_cursor)).flatten();
    Ok(answer(
        StatusCode::OK,
        None,
        CasePage {
            items: rows.into_iter().map(summary_view).collect(),
            next_cursor,
        },
    ))
}

#[utoipa::path(post, path = "/api/v1/cases", tag = "cases", request_body = crate::cases::CreateCaseRequest,
    responses((status = 201, description = "Opened", body = crate::cases::CaseDetailView, headers(("ETag" = String, description = "Case version"))),
        (status = 400, description = "Invalid body", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "An item does not exist or is outside the caller's scope", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "An item is already in another open case", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Invalid field", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Bearer tokens and missing permissions are refused", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "Unavailable", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn create_case(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    payload: Result<Json<CreateCaseRequest>, JsonRejection>,
) -> Handled {
    let (scope, user_id) = manager(&state, &headers).await?;
    let Ok(Json(request)) = payload else {
        return Ok(bad_request(
            "invalid_request",
            "The request body is invalid",
        ));
    };
    let items: Vec<(&str, &str)> = request
        .items
        .iter()
        .map(|item| (item.kind.as_str(), item.reference.as_str()))
        .collect();
    let assignee = request.assignee_user_id.map(|id| id.to_ascii_lowercase());
    if assignee.is_some() {
        match may_assign(&state, &headers).await? {
            true => {}
            false => return Ok(permission_denied()),
        }
    }
    let new = NewCase {
        title: title(&request.title),
        severity: request.severity.as_deref(),
        assignee_user_id: assignee.as_deref(),
        items: &items,
    };
    let mut client = state.pool.get().await?;
    match store::create(&mut client, &scope, &user_id, &new, Utc::now()).await? {
        Ok(created) => Ok(detail_answer(StatusCode::CREATED, created)),
        Err(refusal) => Ok(refused(refusal)),
    }
}

#[utoipa::path(get, path = "/api/v1/cases/{case_id}", tag = "cases", params(("case_id" = String, Path)),
    responses((status = 200, description = "The case, its visible items and timeline", body = crate::cases::CaseDetailView, headers(("ETag" = String, description = "Case version"))),
        (status = 404, description = "Absent or not visible", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Bearer tokens and missing permissions are refused", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "Unavailable", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn get_case(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Handled {
    let (scope, user_id) = reader(&state, &headers).await?;
    let mut client = state.pool.get().await?;
    store::reopen_due(&mut client, Utc::now()).await?;
    match store::get(&client, &scope, &user_id, &id).await? {
        Some(detail) => Ok(detail_answer(StatusCode::OK, detail)),
        None => Ok(refused(Refusal::NotFound)),
    }
}

#[utoipa::path(put, path = "/api/v1/cases/{case_id}", tag = "cases", params(("case_id" = String, Path), ("If-Match" = String, Header, description = "Quoted version from ETag")),
    request_body = crate::cases::UpdateCaseRequest,
    responses((status = 200, description = "Saved", body = crate::cases::CaseDetailView, headers(("ETag" = String, description = "New case version"))),
        (status = 400, description = "Invalid body or If-Match", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Absent or not visible", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Items still need an outcome, an item is in another open case, or the case is closed", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 412, description = "Stale version", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Invalid field", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 428, description = "If-Match is required", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Bearer tokens and missing permissions are refused", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "Unavailable", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn update_case(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Result<Json<UpdateCaseRequest>, JsonRejection>,
) -> Handled {
    let (scope, user_id) = manager(&state, &headers).await?;
    let expected = match precondition(&headers) {
        Ok(version) => version,
        Err(problem) => return Ok(problem_response(problem)),
    };
    let Ok(Json(request)) = payload else {
        return Ok(bad_request(
            "invalid_request",
            "The request body is invalid",
        ));
    };
    // Step 5d: a close takes only a closing note; the items carry how it
    // ended, so the case-level resolution and date are refused.
    if request.resolution.is_some() {
        return Ok(removed_field("resolution"));
    }
    if request.accepted_until.is_some() {
        return Ok(removed_field("accepted_until"));
    }
    let assignee = request.assignee_user_id.map(|id| id.to_ascii_lowercase());
    let note = blank_is_absent(request.closing_note.as_deref());
    let change = CaseChange {
        expected_version: expected,
        title: title(&request.title),
        severity: &request.severity,
        status: &request.status,
        assignee_user_id: assignee.as_deref(),
        closing_note: note,
    };
    let mut client = state.pool.get().await?;
    // Changing the assignee needs `cases.assign`; the version check in
    // `update` keeps this comparison current.
    match may_assign(&state, &headers).await? {
        true => {}
        false => match store::get(&client, &scope, &user_id, &id).await? {
            Some(current)
                if current.summary.assignee.as_ref().map(|user| &user.user_id)
                    != assignee.as_ref() =>
            {
                return Ok(permission_denied());
            }
            _ => {}
        },
    }
    match store::update(&mut client, &scope, &user_id, &id, &change, Utc::now()).await? {
        Ok(saved) => Ok(detail_answer(StatusCode::OK, saved)),
        Err(refusal) => Ok(refused(refusal)),
    }
}
