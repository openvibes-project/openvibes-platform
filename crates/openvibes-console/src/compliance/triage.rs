//! A finding's triage: read and update.

use axum::{
    extract::{Json, Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::Utc;

use crate::http::failure::Handled;
use crate::{
    access::guard::{authenticated_agent_scope, authenticated_permission},
    http::headers::parse_if_match_zero_version,
    http::{
        AuthHttpState,
        problem::{ProblemDetails, problem_response},
    },
};

pub(super) fn triage_view(
    record: platform_store::console_triage::TriageRecord,
) -> crate::FindingTriageView {
    crate::FindingTriageView {
        state: record.state,
        rule_version: record.rule_version,
        assigned_to: record.assigned_to_username,
        note: record.note,
        accepted_until: record.accepted_until.map(|value| value.to_rfc3339()),
        version: record.version,
    }
}

pub(super) fn triage_response(record: platform_store::console_triage::TriageRecord) -> Response {
    let view = triage_view(record);
    let mut response = (StatusCode::OK, Json(view.clone())).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(value) = HeaderValue::from_str(&format!("\"{}\"", view.version)) {
        response.headers_mut().insert(header::ETAG, value);
    }
    response
}

#[utoipa::path(get, path = "/api/v1/compliance/latest/{agent_id}/{rule_set_id}/{rule_id}/triage", tag = "compliance", params(("agent_id" = String, Path), ("rule_set_id" = String, Path), ("rule_id" = String, Path)), responses((status = 200, description = "Current finding triage", body = crate::FindingTriageView, headers(("ETag" = String, description = "Triage version"))), (status = 404, description = "Compliance finding not found", body = crate::ProblemDetails), (status = 403, description = "Permission denied", body = crate::ProblemDetails)))]
pub(crate) async fn authenticated_finding_triage(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    Path((agent_id, rule_set_id, rule_id)): Path<(String, String, String)>,
) -> Handled {
    let scope =
        authenticated_agent_scope(&state, &headers, crate::Permission::ComplianceRead).await?;
    let client = state.pool.get().await?;
    let rule_set_id = if rule_set_id == "~unknown" {
        ""
    } else {
        &rule_set_id
    };
    match platform_store::console_read::latest_finding_in_scope(
        &client,
        &agent_id,
        rule_set_id,
        &rule_id,
        &scope,
    )
    .await?
    {
        Some(_) => {
            match platform_store::console_triage::get(&client, &agent_id, rule_set_id, &rule_id)
                .await?
            {
                Some(record) => Ok(triage_response(record)),
                None => Ok(problem_response(ProblemDetails::not_found(
                    "compliance_finding_not_found",
                    "Compliance finding not found",
                ))),
            }
        }
        None => Ok(problem_response(ProblemDetails::not_found(
            "compliance_finding_not_found",
            "Compliance finding not found",
        ))),
    }
}

#[utoipa::path(put, path = "/api/v1/compliance/latest/{agent_id}/{rule_set_id}/{rule_id}/triage", tag = "compliance", params(("agent_id" = String, Path), ("rule_set_id" = String, Path), ("rule_id" = String, Path), ("If-Match" = String, Header)), request_body = crate::UpdateFindingTriageRequest, responses((status = 200, description = "Updated finding triage", body = crate::FindingTriageView, headers(("ETag" = String, description = "New triage version"))), (status = 412, description = "Stale triage version", body = crate::ProblemDetails), (status = 428, description = "If-Match is required", body = crate::ProblemDetails)))]
pub(crate) async fn update_authenticated_finding_triage(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    Path((agent_id, rule_set_id, rule_id)): Path<(String, String, String)>,
    payload: Result<
        Json<crate::UpdateFindingTriageRequest>,
        axum::extract::rejection::JsonRejection,
    >,
) -> Handled {
    let (scope, user_id) =
        authenticated_permission(&state, &headers, crate::Permission::ComplianceTriage, true)
            .await?;
    let expected = match parse_if_match_zero_version(&headers) {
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
                "If-Match must contain one quoted triage version",
            )));
        }
    };
    let Json(payload) = match payload {
        Ok(payload) => payload,
        Err(_) => {
            return Ok(problem_response(ProblemDetails::new(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Triage request is invalid",
            )));
        }
    };
    let accepted_until = match payload
        .accepted_until
        .as_deref()
        .map(chrono::DateTime::parse_from_rfc3339)
        .transpose()
    {
        Ok(value) => value.map(|value| value.with_timezone(&Utc)),
        Err(_) => {
            return Ok(problem_response(ProblemDetails::new(
                StatusCode::BAD_REQUEST,
                "invalid_expiry",
                "accepted_until must be an RFC 3339 timestamp",
            )));
        }
    };
    let client = state.pool.get().await?;
    let actual_rule_set_id = if rule_set_id == "~unknown" {
        ""
    } else {
        &rule_set_id
    };
    match platform_store::console_read::latest_finding_in_scope(
        &client,
        &agent_id,
        actual_rule_set_id,
        &rule_id,
        &scope,
    )
    .await?
    {
        Some(_) => {}
        None => {
            return Ok(problem_response(ProblemDetails::not_found(
                "compliance_finding_not_found",
                "Compliance finding not found",
            )));
        }
    }
    let mut client = state.pool.get().await?;
    match platform_store::console_triage::update(
        &mut client,
        &agent_id,
        actual_rule_set_id,
        &rule_id,
        expected,
        &payload.state,
        payload.assigned_to.as_deref(),
        payload.note.as_deref(),
        accepted_until,
        &user_id,
        Utc::now(),
    )
    .await?
    {
        platform_store::console_triage::TriageUpdate::Updated(record) => {
            Ok(triage_response(record))
        }
        platform_store::console_triage::TriageUpdate::Stale(_record) => {
            Ok(problem_response(ProblemDetails::new(
                StatusCode::PRECONDITION_FAILED,
                "stale_triage",
                "Triage changed; reload before saving",
            )))
        }
        platform_store::console_triage::TriageUpdate::InvalidTransition(_) => {
            Ok(problem_response(ProblemDetails::new(
                StatusCode::CONFLICT,
                "invalid_transition",
                "Requested triage transition is not allowed",
            )))
        }
        platform_store::console_triage::TriageUpdate::InvalidFields => {
            Ok(problem_response(ProblemDetails::new(
                StatusCode::BAD_REQUEST,
                "invalid_triage",
                "Triage state, note, or expiry is invalid",
            )))
        }
        platform_store::console_triage::TriageUpdate::AssigneeUnavailable => {
            Ok(problem_response(ProblemDetails::new(
                StatusCode::BAD_REQUEST,
                "invalid_assignee",
                "Assignee must be an enabled analyst or admin",
            )))
        }
        platform_store::console_triage::TriageUpdate::NotFound => {
            Ok(problem_response(ProblemDetails::not_found(
                "compliance_finding_not_found",
                "Compliance finding not found",
            )))
        }
    }
}
