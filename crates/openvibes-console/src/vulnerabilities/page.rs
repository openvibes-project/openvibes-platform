//! `GET /v1/vulnerabilities/{key}/summary` and `/{key}/hosts`: a
//! vulnerability's page (step 5b rulings 2, 7, 9–12), one CVE or a CVE-less
//! advisory over its pairs in the viewer's `vulnerabilities.read` reach.
//! An advisory with one CVE answers as that CVE; one with several answers
//! 409 `advisory_has_several_cves`; a key out of reach answers 404.

use axum::{
    extract::{Path, Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::Utc;
use platform_store::{
    console_read::AgentScope,
    vuln_summary::{HostSegment, Lookup, PageScopes, reaches_any, vuln_hosts, vuln_summary},
};
use serde::Deserialize;
use utoipa::IntoParams;

use super::{
    list_page::invalid_query,
    page_types::{VulnActionsView, VulnerabilityHostsPage, VulnerabilitySummaryView},
};
use crate::{
    Permission,
    access::guard::{authenticated_capabilities, permission_denied, scope_of},
    alarms::list::{number, pick},
    host_pages::host_order,
    http::{
        AuthHttpState,
        failure::Handled,
        problem::{FieldError, ProblemDetails, problem_response},
    },
};

fn not_found() -> Response {
    problem_response(ProblemDetails::not_found(
        "vulnerability_not_found",
        "Vulnerability not found",
    ))
}

fn several(cves: Vec<String>) -> Response {
    let mut p = ProblemDetails::new(
        StatusCode::CONFLICT,
        "advisory_has_several_cves",
        "The advisory names several CVEs; open the list filtered by it",
    );
    p.field_errors = Some(
        cves.into_iter()
            .map(|cve| FieldError {
                field: "key".into(),
                code: "cve".into(),
                message: cve,
            })
            .collect(),
    );
    problem_response(p)
}

/// Whether `scope` is held and reaches one of `agents`.
async fn holds(
    client: &platform_store::Client,
    agents: &[String],
    scope: Option<AgentScope>,
) -> Result<bool, platform_store::StoreError> {
    match scope {
        Some(scope) => reaches_any(client, agents, &scope).await,
        None => Ok(false),
    }
}

/// A key the page can have: at most 256 characters, no control character.
fn valid_key(key: &str) -> bool {
    !key.is_empty() && key.chars().count() <= 256 && !key.chars().any(char::is_control)
}

/// A vulnerability's page above the Hosts table.
#[utoipa::path(get, path = "/api/v1/vulnerabilities/{key}/summary", tag = "vulnerabilities",
    params(("key" = String, Path, description = "A CVE id, or an advisory id")),
    responses((status = 200, description = "The page in the caller's reach", body = VulnerabilitySummaryView),
        (status = 401, description = "Authentication required", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Needs vulnerabilities.read", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "vulnerability_not_found: missing or outside reach", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "advisory_has_several_cves, listing them in field_errors (field `key`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "Read unavailable", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn vulnerability_summary_page(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> Handled {
    let (capabilities, _) = authenticated_capabilities(&state, &headers, false).await?;
    let Some(read) = scope_of(&capabilities, Permission::VulnerabilitiesRead) else {
        return Ok(permission_denied());
    };
    if !valid_key(&key) {
        return Ok(not_found());
    }
    let scope = |p| scope_of(&capabilities, p);
    let (alarms, cases) = (scope(Permission::AlarmsRead), scope(Permission::CasesRead));
    let scopes = PageScopes {
        read: &read,
        alarms: alarms.as_ref(),
        cases: cases.as_ref(),
    };
    let client = state.pool.get().await?;
    let s = match vuln_summary(&client, &key, &scopes, Utc::now().date_naive()).await? {
        Lookup::Found(s) => s,
        Lookup::Missing => return Ok(not_found()),
        Lookup::SeveralCves(cves) => return Ok(several(cves)),
    };
    let holds = |p| holds(&client, &s.agents, scope(p));
    let (triage, case_write, case_read, assistant, export) = (
        holds(Permission::VulnerabilitiesTriage).await?,
        holds(Permission::CasesWrite).await?,
        holds(Permission::CasesRead).await?,
        holds(Permission::AssistantUse).await?,
        holds(Permission::VulnerabilitiesExport).await?,
    );
    let can = VulnActionsView {
        triage,
        assign: triage,
        // As the bulk route's add to case: cases.write and cases.read.
        add_to_case: case_write && case_read,
        // Capabilities here are not filtered like /session's; the assistant may be off.
        ask: crate::assistant::shown(&state.assistant).await && assistant,
        export,
    };
    Ok(axum::Json(VulnerabilitySummaryView::new(s, can)).into_response())
}

/// Segment and page. Empty values count as absent.
#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
pub(crate) struct VulnHostsParams {
    /// all (default), open, mitigated or resolved.
    segment: Option<String>,
    /// host (default), state or date (first seen); ties by host.
    sort: Option<String>,
    /// asc (default) or desc.
    dir: Option<String>,
    /// Rows to skip, 0 to 100000.
    offset: Option<String>,
    /// Page size, 1 to 100 (default 50).
    limit: Option<String>,
}

/// A vulnerability's Hosts table: one row per host and covering advisory.
#[utoipa::path(get, path = "/api/v1/vulnerabilities/{key}/hosts", tag = "vulnerabilities",
    params(("key" = String, Path, description = "A CVE id, or an advisory id"), VulnHostsParams),
    responses((status = 200, description = "A page of the hosts in the caller's reach", body = VulnerabilityHostsPage),
        (status = 400, description = "invalid_query, naming the parameter", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Authentication required", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Needs vulnerabilities.read", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "vulnerability_not_found: missing or outside reach", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "advisory_has_several_cves, listing them in field_errors (field `key`)", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "Read unavailable", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn vulnerability_hosts_page(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    Path(key): Path<String>,
    query: Result<Query<VulnHostsParams>, QueryRejection>,
) -> Handled {
    let (capabilities, _) = authenticated_capabilities(&state, &headers, false).await?;
    let Some(read): Option<AgentScope> = scope_of(&capabilities, Permission::VulnerabilitiesRead)
    else {
        return Ok(permission_denied());
    };
    let Ok(Query(p)) = query else {
        return Ok(invalid_query("query"));
    };
    let present = |v: &Option<String>| v.clone().filter(|v| !v.is_empty());
    let (segment, offset, limit) = (present(&p.segment), present(&p.offset), present(&p.limit));
    let parsed = (|| {
        Ok((
            pick(segment.as_deref(), "segment", HostSegment::parse)?.unwrap_or(HostSegment::All),
            number(offset.as_deref(), 0, 100_000, "offset")?,
            number(limit.as_deref(), 50, 100, "limit")?,
        ))
    })();
    let parsed = parsed.and_then(|v| Ok((v, host_order(&p.sort, &p.dir, true)?)));
    let ((segment, offset, limit), order) = match parsed {
        Ok(v) => v,
        Err(field) => return Ok(invalid_query(field)),
    };
    if !valid_key(&key) {
        return Ok(not_found());
    }
    let client = state.pool.get().await?;
    Ok(
        match vuln_hosts(
            &client,
            &key,
            &read,
            segment,
            order,
            offset,
            limit,
            Utc::now().date_naive(),
        )
        .await?
        {
            Lookup::Found(page) => axum::Json(VulnerabilityHostsPage::from(page)).into_response(),
            Lookup::Missing => not_found(),
            Lookup::SeveralCves(cves) => several(cves),
        },
    )
}
