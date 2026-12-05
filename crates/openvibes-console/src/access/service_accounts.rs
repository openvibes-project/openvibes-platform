//! Service accounts: list, create and disable (their roles: `people_roles`).

use axum::{
    extract::{Json, Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::Utc;
use platform_store::console_auth;

use crate::access::editor::{authenticated_editor, caller, role_fits, roles_fit};
use crate::access::people::{Roles, all_roles, held};
use crate::access::people_roles::account_in_share;
use crate::http::failure::Handled;
use crate::http::headers::no_store;
use crate::{
    access::guard::authenticated_permission,
    http::{
        AuthHttpState,
        problem::{ProblemDetails, problem_response},
    },
};

/// Lists service accounts without secret material.
#[utoipa::path(get,path="/api/v1/service-accounts",tag="service_accounts",responses((status=200,description="Service-account metadata",body=crate::ServiceAccountPage)))]
pub(crate) async fn authenticated_service_accounts(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
) -> Handled {
    use chrono::SecondsFormat;
    let (scope, actor) = authenticated_permission(
        &state,
        &headers,
        crate::Permission::ServiceAccountsRead,
        false,
    )
    .await?;
    if !matches!(scope, platform_store::console_read::AgentScope::Global) {
        return Ok(problem_response(ProblemDetails::new(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "Access is not available",
        )));
    }
    let client = state.pool.get().await?;
    let accounts = console_auth::list_service_accounts(&client).await?;
    // Only accounts whose roles all fit inside the caller's share (§4.4).
    let (editor, roles) = (
        authenticated_editor(&client, &headers, &actor).await?,
        all_roles(&client).await?,
    );
    let accounts: Vec<_> = accounts
        .into_iter()
        .filter(|account| roles_fit(&editor, &held(&account.role_ids, &roles)))
        .collect();
    platform_store::audit::record(
        &client,
        &actor,
        "service_accounts.viewed",
        Some("service_accounts"),
        "success",
    )
    .await?;
    Ok(no_store(
        Json(crate::ServiceAccountPage {
            items: accounts
                .into_iter()
                .map(|account| crate::ServiceAccountView {
                    service_account_id: account.service_account_id,
                    name: account.name,
                    enabled: account.enabled,
                    created_at: account
                        .created_at
                        .to_rfc3339_opts(SecondsFormat::Millis, true),
                    active_tokens: account.active_tokens,
                    roles: role_names(&account.role_ids, &roles),
                })
                .collect(),
        })
        .into_response(),
    ))
}

fn invalid_service_account() -> Response {
    problem_response(ProblemDetails::new(
        StatusCode::BAD_REQUEST,
        "invalid_service_account",
        "Provide a valid name and 1 to 64 roles",
    ))
}

/// `role_ids` with their names; an id without a role keeps the id.
fn role_names(role_ids: &[String], roles: &Roles) -> Vec<crate::RoleName> {
    role_ids
        .iter()
        .map(|id| crate::RoleName {
            role_id: id.clone(),
            name: roles
                .get(id)
                .map_or_else(|| id.clone(), |role| role.name.clone()),
        })
        .collect()
}

/// Creates a named service identity holding roles that all fit inside the
/// creator's own access.
#[utoipa::path(post,path="/api/v1/service-accounts",tag="service_accounts",request_body=crate::CreateServiceAccountRequest,responses((status=201,description="Service account created",body=crate::ServiceAccountView),(status=400,description="Invalid name or roles",body=ProblemDetails),(status=403,description="Needs service_accounts.manage, or a role outside your access",body=ProblemDetails),(status=409,description="Name already exists",body=ProblemDetails)))]
pub(crate) async fn create_authenticated_service_account(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    payload: Result<Json<crate::CreateServiceAccountRequest>, JsonRejection>,
) -> Handled {
    // Authentication, CSRF and permission first: nothing about the body is
    // answered to a caller who may not make the request.
    let editor = caller(&state, &headers, true).await?;
    if let Some(response) = editor.denied(crate::Permission::ServiceAccountsManage) {
        return Ok(response);
    }
    let Ok(Json(request)) = payload else {
        return Ok(invalid_service_account());
    };
    let name = request.name.trim();
    let mut role_ids = request.role_ids.clone();
    role_ids.sort();
    role_ids.dedup();
    if name.is_empty()
        || name.chars().count() > 128
        || name.chars().any(char::is_control)
        || role_ids.is_empty()
        || role_ids.len() > 64
    {
        return Ok(invalid_service_account());
    }
    let mut client = state.pool.get().await?;
    let roles = all_roles(&client).await?;
    for id in &role_ids {
        let Some(role) = roles.get(id) else {
            return Ok(problem_response(ProblemDetails::new(
                StatusCode::BAD_REQUEST,
                "unknown_role",
                "Choose an existing role",
            )));
        };
        if let Err(problem) = role_fits(&editor, role) {
            return Ok(problem_response(problem));
        }
    }
    let id = match console_auth::create_service_account(
        &mut client,
        name,
        &role_ids,
        &editor.actor,
        Utc::now(),
    )
    .await?
    {
        Some(id) => id,
        None => {
            return Ok(problem_response(ProblemDetails::new(
                StatusCode::CONFLICT,
                "service_account_conflict",
                "A service account with this name already exists",
            )));
        }
    };
    let mut response = Json(crate::ServiceAccountView {
        service_account_id: id,
        name: name.to_owned(),
        enabled: true,
        created_at: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        active_tokens: 0,
        roles: role_names(&role_ids, &roles),
    })
    .into_response();
    *response.status_mut() = StatusCode::CREATED;
    Ok(no_store(response))
}

/// Disables an account and revokes its issued tokens.
#[utoipa::path(post,path="/api/v1/service-accounts/{service_account_id}/disable",tag="service_accounts",params(("service_account_id"=String,Path)),responses((status=204,description="Service account disabled"),(status=404,description="Unknown or already disabled",body=ProblemDetails)))]
pub(crate) async fn disable_authenticated_service_account(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    Path(service_account_id): Path<String>,
) -> Handled {
    let (scope, actor) = authenticated_permission(
        &state,
        &headers,
        crate::Permission::ServiceAccountsManage,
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
    // An account outside the caller's share is answered as missing (§4.4).
    let service_account_id =
        account_in_share(&state, &headers, &actor, &service_account_id).await?;
    let mut client = state.pool.get().await?;
    match console_auth::disable_service_account(
        &mut client,
        &service_account_id,
        &actor,
        Utc::now(),
    )
    .await?
    {
        true => Ok(StatusCode::NO_CONTENT.into_response()),
        false => Ok(problem_response(ProblemDetails::new(
            StatusCode::NOT_FOUND,
            "service_account_not_found",
            "Service account not found or already disabled",
        ))),
    }
}
