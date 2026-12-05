//! The roles API (spec §4.1–4.4, §13): the permission catalogue, the
//! templates, and creating, editing and deleting roles. Every write is
//! checked against the editor's share (`editor::within_share`).

use std::collections::BTreeSet;

use axum::{
    extract::{
        Json, Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::Utc;
use platform_store::console_people;
use platform_store::console_roles::{self, Reach, RoleInput, RoleWrite};

use crate::Permission;
use crate::access::catalogue::{catalogue_json, def};
use crate::access::editor::{
    Editor, authenticated_editor, caller, role_fits, roles_fit, within_share,
};
use crate::access::guard::{authenticated_permission, session_user};
use crate::access::rbac::ADMIN_ROLE;
use crate::access::roles_types::{ReachInput, RoleView, SaveRole};
use crate::access::templates::templates_json;
use crate::http::failure::{Failure, Handled};
use crate::http::{
    AuthHttpState,
    problem::{FieldError, ProblemDetails, problem_response},
    validate::valid_uuid,
};

/// The permission catalogue: area, column, scope and needs of each.
#[utoipa::path(get, path = "/api/v1/permissions", tag = "access control",
    responses((status = 200, description = "The permission catalogue", body = [Object]),
        (status = 401, description = "Authentication required", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn permissions(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
) -> Response {
    static_json(&state, &headers, catalogue_json()).await
}

/// The role templates; picking one only fills the form.
#[utoipa::path(get, path = "/api/v1/role-templates", tag = "access control",
    responses((status = 200, description = "Role templates", body = [Object]),
        (status = 401, description = "Authentication required", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn role_templates(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
) -> Response {
    static_json(&state, &headers, templates_json()).await
}

async fn static_json(state: &AuthHttpState, headers: &HeaderMap, json: String) -> Response {
    if let Err(response) = session_user(state, headers, false).await {
        return response;
    }
    ([(header::CONTENT_TYPE, "application/json")], json).into_response()
}

/// `GET /roles?held=true`: only the caller's own roles.
#[derive(serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct RolesQuery {
    /// Only the roles the caller holds (any signed-in person may ask).
    #[serde(default)]
    held: bool,
}

/// Every role, Administrator first, then by name: for `access.read`, and
/// for `service_accounts.manage` (its role picker; then only the roles
/// inside the caller's share). With `held=true`, the
/// caller's own roles, for anyone signed in (dashboard sharing).
#[utoipa::path(get, path = "/api/v1/roles", tag = "access control", params(RolesQuery),
    responses((status = 200, description = "Roles", body = [RoleView]),
        (status = 401, description = "Authentication required", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Needs access.read or service_accounts.manage, unless held=true", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn list_roles(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    query: Result<Query<RolesQuery>, QueryRejection>,
) -> Handled {
    // A query that does not parse asks for the full list, which is checked.
    let held = query.is_ok_and(|Query(query)| query.held);
    // `mine`: list only the caller's roles; `share`: a caller let in by
    // service_accounts.manage alone sees only roles inside their share.
    let (mine, share) = if held {
        let user = session_user(&state, &headers, false).await?;
        (Some(user.user_id), None)
    } else {
        match authenticated_permission(&state, &headers, Permission::AccessRead, false).await {
            Ok(_) => (None, None),
            Err(response) if response.status() == StatusCode::FORBIDDEN => {
                let (_, actor) = authenticated_permission(
                    &state,
                    &headers,
                    Permission::ServiceAccountsManage,
                    false,
                )
                .await?;
                (None, Some(actor))
            }
            Err(response) => return Err(response.into()),
        }
    };
    let client = state.pool.get().await?;
    let held_ids = match &mine {
        Some(user_id) => Some(
            console_people::person(&client, user_id)
                .await?
                .map(|p| p.role_ids)
                .unwrap_or_default(),
        ),
        None => None,
    };
    let editor = match &share {
        Some(actor) => Some(authenticated_editor(&client, &headers, actor).await?),
        None => None,
    };
    let roles = console_roles::list_roles(&client).await?;
    Ok(Json(
        roles
            .into_iter()
            .filter(|role| {
                held_ids
                    .as_ref()
                    .is_none_or(|ids| ids.contains(&role.role_id))
            })
            .filter(|role| editor.as_ref().is_none_or(|e| roles_fit(e, &[role])))
            .map(RoleView::from)
            .collect::<Vec<_>>(),
    )
    .into_response())
}

/// One role.
#[utoipa::path(get, path = "/api/v1/roles/{role_id}", tag = "access control",
    params(("role_id" = String, Path)),
    responses((status = 200, description = "The role", body = RoleView),
        (status = 404, description = "No such role", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Needs access.read", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn get_role(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    Path(role_id): Path<String>,
) -> Handled {
    if let Err(response) =
        authenticated_permission(&state, &headers, Permission::AccessRead, false).await
    {
        return Ok(response);
    }
    let client = state.pool.get().await?;
    match console_roles::role(&client, &role_id).await? {
        Some(role) => Ok(Json(RoleView::from(role)).into_response()),
        None => Ok(role_not_found()),
    }
}

/// Creates a role that fits inside the editor's own access.
#[utoipa::path(post, path = "/api/v1/roles", tag = "access control", request_body = SaveRole,
    responses((status = 201, description = "Created", body = RoleView),
        (status = 400, description = "Invalid name, description or reach", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Needs access.roles, or outside the editor's access", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "role_name_taken", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "missing_needs or unknown_group", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn create_role(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    payload: Result<Json<SaveRole>, JsonRejection>,
) -> Handled {
    let editor = editor(&state, &headers).await?;
    let Ok(Json(request)) = payload else {
        return Ok(problem_response(invalid(
            "body",
            "The request body is invalid",
        )));
    };
    let role = match Checked::new(&request) {
        Ok(role) => role,
        Err(problem) => return Ok(problem_response(problem)),
    };
    if let Err(response) = within_share(&editor.capabilities, &role.ids, &role.reach) {
        return Ok(problem_response(response));
    }
    let mut client = state.pool.get().await?;
    let written =
        console_roles::create_role(&mut client, &role.input(), &editor.actor, Utc::now()).await;
    answer(StatusCode::CREATED, written)
}

/// Replaces a role's contents when `version` is still current; the
/// result must fit inside the editor's own access.
#[utoipa::path(patch, path = "/api/v1/roles/{role_id}", tag = "access control",
    params(("role_id" = String, Path)), request_body = SaveRole,
    responses((status = 200, description = "Saved", body = RoleView),
        (status = 400, description = "Invalid fields or no version", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "protected_role, or outside the editor's access", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such role", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "stale_role or role_name_taken", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "missing_needs or unknown_group", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn update_role(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    Path(role_id): Path<String>,
    payload: Result<Json<SaveRole>, JsonRejection>,
) -> Handled {
    let editor = editor(&state, &headers).await?;
    if role_id == ADMIN_ROLE {
        return Ok(protected_role());
    }
    let Ok(Json(request)) = payload else {
        return Ok(problem_response(invalid(
            "body",
            "The request body is invalid",
        )));
    };
    let Some(version) = request.version else {
        return Ok(problem_response(invalid(
            "version",
            "Send the version you read",
        )));
    };
    let role = match Checked::new(&request) {
        Ok(role) => role,
        Err(problem) => return Ok(problem_response(problem)),
    };
    let mut client = state.pool.get().await?;
    // The stored role must fit too, at the version the caller read: a
    // stale version is refused before the share check, and the store's
    // locked version check closes the race between this read and the write.
    stored_role_fits(&client, &editor, &role_id, Some(version)).await?;
    if let Err(response) = within_share(&editor.capabilities, &role.ids, &role.reach) {
        return Ok(problem_response(response));
    }
    let written = console_roles::update_role(
        &mut client,
        &role_id,
        version,
        &role.input(),
        &editor.actor,
        Utc::now(),
    )
    .await;
    answer(StatusCode::OK, written)
}

/// Deletes a role nobody holds, when it fits inside the editor's access.
#[utoipa::path(delete, path = "/api/v1/roles/{role_id}", tag = "access control",
    params(("role_id" = String, Path)),
    responses((status = 204, description = "Deleted"),
        (status = 403, description = "protected_role, or outside the editor's access", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "No such role", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "role_in_use, with holders", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn delete_role(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    Path(role_id): Path<String>,
) -> Handled {
    let editor = editor(&state, &headers).await?;
    if role_id == ADMIN_ROLE {
        return Ok(protected_role());
    }
    let mut client = state.pool.get().await?;
    // ponytail: checked outside the delete's transaction (a delete carries
    // no version); a concurrent widening edit in between is still deleted,
    // and the role has no holders anyway.
    stored_role_fits(&client, &editor, &role_id, None).await?;
    match console_roles::delete_role(&mut client, &role_id, &editor.actor, Utc::now()).await {
        Ok(RoleWrite::Saved(_)) => Ok(StatusCode::NO_CONTENT.into_response()),
        written => answer(StatusCode::NO_CONTENT, written),
    }
}

/// Edit and delete both need the role as stored to fit inside the
/// editor's share (§4.4), at `version` when one is given (else 409
/// `stale_role`).
async fn stored_role_fits(
    client: &platform_store::Client,
    editor: &Editor,
    role_id: &str,
    version: Option<i32>,
) -> Result<(), Failure> {
    let stored = match console_roles::role(client, role_id).await? {
        Some(role) => role,
        None => return Err(Failure::from(role_not_found())),
    };
    if version.is_some_and(|version| version != stored.version) {
        return Err(Failure::from(conflict(
            "stale_role",
            "The role changed since you read it",
        )));
    }
    role_fits(editor, &stored).map_err(|problem| problem_response(problem).into())
}

/// The caller, holding `access.roles` (CSRF checked).
async fn editor(state: &AuthHttpState, headers: &HeaderMap) -> Result<Editor, Response> {
    let editor = caller(state, headers, true).await?;
    if let Some(response) = editor.denied(Permission::AccessRoles) {
        return Err(response);
    }
    Ok(editor)
}

/// A `SaveRole` that passed validation, ready for the store.
struct Checked {
    name: String,
    description: String,
    ids: Vec<Permission>,
    permissions: Vec<String>,
    reach: Reach,
}

impl Checked {
    fn new(request: &SaveRole) -> Result<Self, ProblemDetails> {
        let name = request.name.trim();
        if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
            return Err(invalid(
                "name",
                "Use 1 to 64 characters, without control characters",
            ));
        }
        if request.description.chars().count() > 500 {
            return Err(invalid("description", "Use at most 500 characters"));
        }
        let set: BTreeSet<Permission> = request.permissions.iter().copied().collect();
        for &p in &set {
            if let Some(&need) = def(p).needs.iter().find(|n| !set.contains(n)) {
                let mut problem = ProblemDetails::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "missing_needs",
                    "A permission is missing what it needs",
                );
                problem.extra.permission = Some(p.id().to_owned());
                problem.extra.needs = Some(need.id().to_owned());
                return Err(problem);
            }
        }
        let reach = match &request.reach {
            ReachInput::None => Reach::None,
            ReachInput::All => Reach::All,
            ReachInput::Groups { asset_group_ids } => {
                let ids: BTreeSet<String> = asset_group_ids
                    .iter()
                    .map(|id| id.to_ascii_lowercase())
                    .collect();
                if ids.is_empty() || ids.len() > 64 || ids.len() != asset_group_ids.len() {
                    return Err(invalid(
                        "reach.asset_group_ids",
                        "Choose 1 to 64 host groups, each once",
                    ));
                }
                if !ids.iter().all(|id| valid_uuid(id)) {
                    return Err(unknown_group());
                }
                Reach::Groups(ids.into_iter().collect())
            }
        };
        Ok(Self {
            name: name.to_owned(),
            description: request.description.clone(),
            permissions: set.iter().map(|p| p.id().to_owned()).collect(),
            ids: set.into_iter().collect(),
            reach,
        })
    }

    fn input(&self) -> RoleInput<'_> {
        RoleInput {
            name: &self.name,
            description: &self.description,
            permissions: &self.permissions,
            reach: &self.reach,
        }
    }
}

fn answer(status: StatusCode, written: Result<RoleWrite, platform_store::StoreError>) -> Handled {
    match written? {
        RoleWrite::Saved(role) => Ok((status, Json(RoleView::from(role))).into_response()),
        RoleWrite::NameTaken => Ok(conflict("role_name_taken", "Another role has this name")),
        RoleWrite::Stale => Ok(conflict("stale_role", "The role changed since you read it")),
        RoleWrite::NotFound => Ok(role_not_found()),
        RoleWrite::Protected => Ok(protected_role()),
        RoleWrite::InUse(holders) => {
            let mut problem = ProblemDetails::new(
                StatusCode::CONFLICT,
                "role_in_use",
                "Take the role away from everyone who holds it first",
            );
            problem.extra.holders = Some(holders);
            Ok(problem_response(problem))
        }
        // Permissions are typed, so an unknown reference is a group (or
        // one deleted during the write).
        RoleWrite::UnknownReference => Ok(problem_response(unknown_group())),
    }
}

fn invalid(field: &str, message: &str) -> ProblemDetails {
    let mut problem = ProblemDetails::new(
        StatusCode::BAD_REQUEST,
        "invalid_role",
        "The role is invalid",
    );
    problem.field_errors = Some(vec![FieldError {
        field: field.to_owned(),
        code: "invalid".to_owned(),
        message: message.to_owned(),
    }]);
    problem
}

fn unknown_group() -> ProblemDetails {
    ProblemDetails::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "unknown_group",
        "A host group does not exist",
    )
}

fn conflict(code: &'static str, title: &'static str) -> Response {
    problem_response(ProblemDetails::new(StatusCode::CONFLICT, code, title))
}

fn role_not_found() -> Response {
    problem_response(ProblemDetails::not_found("role_not_found", "No such role"))
}

fn protected_role() -> Response {
    problem_response(ProblemDetails::new(
        StatusCode::FORBIDDEN,
        "protected_role",
        "Administrator cannot be changed or deleted",
    ))
}
