//! Your own two-step sign-in (the account menu's dialog) and an
//! administrator's reset of someone else's (People). Only people who sign
//! in with a password have one.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::Utc;
use platform_store::{console_people, console_two_step};
use serde::Serialize;
use utoipa::ToSchema;

use super::{AppSetup, CodeRequest, RecoveryCodes};
use crate::Permission;
use crate::access::editor::caller;
use crate::access::guard::session_user;
use crate::http::{
    AuthHttpState,
    failure::Handled,
    problem::{ProblemDetails, problem_response},
};

/// Where your two-step sign-in stands.
#[derive(Serialize, ToSchema)]
pub(crate) struct TwoStepView {
    /// You sign in with a password (single sign-on users have no second
    /// step here: the identity provider asks for it).
    pub password_user: bool,
    /// You must use it.
    pub required: bool,
    /// An authenticator app is set up.
    pub app: bool,
    /// Unused recovery codes.
    pub recovery_codes_left: i64,
}

fn problem(status: StatusCode, code: &'static str, title: &'static str) -> Response {
    problem_response(ProblemDetails::new(status, code, title))
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The caller and their record; refused for single sign-on users.
async fn me(
    state: &AuthHttpState,
    headers: &HeaderMap,
    csrf: bool,
) -> Result<(platform_store::Client, console_people::Person), Response> {
    let user = session_user(state, headers, csrf).await?;
    let failure = |_| problem(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "Try again");
    let client = state.pool.get().await.map_err(|_| failure(()))?;
    let person = console_people::person(&client, &user.user_id)
        .await
        .map_err(|_| failure(()))?
        .ok_or_else(|| failure(()))?;
    Ok((client, person))
}

fn sso_user() -> Response {
    problem(
        StatusCode::CONFLICT,
        "managed_by_sso",
        "You sign in with single sign-on: your identity provider asks for the second step",
    )
}

/// Your two-step sign-in.
#[utoipa::path(get, path = "/api/v1/session/two-step", operation_id = "two_step_view", tag = "authentication",
    responses((status = 200, description = "Where it stands", body = TwoStepView)))]
pub(crate) async fn view(State(state): State<AuthHttpState>, headers: HeaderMap) -> Handled {
    let (client, person) = me(&state, &headers, false).await?;
    let app = console_two_step::totp(&client, &person.user_id)
        .await?
        .is_some_and(|t| t.confirmed);
    Ok(no_store(
        Json(TwoStepView {
            password_user: person.auth_source == "password",
            required: super::required(&client, &person.user_id).await?,
            app,
            recovery_codes_left: console_two_step::recovery_codes_left(&client, &person.user_id)
                .await?,
        })
        .into_response(),
    ))
}

/// Starts setting up an authenticator app.
#[utoipa::path(post, path = "/api/v1/session/two-step/app", operation_id = "two_step_app_start", tag = "authentication",
    responses((status = 200, description = "The key and QR code", body = AppSetup),
        (status = 409, description = "app_exists or managed_by_sso", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn start(State(state): State<AuthHttpState>, headers: HeaderMap) -> Handled {
    let (client, person) = me(&state, &headers, true).await?;
    if person.auth_source != "password" {
        return Ok(sso_user());
    }
    match super::start_app(&client, &person.user_id, &person.username).await? {
        Some(setup) => Ok(no_store(Json(setup).into_response())),
        None => Ok(problem(
            StatusCode::CONFLICT,
            "app_exists",
            "An authenticator app is already set up; remove it first",
        )),
    }
}

/// Confirms the app with its code; answers the recovery codes, shown once.
#[utoipa::path(post, path = "/api/v1/session/two-step/app/confirm", operation_id = "two_step_app_confirm", tag = "authentication",
    request_body = CodeRequest,
    responses((status = 200, description = "Set up, with the recovery codes", body = RecoveryCodes),
        (status = 422, description = "wrong_code", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn confirm(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    payload: Result<Json<CodeRequest>, JsonRejection>,
) -> Handled {
    let (mut client, person) = me(&state, &headers, true).await?;
    let Ok(Json(request)) = payload else {
        return Ok(problem(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "The request body is invalid",
        ));
    };
    let id = person.user_id;
    match super::confirm_app(&mut client, &id, &request.code, &id).await? {
        Some(codes) => Ok(no_store(Json(codes).into_response())),
        None => Ok(problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "wrong_code",
            "That code did not work. Check the app's clock and try the next code.",
        )),
    }
}

/// Removes your app and recovery codes; refused while you must use it.
#[utoipa::path(delete, path = "/api/v1/session/two-step/app", operation_id = "two_step_app_remove", tag = "authentication",
    responses((status = 204, description = "Removed"),
        (status = 409, description = "two_step_required", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn remove(State(state): State<AuthHttpState>, headers: HeaderMap) -> Handled {
    let (mut client, person) = me(&state, &headers, true).await?;
    if super::required(&client, &person.user_id).await? {
        return Ok(problem(
            StatusCode::CONFLICT,
            "two_step_required",
            "Two-step sign-in is required for you, so the app stays",
        ));
    }
    let id = person.user_id;
    console_two_step::remove(&mut client, &id, &id, Utc::now()).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Replaces your recovery codes ("Make new codes").
#[utoipa::path(post, path = "/api/v1/session/two-step/recovery-codes", operation_id = "two_step_recovery_codes", tag = "authentication",
    responses((status = 200, description = "The new codes, shown once", body = RecoveryCodes),
        (status = 409, description = "no_app: set up an app first", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn new_codes(State(state): State<AuthHttpState>, headers: HeaderMap) -> Handled {
    let (mut client, person) = me(&state, &headers, true).await?;
    let Some((codes, hashes)) = super::recovery::new_codes() else {
        return Ok(problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "Try again",
        ));
    };
    let id = person.user_id;
    if console_two_step::replace_recovery_codes(&mut client, &id, &hashes, Utc::now()).await? {
        Ok(no_store(
            Json(RecoveryCodes {
                recovery_codes: codes,
            })
            .into_response(),
        ))
    } else {
        Ok(problem(
            StatusCode::CONFLICT,
            "no_app",
            "Set up an authenticator app first",
        ))
    }
}

/// Resets someone else's two-step sign-in (People): their app and recovery
/// codes go and their sessions end. Nobody resets their own.
#[utoipa::path(delete, path = "/api/v1/users/{user_id}/two-step", operation_id = "two_step_reset", tag = "access",
    params(("user_id" = String, Path)),
    responses((status = 204, description = "Reset; their sessions ended"),
        (status = 403, description = "Needs access.users; not your own", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "two_step_not_set_up or user_not_found", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn reset(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Handled {
    let editor = caller(&state, &headers, true).await?;
    if let Some(response) = editor.denied(Permission::AccessUsers) {
        return Ok(response);
    }
    let mut client = state.pool.get().await?;
    let (person, _) = crate::access::people::visible_person(&client, &editor, &user_id).await?;
    if person.user_id == editor.actor {
        return Ok(problem(
            StatusCode::FORBIDDEN,
            "own_two_step",
            "Use Two-step sign-in in your account menu for your own",
        ));
    }
    let id = person.user_id;
    if console_two_step::remove(&mut client, &id, &editor.actor, Utc::now()).await? {
        Ok(StatusCode::NO_CONTENT.into_response())
    } else {
        Ok(problem(
            StatusCode::NOT_FOUND,
            "two_step_not_set_up",
            "They have no two-step sign-in to reset",
        ))
    }
}
