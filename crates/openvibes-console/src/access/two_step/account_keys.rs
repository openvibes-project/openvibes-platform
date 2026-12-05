//! Your own security keys and passkeys (the account menu's Two-step
//! sign-in): add one (name it, then follow the browser), remove one.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::Utc;
use platform_store::console_security_keys;
use webauthn_rs::prelude::Webauthn;

use super::RecoveryCodes;
use super::account::{last_method, me, no_store, problem, sso_user};
use super::keys::{self, Added, NewKeyRequest};
use crate::http::{AuthHttpState, failure::Handled, problem::ProblemDetails};

/// WebAuthn here and keys allowed, or why not.
async fn usable(
    state: &AuthHttpState,
    client: &platform_store::Client,
) -> Result<Webauthn, Response> {
    let Some(webauthn) = keys::webauthn(state) else {
        return Err(problem(
            StatusCode::CONFLICT,
            "keys_need_a_name",
            "Security keys need the console to be reached by its name, not an IP address",
        ));
    };
    let stored = platform_store::console_settings::values(client)
        .await
        .map_err(|_| problem(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "Try again"))?;
    if !super::allowed(&stored, true).key {
        return Err(problem(
            StatusCode::CONFLICT,
            "keys_not_allowed",
            "Security keys are not allowed here; ask an administrator",
        ));
    }
    Ok(webauthn)
}

/// Starts adding a key: the options for `navigator.credentials.create()`.
#[utoipa::path(post, path = "/api/v1/session/two-step/keys/start", operation_id = "two_step_key_start", tag = "authentication",
    responses((status = 200, description = "WebAuthn creation options (`publicKey`)", body = Object),
        (status = 409, description = "keys_need_a_name, keys_not_allowed or managed_by_sso", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn start(State(state): State<AuthHttpState>, headers: HeaderMap) -> Handled {
    let (client, person) = me(&state, &headers, true).await?;
    if person.auth_source != "password" {
        return Ok(sso_user());
    }
    let webauthn = match usable(&state, &client).await {
        Ok(webauthn) => webauthn,
        Err(response) => return Ok(response),
    };
    let options = keys::start_add(
        &client,
        &webauthn,
        &person.user_id,
        &person.username,
        &person.display_name,
    )
    .await?;
    Ok(no_store(Json(options).into_response()))
}

/// Adds the key the browser made; the recovery codes when it is your first
/// method (else empty).
#[utoipa::path(post, path = "/api/v1/session/two-step/keys", operation_id = "two_step_key_add", tag = "authentication",
    request_body = NewKeyRequest,
    responses((status = 200, description = "Added, with the recovery codes when it is the first method", body = RecoveryCodes),
        (status = 409, description = "key_exists, keys_need_a_name or keys_not_allowed", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "key_not_added (the answer did not verify or came too late) or invalid_name", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn add(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    payload: Result<Json<NewKeyRequest>, JsonRejection>,
) -> Handled {
    let (mut client, person) = me(&state, &headers, true).await?;
    let Ok(Json(request)) = payload else {
        return Ok(problem(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "The request body is invalid",
        ));
    };
    let Some(name) = keys::clean_name(&request.name) else {
        return Ok(problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_name",
            "Give the key a name of 1 to 64 characters",
        ));
    };
    if person.auth_source != "password" {
        return Ok(sso_user());
    }
    let webauthn = match usable(&state, &client).await {
        Ok(webauthn) => webauthn,
        Err(response) => return Ok(response),
    };
    let id = person.user_id;
    Ok(
        match keys::finish_add(&mut client, &webauthn, &id, &name, &request.credential).await? {
            Added::Codes(recovery_codes) => {
                no_store(Json(RecoveryCodes { recovery_codes }).into_response())
            }
            Added::Duplicate => problem(
                StatusCode::CONFLICT,
                "key_exists",
                "That key is added already",
            ),
            Added::Failed => problem(
                StatusCode::UNPROCESSABLE_ENTITY,
                "key_not_added",
                "The key was not added. Try again, and touch or confirm it when the browser asks.",
            ),
        },
    )
}

/// Removes one of your keys (the recovery codes too when no method is
/// left); refused when it is your last method and you must use one.
#[utoipa::path(delete, path = "/api/v1/session/two-step/keys/{key_id}", operation_id = "two_step_key_remove", tag = "authentication",
    params(("key_id" = String, Path)),
    responses((status = 204, description = "Removed"),
        (status = 404, description = "key_not_found", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "two_step_required", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn remove(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    Path(key_id): Path<String>,
) -> Handled {
    let (mut client, person) = me(&state, &headers, true).await?;
    let id = person.user_id;
    let keys = console_security_keys::keys(&client, &id).await?;
    if !keys.iter().any(|k| k.key_id == key_id) {
        return Ok(not_found());
    }
    let have = super::set_up(&client, &id).await?;
    if !have.app && keys.len() == 1 && super::required(&client, &id).await? {
        return Ok(last_method());
    }
    if console_security_keys::remove_key(&mut client, &id, &key_id, Utc::now()).await? {
        Ok(StatusCode::NO_CONTENT.into_response())
    } else {
        Ok(not_found())
    }
}

fn not_found() -> Response {
    problem(
        StatusCode::NOT_FOUND,
        "key_not_found",
        "No such key of yours",
    )
}
