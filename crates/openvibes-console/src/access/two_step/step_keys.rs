//! The second step with a security key or passkey: sign in with one, or,
//! when the step is required and not set up, add one and sign in. A key
//! that does not verify counts against the sign-in limit like a wrong code.

use axum::{
    Json,
    extract::{ConnectInfo, Extension, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use webauthn_rs::prelude::Webauthn;

use super::keys::{self, Added, KeyAnswer, NewKeyRequest};
use super::step::{
    Held, Tried, finish, held, locked, no_store, not_needed, set_up_offers, throttled, wrong,
};
use crate::access::issue::source;
use crate::access::login::auth_unavailable;
use crate::http::{
    AuthHttpState,
    problem::{ProblemDetails, problem_response},
};

const METHOD: &str = "local_password+key";

fn invalid() -> Response {
    problem_response(ProblemDetails::new(
        StatusCode::BAD_REQUEST,
        "invalid_auth_request",
        "The authentication request is invalid",
    ))
}

/// The live step, WebAuthn here, and the sign-in not locked.
async fn ready(state: &AuthHttpState, headers: &HeaderMap) -> Result<(Held, Webauthn), Response> {
    let held = held(state, headers).await?;
    let webauthn = keys::webauthn(state).ok_or_else(not_needed)?;
    if throttled(&held).await? {
        return Err(locked());
    }
    Ok((held, webauthn))
}

/// Starts the second step with a key: the options for
/// `navigator.credentials.get()`.
#[utoipa::path(post, path = "/auth/v1/second-step/key/start", operation_id = "second_step_key_start", tag = "authentication",
    responses((status = 200, description = "WebAuthn request options (`publicKey`)", body = Object),
        (status = 409, description = "set_up_not_needed: no key, or keys are not allowed", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "second_step_locked or second_step_expired", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn start(State(state): State<AuthHttpState>, headers: HeaderMap) -> Response {
    let (held, webauthn) = match ready(&state, &headers).await {
        Ok(ready) => ready,
        Err(response) => return response,
    };
    match super::after_password(&held.client, &held.user_id, true).await {
        Ok(Some(super::Needed::Code(usable))) if usable.key => {}
        Ok(_) => return not_needed(),
        Err(_) => return auth_unavailable(),
    }
    match keys::start_sign_in(&held.client, &webauthn, &held.user_id).await {
        Ok(Some(options)) => no_store(Json(options).into_response()),
        Ok(None) => not_needed(),
        Err(_) => auth_unavailable(),
    }
}

/// The second step with a key: the browser's answer.
#[utoipa::path(post, path = "/auth/v1/second-step/key", operation_id = "second_step_key_verify", tag = "authentication",
    request_body = KeyAnswer,
    responses((status = 200, description = "Signed in; sets the session cookie", body = crate::LoginResponse),
        (status = 401, description = "key_not_accepted (tries left in the title), second_step_locked or second_step_expired", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn verify(
    State(state): State<AuthHttpState>,
    ConnectInfo(peer): ConnectInfo<crate::TrustedPeer>,
    proxy_client: Option<Extension<crate::server::TrustedProxyClient>>,
    headers: HeaderMap,
    payload: Result<Json<KeyAnswer>, JsonRejection>,
) -> Response {
    let (mut held, webauthn) = match ready(&state, &headers).await {
        Ok(ready) => ready,
        Err(response) => return response,
    };
    let Ok(Json(answer)) = payload else {
        return invalid();
    };
    let (source, for_limit) = source(&peer, proxy_client.as_ref());
    let allowed = match platform_store::console_settings::values(&held.client).await {
        Ok(stored) => super::allowed(&stored, true).key,
        Err(_) => return auth_unavailable(),
    };
    let passed = allowed
        && match keys::finish_sign_in(&held.client, &webauthn, &held.user_id, &answer.credential)
            .await
        {
            Ok(passed) => passed,
            Err(_) => return auth_unavailable(),
        };
    if !passed {
        return wrong(&mut held, &headers, &source, Tried::Key).await;
    }
    let body = serde_json::json!({"authenticated": true});
    finish(
        &mut held,
        &headers,
        (&source, for_limit.as_deref()),
        METHOD,
        body,
    )
    .await
}

/// Required and not set up: starts adding a key.
#[utoipa::path(post, path = "/auth/v1/second-step/key/set-up/start", operation_id = "second_step_key_set_up", tag = "authentication",
    responses((status = 200, description = "WebAuthn creation options (`publicKey`)", body = Object),
        (status = 409, description = "set_up_not_needed: set up already, not required, or keys are not allowed", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn set_up(State(state): State<AuthHttpState>, headers: HeaderMap) -> Response {
    let (held, webauthn) = match ready(&state, &headers).await {
        Ok(ready) => ready,
        Err(response) => return response,
    };
    if let Err(response) = set_up_offers(&held, true, |m| m.key).await {
        return response;
    }
    let display = match platform_store::console_people::person(&held.client, &held.user_id).await {
        Ok(Some(person)) => person.display_name,
        _ => return auth_unavailable(),
    };
    match keys::start_add(
        &held.client,
        &webauthn,
        &held.user_id,
        &held.username,
        &display,
    )
    .await
    {
        Ok(options) => no_store(Json(options).into_response()),
        Err(_) => auth_unavailable(),
    }
}

/// Required and not set up: adds the key the browser made, then signs in;
/// the answer carries the recovery codes, shown once (none when an earlier
/// method made them).
#[utoipa::path(post, path = "/auth/v1/second-step/key/set-up", operation_id = "second_step_key_add", tag = "authentication",
    request_body = NewKeyRequest,
    responses((status = 200, description = "Signed in, with the recovery codes", body = super::RecoveryCodes),
        (status = 401, description = "key_not_accepted, second_step_locked or second_step_expired", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "key_exists or set_up_not_needed", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn add(
    State(state): State<AuthHttpState>,
    ConnectInfo(peer): ConnectInfo<crate::TrustedPeer>,
    proxy_client: Option<Extension<crate::server::TrustedProxyClient>>,
    headers: HeaderMap,
    payload: Result<Json<NewKeyRequest>, JsonRejection>,
) -> Response {
    let (mut held, webauthn) = match ready(&state, &headers).await {
        Ok(ready) => ready,
        Err(response) => return response,
    };
    let Ok(Json(request)) = payload else {
        return invalid();
    };
    let Some(name) = keys::clean_name(&request.name) else {
        return invalid();
    };
    if let Err(response) = set_up_offers(&held, true, |m| m.key).await {
        return response;
    }
    let (source, for_limit) = source(&peer, proxy_client.as_ref());
    let user_id = held.user_id.clone();
    let added = keys::finish_add(
        &mut held.client,
        &webauthn,
        &user_id,
        &name,
        &request.credential,
    )
    .await;
    match added {
        Ok(Added::Codes(codes)) => {
            let body = serde_json::json!({"authenticated": true, "recovery_codes": codes});
            finish(
                &mut held,
                &headers,
                (&source, for_limit.as_deref()),
                METHOD,
                body,
            )
            .await
        }
        Ok(Added::Duplicate) => problem_response(ProblemDetails::new(
            StatusCode::CONFLICT,
            "key_exists",
            "That key is added already",
        )),
        Ok(Added::Failed) => wrong(&mut held, &headers, &source, Tried::Key).await,
        Err(_) => auth_unavailable(),
    }
}
