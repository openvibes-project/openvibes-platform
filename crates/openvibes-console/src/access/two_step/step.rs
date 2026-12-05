//! The sign-in's second step (#691): after a right password the browser
//! holds a step cookie (bound to its browser cookie, ten minutes, used
//! once) instead of a session. It then sends a code or uses a key
//! (`step_keys`), or, when the step is required and not set up, sets an
//! app or a key up first. A wrong code or key counts against the account's
//! sign-in limit and lockout like a wrong password.

use axum::{
    Json,
    extract::{ConnectInfo, Extension, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{Duration, Utc};
use platform_store::{Client, console_auth, console_people, console_two_step};

use super::{CodeRequest, Methods, Needed};
use crate::access::auth::{
    PresentedSecret, SessionSecret, browser_origin_allowed, csrf_token_matches, named_cookie,
    session_csrf, session_digest,
};
use crate::access::issue::{issue_session, source};
use crate::access::login::{auth_unavailable, bounded_user_agent};
use crate::access::throttle::{ACCOUNT_FAILURE_LIMIT, login_throttle_buckets};
use crate::http::{
    AuthHttpState,
    middleware::request_origin,
    problem::{ProblemDetails, problem_response},
};

const STEP_MINUTES: i64 = 10;
const LOCK_MINUTES: i64 = 15;

/// The answer to a right password when a second step is to come: the step
/// cookie, the browser cookie for as long, and what to ask for.
pub(crate) async fn begin(
    client: &Client,
    browser: &PresentedSecret,
    credential: &console_auth::Credential,
    needed: Needed,
) -> Response {
    let Ok(step_secret) = SessionSecret::generate() else {
        return auth_unavailable();
    };
    let now = Utc::now();
    let stored = console_two_step::create_second_step(
        client,
        &console_two_step::NewSecondStep {
            token_sha256: &session_digest(step_secret.cookie_value()),
            browser_sha256: &session_digest(browser.expose_secret()),
            user_id: &credential.user_id,
            auth_generation: credential.auth_generation,
            now,
            expires_at: now + Duration::minutes(STEP_MINUTES),
        },
    )
    .await;
    if stored.is_err() {
        return auth_unavailable();
    }
    let body = crate::LoginResponse {
        authenticated: false,
        second_step: Some(crate::SecondStepNeeded {
            kind: needed.word().to_owned(),
            app: needed.methods().app,
            key: needed.methods().key,
            name: credential.display_name.clone(),
            csrf_token: session_csrf(step_secret.cookie_value()).0,
        }),
    };
    let mut response = (StatusCode::OK, Json(body)).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let age = STEP_MINUTES * 60;
    for cookie in [
        format!(
            "__Host-openvibes-step={}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age={age}",
            step_secret.cookie_value()
        ),
        format!(
            "__Host-openvibes-browser={}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age={age}",
            browser.expose_secret()
        ),
        "__Host-openvibes-preauth=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0".to_owned(),
    ] {
        if let Ok(value) = HeaderValue::from_str(&cookie) {
            headers.append(header::SET_COOKIE, value);
        }
    }
    response
}

/// A live step this browser holds.
pub(super) struct Held {
    pub client: Client,
    token: [u8; 32],
    pub user_id: String,
    auth_generation: i64,
    pub username: String,
}

fn rejected() -> Response {
    problem_response(ProblemDetails::new(
        StatusCode::FORBIDDEN,
        "request_rejected",
        "The authentication request was rejected",
    ))
}

pub(super) fn expired() -> Response {
    problem_response(ProblemDetails::new(
        StatusCode::UNAUTHORIZED,
        "second_step_expired",
        "This sign-in has expired. Sign in again.",
    ))
}

pub(super) fn locked() -> Response {
    problem_response(ProblemDetails::new(
        StatusCode::UNAUTHORIZED,
        "second_step_locked",
        "Too many tries. Wait 15 minutes, then sign in again.",
    ))
}

pub(super) async fn held(state: &AuthHttpState, headers: &HeaderMap) -> Result<Held, Response> {
    if !state.public_origin_valid
        || !browser_origin_allowed(headers, &request_origin(state, headers))
        || headers.contains_key(header::AUTHORIZATION)
    {
        return Err(rejected());
    }
    let (Ok(Some(step)), Ok(Some(browser))) = (
        named_cookie(headers, "__Host-openvibes-step"),
        named_cookie(headers, "__Host-openvibes-browser"),
    ) else {
        return Err(expired());
    };
    if !csrf_token_matches(headers, &session_csrf(step.expose_secret()).0) {
        return Err(rejected());
    }
    let client = state.pool.get().await.map_err(|_| auth_unavailable())?;
    let token = session_digest(step.expose_secret());
    let found = console_two_step::second_step(
        &client,
        &token,
        &session_digest(browser.expose_secret()),
        Utc::now(),
    )
    .await
    .map_err(|_| auth_unavailable())?
    .ok_or_else(expired)?;
    let person = console_people::person(&client, &found.user_id)
        .await
        .map_err(|_| auth_unavailable())?
        .ok_or_else(expired)?;
    Ok(Held {
        client,
        token,
        user_id: found.user_id,
        auth_generation: found.auth_generation,
        username: person.username,
    })
}

fn code_of(payload: Result<Json<CodeRequest>, JsonRejection>) -> Result<String, Response> {
    match payload {
        Ok(Json(request)) if request.code.len() <= 64 => Ok(request.code),
        _ => Err(problem_response(ProblemDetails::new(
            StatusCode::BAD_REQUEST,
            "invalid_auth_request",
            "The authentication request is invalid",
        ))),
    }
}

/// What failed, for the tries-left message.
#[derive(Clone, Copy)]
pub(super) enum Tried {
    Code,
    Key,
}

/// Counts a wrong code or key and says how many tries are left.
pub(super) async fn wrong(
    held: &mut Held,
    headers: &HeaderMap,
    source: &str,
    tried: Tried,
) -> Response {
    let (bucket, _) = login_throttle_buckets(Some(&held.username), None);
    let user_agent = bounded_user_agent(headers);
    let failures = console_auth::record_second_step_failure(
        &mut held.client,
        &bucket,
        Utc::now(),
        Duration::minutes(LOCK_MINUTES),
        ACCOUNT_FAILURE_LIMIT,
        Duration::minutes(LOCK_MINUTES),
        &held.user_id,
        &console_auth::AuditContext {
            request_id: None,
            source_address: Some(source),
            user_agent: user_agent.as_deref(),
        },
    )
    .await;
    let Ok(failures) = failures else {
        return auth_unavailable();
    };
    let left = ACCOUNT_FAILURE_LIMIT - failures;
    if left <= 0 {
        return locked();
    }
    let (code, what) = match tried {
        Tried::Code => ("wrong_code", "That code is not right."),
        Tried::Key => ("key_not_accepted", "That key did not work."),
    };
    let tries = if left == 1 { "try" } else { "tries" };
    let mut problem = ProblemDetails::new(StatusCode::UNAUTHORIZED, code, "");
    problem.title = format!("{what} {left} {tries} left before sign-in is locked for 15 minutes.");
    problem_response(problem)
}

/// Ends the step with a session: used up, the throttle cleared.
pub(super) async fn finish(
    held: &mut Held,
    headers: &HeaderMap,
    (source, for_limit): (&str, Option<&str>),
    method: &str,
    body: serde_json::Value,
) -> Response {
    let now = Utc::now();
    match console_two_step::consume_second_step(&held.client, &held.token, now).await {
        Ok(true) => {}
        Ok(false) => return expired(),
        Err(_) => return auth_unavailable(),
    }
    let (account, by_source) = login_throttle_buckets(Some(&held.username), for_limit);
    let mut buckets: Vec<&[u8]> = vec![&account];
    if let Some(by_source) = by_source.as_ref() {
        buckets.push(by_source);
    }
    if console_auth::clear_login_throttle(&held.client, &buckets, now)
        .await
        .is_err()
    {
        return auth_unavailable();
    }
    issue_session(
        &mut held.client,
        headers,
        source,
        &held.user_id,
        held.auth_generation,
        method,
        body,
    )
    .await
}

pub(super) async fn throttled(held: &Held) -> Result<bool, Response> {
    let (bucket, _) = login_throttle_buckets(Some(&held.username), None);
    console_auth::login_is_throttled(&held.client, &[&bucket], Utc::now())
        .await
        .map_err(|_| auth_unavailable())
}

/// The second step: an app code or a recovery code.
#[utoipa::path(post, path = "/auth/v1/second-step", operation_id = "second_step_verify", tag = "authentication",
    request_body = CodeRequest,
    responses((status = 200, description = "Signed in; sets the session cookie", body = crate::LoginResponse),
        (status = 401, description = "wrong_code (tries left in the title), second_step_locked or second_step_expired", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn verify(
    State(state): State<AuthHttpState>,
    ConnectInfo(peer): ConnectInfo<crate::TrustedPeer>,
    proxy_client: Option<Extension<crate::server::TrustedProxyClient>>,
    headers: HeaderMap,
    payload: Result<Json<CodeRequest>, JsonRejection>,
) -> Response {
    let mut held = match held(&state, &headers).await {
        Ok(held) => held,
        Err(response) => return response,
    };
    let code = match code_of(payload) {
        Ok(code) => code,
        Err(response) => return response,
    };
    match throttled(&held).await {
        Ok(false) => {}
        Ok(true) => return locked(),
        Err(response) => return response,
    }
    let (source, for_limit) = source(&peer, proxy_client.as_ref());
    let app_allowed = match allowed(&held).await {
        Ok(allowed) => allowed.app,
        Err(response) => return response,
    };
    match super::check(&mut held.client, &held.user_id.clone(), &code, app_allowed).await {
        Ok(Some(method)) => {
            let body = serde_json::json!({"authenticated": true});
            finish(
                &mut held,
                &headers,
                (&source, for_limit.as_deref()),
                method,
                body,
            )
            .await
        }
        Ok(None) => wrong(&mut held, &headers, &source, Tried::Code).await,
        Err(_) => auth_unavailable(),
    }
}

/// The methods allowed (keys as if WebAuthn works: the key handlers check
/// that themselves).
async fn allowed(held: &Held) -> Result<Methods, Response> {
    platform_store::console_settings::values(&held.client)
        .await
        .map(|stored| super::allowed(&stored, true))
        .map_err(|_| auth_unavailable())
}

/// Whether this step is a set-up in which `pick` is offered.
pub(super) async fn set_up_offers(
    held: &Held,
    keys_work: bool,
    pick: fn(Methods) -> bool,
) -> Result<(), Response> {
    match super::after_password(&held.client, &held.user_id, keys_work).await {
        Ok(Some(Needed::SetUp(offered))) if pick(offered) => Ok(()),
        Ok(_) => Err(not_needed()),
        Err(_) => Err(auth_unavailable()),
    }
}

pub(super) fn not_needed() -> Response {
    problem_response(ProblemDetails::new(
        StatusCode::CONFLICT,
        "set_up_not_needed",
        "Two-step sign-in is already set up, or this method is not allowed",
    ))
}

/// Required and not set up: starts setting an app up.
#[utoipa::path(post, path = "/auth/v1/second-step/app", operation_id = "second_step_app_set_up", tag = "authentication",
    responses((status = 200, description = "The key and QR code", body = super::AppSetup),
        (status = 409, description = "set_up_not_needed: set up already, not required, or apps are not allowed", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn set_up(State(state): State<AuthHttpState>, headers: HeaderMap) -> Response {
    let held = match held(&state, &headers).await {
        Ok(held) => held,
        Err(response) => return response,
    };
    if let Err(response) = set_up_offers(&held, false, |m| m.app).await {
        return response;
    }
    match super::start_app(&held.client, &held.user_id, &held.username).await {
        Ok(Some(setup)) => no_store(Json(setup).into_response()),
        Ok(None) => not_needed(),
        Err(_) => auth_unavailable(),
    }
}

/// Required and not set up: confirms the new app with its code, then signs
/// in; the answer carries the recovery codes, shown once (none when an
/// earlier method made them).
#[utoipa::path(post, path = "/auth/v1/second-step/app/confirm", operation_id = "second_step_app_confirm", tag = "authentication",
    request_body = CodeRequest,
    responses((status = 200, description = "Signed in, with the recovery codes", body = super::RecoveryCodes),
        (status = 401, description = "wrong_code, second_step_locked or second_step_expired", body = ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn confirm(
    State(state): State<AuthHttpState>,
    ConnectInfo(peer): ConnectInfo<crate::TrustedPeer>,
    proxy_client: Option<Extension<crate::server::TrustedProxyClient>>,
    headers: HeaderMap,
    payload: Result<Json<CodeRequest>, JsonRejection>,
) -> Response {
    let mut held = match held(&state, &headers).await {
        Ok(held) => held,
        Err(response) => return response,
    };
    let code = match code_of(payload) {
        Ok(code) => code,
        Err(response) => return response,
    };
    match throttled(&held).await {
        Ok(false) => {}
        Ok(true) => return locked(),
        Err(response) => return response,
    }
    let (source, for_limit) = source(&peer, proxy_client.as_ref());
    let user_id = held.user_id.clone();
    match super::confirm_app(&mut held.client, &user_id, &code, &user_id).await {
        Ok(Some(codes)) => {
            let body = serde_json::json!({
                "authenticated": true,
                "recovery_codes": codes.recovery_codes,
            });
            let method = "local_password+app";
            finish(
                &mut held,
                &headers,
                (&source, for_limit.as_deref()),
                method,
                body,
            )
            .await
        }
        Ok(None) => wrong(&mut held, &headers, &source, Tried::Code).await,
        Err(_) => auth_unavailable(),
    }
}

pub(super) fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
