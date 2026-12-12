//! Signing in through OpenID Connect (#690): the authorization code flow
//! with PKCE (S256). The browser is sent to the provider with a `state`, a
//! `nonce` and a code challenge we remember (single use, five minutes, tied
//! to this browser by a cookie); the code that comes back is exchanged with
//! the client secret, and the ID token must pass `jwt::verify`. People,
//! roles and the session are the SAML adapter's; any refusal is the same
//! login page, with a reason word in the audit log.

use std::collections::HashMap;

use axum::{
    extract::{Query, State},
    http::{Extensions, HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use chrono::{DateTime, Duration, Utc};
use platform_settings::sso_keys;
use platform_store::console_sso;
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use super::{discovery, jwt};
use crate::access::auth::{named_cookie, session_digest};
use crate::http::AuthHttpState;
use crate::sso::signin::{open_session, record_refusal};

const COOKIE: &str = "__Host-openvibes-oidc";
const FAILED: &str = "/login?sso=failed";
const REQUEST_MINUTES: i64 = 5;
const MAX_GROUPS: usize = 200;
/// The scopes asked for; groups come as a claim the provider adds.
pub(crate) const SCOPES: &str = "openid profile email";

/// What the settings decide, when OpenID Connect is chosen, on and set up.
pub(crate) struct Config {
    pub(crate) issuer: String,
    pub(crate) client_id: String,
    groups_claim: String,
    name_claim: String,
    email_claim: String,
}

fn text(stored: &HashMap<String, Value>, key: &str) -> String {
    stored
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            platform_settings::find(key).and_then(|d| d.default_value().as_str().map(str::to_owned))
        })
        .unwrap_or_default()
        .trim()
        .to_owned()
}

/// The protocol chosen: `oidc`, or SAML for anything else.
pub(crate) fn chosen(stored: &HashMap<String, Value>) -> bool {
    stored.get(sso_keys::PROTOCOL).and_then(Value::as_str) == Some("oidc")
}

/// The settings when OpenID Connect is chosen, switched on and complete
/// (the secret is read when it is needed).
pub(crate) fn config(stored: &HashMap<String, Value>) -> Option<Config> {
    if !chosen(stored) || stored.get(sso_keys::ENABLED).and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let config = Config {
        issuer: text(stored, sso_keys::OIDC_ISSUER),
        client_id: text(stored, sso_keys::OIDC_CLIENT_ID),
        groups_claim: text(stored, sso_keys::OIDC_GROUPS_CLAIM),
        name_claim: text(stored, sso_keys::OIDC_NAME_CLAIM),
        email_claim: text(stored, sso_keys::OIDC_EMAIL_CLAIM),
    };
    (!config.issuer.is_empty() && !config.client_id.is_empty()).then_some(config)
}

/// The redirect URI the provider must have for this console.
pub(crate) fn redirect_uri(public_origin: &str) -> String {
    format!("{}/auth/oidc/callback", public_origin.trim_end_matches('/'))
}

fn random(bytes: usize) -> Option<String> {
    let mut out = vec![0; bytes];
    SystemRandom::new().fill(&mut out).ok()?;
    Some(URL_SAFE_NO_PAD.encode(out))
}

/// Percent-encodes a query value (RFC 3986 unreserved characters stay).
fn enc(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn go(location: &str) -> Response {
    let mut response = (StatusCode::SEE_OTHER, ()).into_response();
    if let Ok(value) = HeaderValue::from_str(location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn stored(state: &AuthHttpState) -> Option<HashMap<String, Value>> {
    let client = state.pool.get().await.ok()?;
    platform_store::console_settings::values(&client).await.ok()
}

/// Starts a sign-in: remembers state, nonce and verifier, then sends the
/// browser to the provider.
#[utoipa::path(get, path = "/auth/oidc/start", tag = "authentication",
    responses((status = 302, description = "To the provider, or back to the login page"),
        (status = 503, description = "Too many sign-ins waiting")))]
pub(crate) async fn start(State(state): State<AuthHttpState>) -> Response {
    let now = Utc::now();
    if !state.public_origin_valid {
        return go(FAILED);
    }
    let Some(config) = stored(&state).await.as_ref().and_then(config) else {
        return go(FAILED);
    };
    let Ok(provider) = discovery::provider(&config.issuer, false).await else {
        return go(FAILED);
    };
    let (Some(state_token), Some(nonce), Some(verifier), Some(browser)) =
        (random(24), random(24), random(32), random(32))
    else {
        return go(FAILED);
    };
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let Ok(client) = state.pool.get().await else {
        return go(FAILED);
    };
    // The nonce and the verifier ride in the request row; the state and the
    // browser cookie are stored only as hashes.
    let remembered = format!("{nonce} {verifier}");
    match console_sso::start_request(
        &client,
        &console_sso::NewRequest {
            relay_sha256: &session_digest(&state_token),
            request_id: &remembered,
            browser_sha256: &session_digest(&browser),
            now,
            expires_at: now + Duration::minutes(REQUEST_MINUTES),
        },
    )
    .await
    {
        Ok(true) => {}
        Ok(false) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        Err(_) => return go(FAILED),
    }
    let separator = if provider.authorization_endpoint.contains('?') {
        '&'
    } else {
        '?'
    };
    let url = format!(
        "{}{separator}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
        provider.authorization_endpoint,
        enc(&config.client_id),
        enc(&redirect_uri(&state.public_origin)),
        enc(SCOPES),
        state_token,
        nonce,
        challenge,
    );
    let mut response = (StatusCode::FOUND, ()).into_response();
    let (Ok(location), Ok(cookie)) = (
        HeaderValue::from_str(&url),
        // Lax: the provider sends the browser back with a top-level GET.
        HeaderValue::from_str(&format!(
            "{COOKIE}={browser}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age={}",
            REQUEST_MINUTES * 60
        )),
    ) else {
        return go(FAILED);
    };
    response.headers_mut().insert(header::LOCATION, location);
    response.headers_mut().append(header::SET_COOKIE, cookie);
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// What the provider sends the browser back with.
#[derive(Deserialize)]
pub(crate) struct Callback {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

/// Receives the code, checks the ID token and signs the person in.
#[utoipa::path(get, path = "/auth/oidc/callback", tag = "authentication",
    responses((status = 303, description = "To the console signed in, or to the login page")))]
pub(crate) async fn callback(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    extensions: Extensions,
    Query(query): Query<Callback>,
) -> Response {
    let source = crate::access::issue::audit_source(&extensions);
    let mut response = match sign_in(&state, &headers, source.as_deref(), query).await {
        Ok(cookie) => {
            let mut response = go("/");
            if let Ok(value) = HeaderValue::from_str(&cookie) {
                response.headers_mut().append(header::SET_COOKIE, value);
            }
            response
        }
        Err(reason) => {
            record_refusal(&state, &headers, source.as_deref(), "oidc", reason).await;
            go(FAILED)
        }
    };
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_static(
            "__Host-openvibes-oidc=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0",
        ),
    );
    response
}

#[derive(Deserialize)]
struct TokenAnswer {
    id_token: Option<String>,
}

/// Exchanges the code at the token endpoint (blocking), with the client
/// secret as HTTP Basic credentials: the ID token.
fn exchange(
    token_endpoint: &str,
    client_id: &str,
    secret: &str,
    code: &str,
    redirect: &str,
    verifier: &str,
) -> Result<String, &'static str> {
    let basic = STANDARD.encode(format!("{}:{}", enc(client_id), enc(secret)));
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(10)))
        .max_redirects(0)
        .build()
        .into();
    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&code_verifier={}",
        enc(code),
        enc(redirect),
        enc(verifier)
    );
    let mut answer = agent
        .post(token_endpoint)
        .header("Authorization", &format!("Basic {basic}"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Accept", "application/json")
        .send(body.as_bytes())
        .map_err(|_| "token_refused")?;
    let text = answer
        .body_mut()
        .with_config()
        .limit(256 * 1024)
        .read_to_string()
        .map_err(|_| "token_refused")?;
    serde_json::from_str::<TokenAnswer>(&text)
        .ok()
        .and_then(|a| a.id_token)
        .ok_or("token_refused")
}

/// A claim as text, bounded.
fn claim_text(claims: &Map<String, Value>, name: &str, max: usize) -> Option<String> {
    let text = claims.get(name)?.as_str()?.trim();
    (!text.is_empty() && !text.chars().any(char::is_control))
        .then(|| text.chars().take(max).collect())
}

/// The groups claim: a list of names (or one name), lower case.
fn groups(claims: &Map<String, Value>, name: &str) -> Result<Vec<String>, &'static str> {
    let list: Vec<&str> = match claims.get(name) {
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
        Some(Value::String(one)) => vec![one.as_str()],
        _ => Vec::new(),
    };
    if list.len() > MAX_GROUPS {
        return Err("too_many_groups");
    }
    Ok(list
        .into_iter()
        .map(|g| g.trim().to_lowercase())
        .filter(|g| !g.is_empty() && g.len() <= 255)
        .collect())
}

async fn sign_in(
    state: &AuthHttpState,
    headers: &HeaderMap,
    source: Option<&str>,
    query: Callback,
) -> Result<String, &'static str> {
    let now = Utc::now();
    if query.error.is_some() {
        return Err("provider_error");
    }
    let (Some(code), Some(state_token)) = (query.code, query.state) else {
        return Err("incomplete");
    };
    if code.len() > 4096 || state_token.len() > 128 {
        return Err("incomplete");
    }
    let browser = match named_cookie(headers, COOKIE) {
        Ok(Some(secret)) => session_digest(secret.expose_secret()),
        _ => return Err("other_browser"),
    };
    let stored = stored(state).await.ok_or("unavailable")?;
    let config = config(&stored).ok_or("sso_off")?;
    let mut client = state.pool.get().await.map_err(|_| "unavailable")?;
    let remembered =
        console_sso::take_request(&client, &session_digest(&state_token), &browser, now)
            .await
            .map_err(|_| "unavailable")?
            .ok_or("unknown_request")?;
    let (nonce, verifier) = remembered.split_once(' ').ok_or("unknown_request")?;
    let secret = platform_store::console_settings::secret(&client, sso_keys::OIDC_CLIENT_SECRET)
        .await
        .map_err(|_| "unavailable")?
        .ok_or("sso_off")?;
    let provider = discovery::provider(&config.issuer, false)
        .await
        .map_err(|_| "provider_unreachable")?;
    let (endpoint, client_id, redirect, verifier_owned) = (
        provider.token_endpoint.clone(),
        config.client_id.clone(),
        redirect_uri(&state.public_origin),
        verifier.to_owned(),
    );
    let token = tokio::task::spawn_blocking(move || {
        exchange(
            &endpoint,
            &client_id,
            &secret,
            &code,
            &redirect,
            &verifier_owned,
        )
    })
    .await
    .map_err(|_| "unavailable")??;
    // A key we do not have may mean the provider rotated its keys.
    let mut keys = provider.keys;
    if jwt::key_for(&token, &keys)?.is_none() {
        keys = discovery::provider(&config.issuer, true)
            .await
            .map_err(|_| "provider_unreachable")?
            .keys;
    }
    let key = jwt::key_for(&token, &keys)?.ok_or("unknown_key")?;
    let claims = jwt::verify(
        &token,
        key,
        &jwt::Expected {
            issuer: &config.issuer,
            client_id: &config.client_id,
            nonce,
            now: now.timestamp(),
        },
    )?;
    let subject = claims
        .get("sub")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let display_name = claim_text(&claims, &config.name_claim, 200)
        .or_else(|| claim_text(&claims, "preferred_username", 200))
        .unwrap_or_else(|| subject.chars().take(200).collect());
    let email = claim_text(&claims, &config.email_claim, 254)
        .filter(|e| crate::sso::signin::plausible_email(e));
    let groups = groups(&claims, &config.groups_claim)?;
    let expires = claims
        .get("exp")
        .and_then(Value::as_i64)
        .and_then(|exp| DateTime::<Utc>::from_timestamp(exp, 0))
        .ok_or("expired")?;
    // The token itself, hashed, guards against its being used twice.
    let token_id: String = Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let outcome = console_sso::sign_in(
        &mut client,
        &console_sso::Person {
            issuer: &config.issuer,
            subject,
            display_name: &display_name,
            email: email.as_deref(),
            assertion_id: &token_id,
            assertion_expires_at: console_sso::remember_until(expires),
            groups: &groups,
            now,
        },
    )
    .await
    .map_err(|_| "unavailable")?;
    open_session(&mut client, headers, source, outcome, "oidc", now).await
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{enc, groups};

    #[test]
    fn query_values_are_encoded() {
        assert_eq!(enc("openid profile email"), "openid%20profile%20email");
        assert_eq!(enc("https://x/a?b=c"), "https%3A%2F%2Fx%2Fa%3Fb%3Dc");
    }

    #[test]
    fn groups_come_as_a_list_or_one_name_and_are_bounded() {
        let claims = json!({"groups": ["Analysts", " Admins "], "one": "Ops"});
        let claims = claims.as_object().unwrap();
        assert_eq!(groups(claims, "groups").unwrap(), ["analysts", "admins"]);
        assert_eq!(groups(claims, "one").unwrap(), ["ops"]);
        assert!(groups(claims, "missing").unwrap().is_empty());
        let many = json!({"groups": vec!["g"; 201]});
        assert_eq!(
            groups(many.as_object().unwrap(), "groups"),
            Err("too_many_groups")
        );
    }
}
