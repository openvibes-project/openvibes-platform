//! Issuing the session once sign-in is complete: after the password, or
//! after the second step (#691). The pre-auth, browser and step cookies are
//! cleared with it.

use axum::{
    extract::{ConnectInfo, Extension},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{Duration, Utc};
use platform_store::console_auth;
use zeroize::{Zeroize, Zeroizing};

use super::auth::{SessionSecret, named_cookie, session_cookie, session_csrf, session_digest};
use super::login::{auth_unavailable, bounded_user_agent, login_rejected};

/// Cookies the sign-in leaves behind, cleared when it ends.
pub(crate) const CLEARED: [&str; 3] = [
    "__Host-openvibes-preauth=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0",
    "__Host-openvibes-browser=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0",
    "__Host-openvibes-step=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0",
];

/// Where the request came from, for the audit log and the throttle: the
/// trusted proxy's client when there is one, else the socket (the proxy's
/// own address when it names no readable client).
pub(crate) fn source(
    peer: &crate::TrustedPeer,
    proxy_client: Option<&Extension<crate::server::TrustedProxyClient>>,
) -> (String, Option<String>) {
    let label = proxy_client
        .and_then(|Extension(proxy)| proxy.source)
        .map(|address| address.to_string())
        .unwrap_or_else(|| peer.source_label());
    // A proxy that names no readable client is limited as itself: a header
    // the client may control never skips the per-address limit.
    let for_limit = Some(label.clone());
    (label, for_limit)
}

/// [`source`]'s audit label, from a request's extensions; `None` without a
/// socket (an in-process request).
pub(crate) fn audit_source(extensions: &axum::http::Extensions) -> Option<String> {
    let ConnectInfo(peer) = extensions.get::<ConnectInfo<crate::TrustedPeer>>()?;
    let client = extensions.get::<crate::server::TrustedProxyClient>();
    Some(source(peer, client.copied().map(Extension).as_ref()).0)
}

/// The session for `user_id` at `auth_generation`, as a 200 with
/// `body` and the cookie; a session cookie the browser still had is
/// revoked. `method` goes to the audit log.
pub(crate) async fn issue_session(
    client: &mut platform_store::Client,
    headers: &HeaderMap,
    source: &str,
    user_id: &str,
    auth_generation: i64,
    method: &str,
    body: serde_json::Value,
) -> Response {
    let previous_session_hash = match named_cookie(headers, "__Host-openvibes-session") {
        Ok(Some(secret)) => Some(session_digest(secret.expose_secret())),
        Ok(None) => None,
        Err(_) => return login_rejected(),
    };
    let Ok(session_secret) = SessionSecret::generate() else {
        return auth_unavailable();
    };
    let (csrf_token, csrf_hash) = session_csrf(session_secret.cookie_value());
    let _csrf_token = Zeroizing::new(csrf_token);
    let session_hash = session_digest(session_secret.cookie_value());
    let user_agent = bounded_user_agent(headers);
    let now = Utc::now();
    match console_auth::create_session(
        client,
        &console_auth::NewSession {
            session_sha256: &session_hash,
            previous_session_sha256: previous_session_hash.as_ref().map(<[u8; 32]>::as_slice),
            csrf_sha256: &csrf_hash,
            user_id,
            auth_generation,
            now,
            idle_expires_at: now + Duration::minutes(30),
            absolute_expires_at: now + Duration::hours(8),
            authentication_method: method,
            audit: console_auth::AuditContext {
                request_id: None,
                source_address: Some(source),
                user_agent: user_agent.as_deref(),
            },
        },
    )
    .await
    {
        Ok(true) => {}
        Ok(false) => return login_rejected(),
        Err(_) => return auth_unavailable(),
    }
    let mut response = (StatusCode::OK, axum::Json(body)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let mut cookie_value = session_cookie(&session_secret);
    if let Ok(value) = HeaderValue::from_str(&cookie_value) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    cookie_value.zeroize();
    for cookie in CLEARED {
        response
            .headers_mut()
            .append(header::SET_COOKIE, HeaderValue::from_static(cookie));
    }
    response
}
