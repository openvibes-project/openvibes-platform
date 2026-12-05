//! Check the provider (rbac-ui approved.md 33): reads its configuration and
//! signing keys now, nobody signed in, and says what it found or what is
//! wrong. Turning OpenID Connect on runs the same check: the switch needs
//! the issuer, client ID and secret, and a provider that answers.

use std::collections::HashMap;

use axum::{
    Json,
    extract::State,
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use platform_settings::sso_keys;
use serde::Serialize;
use serde_json::Value;
use utoipa::ToSchema;

use super::discovery;
use crate::Permission;
use crate::access::editor::caller;
use crate::http::AuthHttpState;

/// What the check found.
#[derive(Serialize, ToSchema)]
pub(crate) struct OidcCheck {
    /// The provider answered with a usable configuration and keys.
    pub ok: bool,
    /// What it found, or what is wrong and where to look.
    pub message: String,
}

fn issuer(stored: &HashMap<String, Value>) -> String {
    stored
        .get(sso_keys::OIDC_ISSUER)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_owned()
}

/// The provider at the stored issuer, fetched now (not from the cache).
async fn run(stored: &HashMap<String, Value>) -> Result<String, String> {
    let issuer = issuer(stored);
    if issuer.is_empty() {
        return Err("Set the issuer first".into());
    }
    let provider = tokio::task::spawn_blocking(move || discovery::fetch(&issuer))
        .await
        .map_err(|_| "The check could not run".to_owned())??;
    Ok(discovery::found(&provider))
}

/// Whether OpenID Connect may be switched on now.
///
/// # Errors
/// The words to show next to the switch.
pub(crate) async fn ready(
    client: &platform_store::Client,
    stored: &HashMap<String, Value>,
) -> Result<(), String> {
    let client_id = stored
        .get(sso_keys::OIDC_CLIENT_ID)
        .and_then(Value::as_str)
        .is_some_and(|id| !id.trim().is_empty());
    let secret = platform_store::console_settings::secret(client, sso_keys::OIDC_CLIENT_SECRET)
        .await
        .ok()
        .flatten()
        .is_some();
    if issuer(stored).is_empty() || !client_id || !secret {
        return Err("Set the issuer, client ID and secret first".into());
    }
    run(stored).await.map(|_| ())
}

#[utoipa::path(post, path = "/api/v1/sso/oidc/check", tag = "settings",
    responses((status = 200, description = "What the check found", body = OidcCheck),
        (status = 403, description = "Needs settings.manage", body = crate::ProblemDetails, content_type = "application/problem+json")))]
pub(crate) async fn check(State(state): State<AuthHttpState>, headers: HeaderMap) -> Response {
    let editor = match caller(&state, &headers, true).await {
        Ok(editor) => editor,
        Err(response) => return response,
    };
    if let Some(response) = editor.denied(Permission::SettingsManage) {
        return response;
    }
    let stored = match state.pool.get().await {
        Ok(client) => platform_store::console_settings::values(&client)
            .await
            .unwrap_or_default(),
        Err(_) => HashMap::new(),
    };
    let found = run(&stored).await;
    Json(OidcCheck {
        ok: found.is_ok(),
        message: found.unwrap_or_else(|why| why),
    })
    .into_response()
}
