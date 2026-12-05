//! Single sign-on: the settings checks, the pasted identity provider
//! certificates, our side for the identity provider (the service provider
//! metadata) and the sign-in itself.

use axum::{
    Router,
    extract::DefaultBodyLimit,
    routing::{get, post},
};

use crate::http::AuthHttpState;

mod certificates;
mod change;
pub(crate) mod oidc;
mod provider;
pub(crate) mod service_provider;
pub(crate) mod signin;
#[cfg(test)]
mod tests;

pub(crate) use certificates::{IdpCertificateView, summaries};
pub(crate) use change::check_change;
pub(crate) use service_provider::ServiceProviderView;

/// The answer to editing the name, email or roles of someone who signs in
/// through the identity provider: the next sign-in would overwrite them.
pub(crate) fn managed_by_sso() -> axum::response::Response {
    use crate::http::problem::{ProblemDetails, problem_response};
    problem_response(ProblemDetails::new(
        axum::http::StatusCode::CONFLICT,
        "managed_by_sso",
        "Their name, email and roles come from single sign-on and are set again at each sign-in",
    ))
}

/// Password sign-in on again, when single sign-on was just turned off
/// (#691): without both nobody could sign in. Audited like any change.
pub(crate) async fn passwords_back_on(
    client: &mut platform_store::Client,
    actor: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(), platform_store::StoreError> {
    use platform_settings::sso_keys::PASSWORD_SIGNIN;
    use platform_store::console_settings;
    let stored = console_settings::values(&*client).await?;
    if stored.get(PASSWORD_SIGNIN) == Some(&serde_json::Value::Bool(false)) {
        console_settings::set(client, PASSWORD_SIGNIN, &true.into(), actor, now).await?;
    }
    Ok(())
}

/// Whether usernames and passwords sign in now: on unless single sign-on is
/// on and password sign-in was turned off.
pub(crate) fn passwords_allowed(
    stored: &std::collections::HashMap<String, serde_json::Value>,
) -> bool {
    use platform_settings::sso_keys::{ENABLED, PASSWORD_SIGNIN};
    let off = serde_json::Value::Bool(false);
    stored.get(ENABLED) != Some(&serde_json::Value::Bool(true))
        || stored.get(PASSWORD_SIGNIN) != Some(&off)
}

/// The console's API paths.
pub(crate) fn api_routes() -> Router<AuthHttpState> {
    Router::new()
        .route(
            "/v1/sso/service-provider",
            get(service_provider::service_provider),
        )
        .route("/v1/sso/oidc/check", post(oidc::check::check))
}

/// The paths under `/auth` that need no session: the identity provider
/// and its administrator fetch the metadata.
pub(crate) fn auth_routes() -> Router<AuthHttpState> {
    Router::new()
        .route("/saml/metadata", get(service_provider::metadata))
        .route("/saml/start", get(signin::start))
        .route("/sso/start", get(signin::start_chosen))
        .route("/oidc/start", get(oidc::flow::start))
        .route("/oidc/callback", get(oidc::flow::callback))
        .route(
            "/saml/acs",
            post(signin::acs).layer(DefaultBodyLimit::max(1024 * 1024)),
        )
        .route("/v1/sso", get(signin::status))
}
