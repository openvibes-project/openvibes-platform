//! `openvibes-admin sso`: whether single sign-on is on, and the one way to
//! turn it off without the console (when the identity provider is down or
//! misconfigured and nobody can sign in with it), and turning password
//! sign-in on again when it was turned off (#691). Each only flips stored
//! settings, audited like any settings change.

use chrono::Utc;
use clap::Subcommand;
use platform_settings::sso_keys::{self, PASSWORD_SIGNIN};
use platform_store::{Client, console_settings};
use serde_json::{Value, json};

#[derive(Subcommand)]
pub enum SsoCommand {
    /// Prints `on`, `off` or `not set up`.
    Status,
    /// Turns single sign-on off, and password sign-in on again; prints
    /// `off`, `already off` or `not set up`.
    Off,
    /// Prints `on` or `off`: whether usernames and passwords sign in.
    Passwords,
    /// Turns password sign-in on again; prints `on` or `already on`.
    #[command(name = "passwords-on")]
    PasswordsOn,
}

impl SsoCommand {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Status => "sso status",
            Self::Off => "sso.off",
            Self::Passwords => "sso passwords",
            Self::PasswordsOn => "sso.passwords_on",
        }
    }
}

/// `on`, `off` (set up but switched off) or `not set up` (no entity ID,
/// sign-in address or certificate yet; with OpenID Connect, no issuer or
/// client ID).
async fn state(client: &Client) -> Result<&'static str, String> {
    let stored = console_settings::values(client)
        .await
        .map_err(|error| error.to_string())?;
    let text = |key: &str| {
        stored
            .get(key)
            .and_then(Value::as_str)
            .is_some_and(|text| !text.trim().is_empty())
    };
    // OpenID Connect (#690) is set up with its issuer and client ID.
    let oidc = stored.get(sso_keys::PROTOCOL).and_then(Value::as_str) == Some("oidc");
    let set_up = if oidc {
        text(sso_keys::OIDC_ISSUER) && text(sso_keys::OIDC_CLIENT_ID)
    } else {
        text(sso_keys::IDP_ENTITY_ID)
            && text(sso_keys::IDP_SSO_URL)
            && text(sso_keys::IDP_CERTIFICATES)
    };
    Ok(if stored.get(sso_keys::ENABLED) == Some(&json!(true)) {
        "on"
    } else if set_up {
        "off"
    } else {
        "not set up"
    })
}

pub async fn run(
    command: &SsoCommand,
    client: &mut Client,
    actor: &str,
) -> (Result<String, String>, Option<String>) {
    let target = Some(sso_keys::ENABLED.to_owned());
    let result = match command {
        SsoCommand::Status => state(client).await.map(|state| format!("{state}\n")),
        SsoCommand::Off => match state(client).await {
            Ok("on") => {
                let now = Utc::now();
                let off =
                    console_settings::set(client, sso_keys::ENABLED, &json!(false), actor, now)
                        .await
                        .map_err(|error| error.to_string());
                match off {
                    Ok(_) => passwords_on(client, actor)
                        .await
                        .map(|_| "off\n".to_owned()),
                    Err(error) => Err(error),
                }
            }
            Ok("off") => Ok("already off\n".to_owned()),
            Ok(other) => Ok(format!("{other}\n")),
            Err(error) => Err(error),
        },
        SsoCommand::Passwords => passwords_off(client)
            .await
            .map(|off| if off { "off\n" } else { "on\n" }.to_owned()),
        SsoCommand::PasswordsOn => passwords_on(client, actor)
            .await
            .map(|changed| if changed { "on\n" } else { "already on\n" }.to_owned()),
    };
    let target = match command {
        SsoCommand::Passwords | SsoCommand::PasswordsOn => Some(PASSWORD_SIGNIN.to_owned()),
        _ => target,
    };
    (result, target)
}

/// Whether password sign-in is off now: turned off while single sign-on is
/// on (the console's rule).
async fn passwords_off(client: &Client) -> Result<bool, String> {
    let stored = console_settings::values(client)
        .await
        .map_err(|error| error.to_string())?;
    Ok(stored.get(sso_keys::ENABLED) == Some(&json!(true))
        && stored.get(PASSWORD_SIGNIN) == Some(&json!(false)))
}

/// Turns password sign-in on; false when it already was.
async fn passwords_on(client: &mut Client, actor: &str) -> Result<bool, String> {
    let stored = console_settings::values(&*client)
        .await
        .map_err(|error| error.to_string())?;
    if stored.get(PASSWORD_SIGNIN) != Some(&json!(false)) {
        return Ok(false);
    }
    console_settings::set(client, PASSWORD_SIGNIN, &json!(true), actor, Utc::now())
        .await
        .map(|_| true)
        .map_err(|error| error.to_string())
}
