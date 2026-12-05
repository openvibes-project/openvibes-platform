//! Two-step sign-in (#691; rbac-ui approved.md 34): after a right
//! password, a code from an authenticator app or a single-use recovery
//! code. Who must use it is a setting (nobody, everyone, chosen roles);
//! whoever must and has not set it up does so at the next sign-in. Single
//! sign-on leaves the second step to the identity provider.

use std::collections::HashMap;

use chrono::Utc;
use platform_settings::two_step_keys::{REQUIRED, REQUIRED_ROLES};
use platform_store::{Client, StoreError, console_people, console_settings, console_two_step};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

pub(crate) mod account;
mod qr;
mod recovery;
pub(crate) mod step;
mod totp;

/// What comes after a right password.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Needed {
    /// A code: they have an app.
    Code,
    /// They must use it and have no app yet: set one up now.
    SetUp,
}

impl Needed {
    fn word(self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::SetUp => "set_up",
        }
    }
}

/// Whether `user_id`'s sign-in needs a second step, and which.
pub(crate) async fn after_password(
    client: &Client,
    user_id: &str,
) -> Result<Option<Needed>, StoreError> {
    if console_two_step::totp(client, user_id)
        .await?
        .is_some_and(|t| t.confirmed)
    {
        return Ok(Some(Needed::Code));
    }
    Ok(required(client, user_id).await?.then_some(Needed::SetUp))
}

/// Whether `user_id` must use two-step sign-in.
pub(crate) async fn required(client: &Client, user_id: &str) -> Result<bool, StoreError> {
    let stored = console_settings::values(client).await?;
    Ok(console_people::person(client, user_id)
        .await?
        .is_some_and(|p| required_for(&stored, &p.auth_source, &p.role_ids)))
}

/// The setting's rule for someone who signs in with `auth_source` and
/// holds `roles`.
pub(crate) fn required_for(
    stored: &HashMap<String, Value>,
    auth_source: &str,
    roles: &[String],
) -> bool {
    if auth_source != "password" {
        return false;
    }
    match stored.get(REQUIRED).and_then(Value::as_str) {
        Some("everyone") => true,
        Some("roles") => {
            let chosen = stored
                .get(REQUIRED_ROLES)
                .and_then(Value::as_str)
                .unwrap_or_default();
            roles.iter().any(|r| chosen.split(',').any(|c| c == r))
        }
        _ => false,
    }
}

/// An app being set up: the key to type, and the QR code to scan.
#[derive(Serialize, ToSchema)]
pub(crate) struct AppSetup {
    /// The secret in base32, in groups of four.
    pub key: String,
    /// The QR code's side in modules, quiet zone included.
    pub qr_size: i32,
    /// The QR code's dark modules as one SVG path.
    pub qr_path: String,
}

/// The confirming code from the app.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CodeRequest {
    /// Six digits (spaces allowed).
    #[schema(max_length = 16)]
    pub code: String,
}

/// New recovery codes, shown once.
#[derive(Serialize, ToSchema)]
pub(crate) struct RecoveryCodes {
    /// Ten single-use codes.
    pub recovery_codes: Vec<String>,
}

/// Starts setting up an app for `user_id`; `None` when one is confirmed
/// already.
async fn start_app(
    client: &Client,
    user_id: &str,
    username: &str,
) -> Result<Option<AppSetup>, StoreError> {
    let secret = totp::new_secret().ok_or(StoreError::Query)?;
    if !console_two_step::start_totp(client, user_id, &*secret, Utc::now()).await? {
        return Ok(None);
    }
    let drawing = qr::draw(&totp::otpauth_uri(&*secret, username)).ok_or(StoreError::Query)?;
    Ok(Some(AppSetup {
        key: totp::grouped(&totp::base32(&*secret)).to_string(),
        qr_size: drawing.size,
        qr_path: drawing.path,
    }))
}

/// Confirms the app being set up with `code`; the new recovery codes, or
/// `None` when the code is wrong or nothing is being set up.
async fn confirm_app(
    client: &mut Client,
    user_id: &str,
    code: &str,
    actor: &str,
) -> Result<Option<RecoveryCodes>, StoreError> {
    let Some(app) = console_two_step::totp(&*client, user_id).await? else {
        return Ok(None);
    };
    if app.confirmed {
        return Ok(None);
    }
    let Some(step) = totp::matching_step(&app.secret, code, Utc::now().timestamp(), None) else {
        return Ok(None);
    };
    let (codes, hashes) = recovery::new_codes().ok_or(StoreError::Query)?;
    let confirmed =
        console_two_step::confirm_totp(client, user_id, step, &hashes, actor, Utc::now()).await?;
    Ok(confirmed.then_some(RecoveryCodes {
        recovery_codes: codes,
    }))
}

/// Whether `typed` passes `user_id`'s second step now: an app code (taken,
/// so it never works twice) or an unused recovery code (used up). The
/// method for the audit log, or `None`.
async fn check(
    client: &mut Client,
    user_id: &str,
    typed: &str,
) -> Result<Option<&'static str>, StoreError> {
    if let Some(app) = console_two_step::totp(&*client, user_id).await?
        && app.confirmed
        && let Some(step) =
            totp::matching_step(&app.secret, typed, Utc::now().timestamp(), app.last_step)
    {
        let taken = console_two_step::take_step(client, user_id, step).await?;
        return Ok(taken.then_some("local_password+app"));
    }
    let Some(hash) = recovery::digest(typed) else {
        return Ok(None);
    };
    let used = console_two_step::use_recovery_code(client, user_id, &hash, Utc::now()).await?;
    Ok(used.then_some("local_password+recovery_code"))
}

#[cfg(test)]
mod tests;
