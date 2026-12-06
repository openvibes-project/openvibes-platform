//! Two-step sign-in (#691; rbac-ui approved.md 34): after a right
//! password, a code from an authenticator app, a security key or passkey
//! (WebAuthn), or a single-use recovery code. Who must use it is a setting
//! (nobody, everyone, chosen roles), and so is which methods are allowed;
//! whoever must and has nothing allowed set up does so at the next
//! sign-in. Single sign-on leaves the second step to the identity provider.

use std::collections::HashMap;

use chrono::Utc;
use platform_settings::two_step_keys::{APPS, KEYS, REQUIRED, REQUIRED_ROLES};
use platform_store::{
    Client, StoreError, console_people, console_security_keys, console_settings, console_two_step,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

pub(crate) mod account;
pub(crate) mod account_keys;
pub(crate) mod keys;
mod qr;
mod recovery;
pub(crate) mod step;
pub(crate) mod step_keys;
mod totp;

/// An app and a key: which are allowed, set up, or offered.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Methods {
    pub app: bool,
    pub key: bool,
}

impl Methods {
    fn any(self) -> bool {
        self.app || self.key
    }
}

/// What comes after a right password.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Needed {
    /// The second step, with the methods they have and may use.
    Code(Methods),
    /// They must use it and have nothing set up: set one of the allowed
    /// methods up now.
    SetUp(Methods),
}

impl Needed {
    fn word(self) -> &'static str {
        match self {
            Self::Code(_) => "code",
            Self::SetUp(_) => "set_up",
        }
    }

    fn methods(self) -> Methods {
        match self {
            Self::Code(m) | Self::SetUp(m) => m,
        }
    }
}

/// The methods the settings allow; keys only when WebAuthn works here
/// (`keys_work`: the console is reached by a name, not an address).
pub(crate) fn allowed(stored: &HashMap<String, Value>, keys_work: bool) -> Methods {
    let on = |key| stored.get(key).and_then(Value::as_bool).unwrap_or(true);
    Methods {
        app: on(APPS),
        key: on(KEYS) && keys_work,
    }
}

/// The methods `user_id` has set up.
pub(crate) async fn set_up(client: &Client, user_id: &str) -> Result<Methods, StoreError> {
    Ok(Methods {
        app: console_two_step::totp(client, user_id)
            .await?
            .is_some_and(|t| t.confirmed),
        key: !console_security_keys::keys(client, user_id)
            .await?
            .is_empty(),
    })
}

/// Whether `user_id`'s sign-in needs a second step, and which. The allow
/// settings govern new set-ups only: a method already set up keeps
/// working, so nobody enrols a new one with the password alone. Someone
/// whose methods cannot work here (keys while the console is reached by
/// an address) gets the step with only recovery codes.
pub(crate) async fn after_password(
    client: &Client,
    user_id: &str,
    keys_work: bool,
) -> Result<Option<Needed>, StoreError> {
    let have = set_up(client, user_id).await?;
    if have.any() {
        return Ok(Some(Needed::Code(Methods {
            app: have.app,
            key: have.key && keys_work,
        })));
    }
    if !required(client, user_id).await? {
        return Ok(None);
    }
    let allowed = allowed(&console_settings::values(client).await?, keys_work);
    Ok(Some(Needed::SetUp(allowed)))
}

/// Refuses a change to the allowed methods that would leave none (#691).
pub(crate) fn check_change(
    stored: &HashMap<String, Value>,
    key: &str,
    value: &Value,
    keys_work: bool,
) -> Result<(), String> {
    if value != &Value::Bool(false) {
        return Ok(());
    }
    let now = allowed(stored, keys_work);
    match key {
        APPS if !now.key && !keys_work => Err("Security keys cannot work while the console is reached by an IP address, so authenticator apps stay allowed.".into()),
        APPS if !now.key => Err("Allow security keys first: at least one kind of second step stays allowed.".into()),
        KEYS if !now.app => Err("Allow authenticator apps first: at least one kind of second step stays allowed.".into()),
        _ => Ok(()),
    }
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
    /// Ten single-use codes; empty when a method set up earlier made them
    /// already and they stay.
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

/// Confirms the app being set up with `code`; the new recovery codes
/// (none when another method made them already), or `None` when the code
/// is wrong or nothing is being set up.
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
    Ok(confirmed.map(|kept| RecoveryCodes {
        recovery_codes: if kept { codes } else { Vec::new() },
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
