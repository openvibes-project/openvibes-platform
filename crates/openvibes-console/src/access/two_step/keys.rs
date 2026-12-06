//! Security keys and passkeys (WebAuthn, through webauthn-rs) as a second
//! step: adding one and signing in with one. The relying party is the
//! console's public origin; WebAuthn does not work when that is an IP
//! address, so keys are then unavailable (apps still work). Keys are
//! second factors after the password: user verification is preferred, not
//! required, and nothing needs to live on the key (not discoverable).

use chrono::{Duration, Utc};
use platform_store::{Client, StoreError, console_security_keys};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;
use webauthn_rs::prelude::{
    PublicKeyCredential, RegisterPublicKeyCredential, SecurityKey as Credential,
    SecurityKeyAuthentication, SecurityKeyRegistration, Url, Uuid, Webauthn, WebauthnBuilder,
};

use crate::http::AuthHttpState;

/// How long the browser has to answer a challenge.
const CEREMONY_SECONDS: i64 = 120;

/// The console's WebAuthn relying party, or `None` when keys cannot work
/// here: no valid public origin, or one that is an IP address.
pub(crate) fn webauthn(state: &AuthHttpState) -> Option<Webauthn> {
    if !state.public_origin_valid {
        return None;
    }
    relying_party(&state.public_origin)
}

fn relying_party(origin: &str) -> Option<Webauthn> {
    let url = Url::parse(origin).ok()?;
    let host = url.host_str()?;
    if host.starts_with('[') || host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    WebauthnBuilder::new(host, &url)
        .ok()?
        .rp_name("OpenVIBES")
        .build()
        .ok()
}

/// A key to add: its name, and the browser's answer to the challenge.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewKeyRequest {
    /// What its owner calls it, 1 to 64 characters.
    #[schema(max_length = 64)]
    pub name: String,
    /// `navigator.credentials.create()`'s answer, as JSON
    /// (`PublicKeyCredential.toJSON()`).
    #[schema(value_type = Object)]
    pub credential: RegisterPublicKeyCredential,
}

/// The browser's answer to a sign-in challenge.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct KeyAnswer {
    /// `navigator.credentials.get()`'s answer, as JSON.
    #[schema(value_type = Object)]
    pub credential: PublicKeyCredential,
}

/// One of your keys, as the dialog lists it.
#[derive(Serialize, ToSchema)]
pub(crate) struct KeyView {
    pub key_id: String,
    pub name: String,
    /// RFC 3339.
    pub created_at: String,
    /// RFC 3339; null until it signs you in.
    pub last_used_at: Option<String>,
}

/// How adding a key went.
pub(crate) enum Added {
    /// Added; the recovery codes when it is the first method (else empty).
    Codes(Vec<String>),
    /// The browser's answer did not verify, or the challenge is gone.
    Failed,
    /// That key is registered already.
    Duplicate,
}

/// The name as kept: trimmed, 1 to 64 characters, no control characters.
pub(crate) fn clean_name(name: &str) -> Option<String> {
    let name = name.trim();
    let fits = (1..=64).contains(&name.chars().count()) && !name.chars().any(char::is_control);
    fits.then(|| name.to_owned())
}

fn credentials(keys: &[console_security_keys::SecurityKey]) -> Vec<(String, Credential)> {
    keys.iter()
        .filter_map(|k| {
            serde_json::from_value(k.credential.clone())
                .ok()
                .map(|c| (k.key_id.clone(), c))
        })
        .collect()
}

fn failed<E>(_: E) -> StoreError {
    StoreError::Query
}

/// Starts adding a key for `user_id`: the options for
/// `navigator.credentials.create()`; their own keys are excluded.
pub(crate) async fn start_add(
    client: &Client,
    webauthn: &Webauthn,
    user_id: &str,
    username: &str,
    display_name: &str,
) -> Result<Value, StoreError> {
    let id = Uuid::parse_str(user_id).map_err(failed)?;
    let keys = console_security_keys::keys(client, user_id).await?;
    let exclude = credentials(&keys)
        .into_iter()
        .map(|(_, c)| c.cred_id().clone())
        .collect();
    let (options, registration) = webauthn
        .start_securitykey_registration(id, username, display_name, Some(exclude), None, None)
        .map_err(failed)?;
    let state = serde_json::to_value(&registration).map_err(failed)?;
    let expires = Utc::now() + Duration::seconds(CEREMONY_SECONDS);
    console_security_keys::put_ceremony(client, user_id, "add", &state, expires).await?;
    let mut options = serde_json::to_value(options).map_err(failed)?;
    without_cred_protect(&mut options);
    Ok(options)
}

/// Drops the `credProtect` request ("user verification required") from
/// the creation options: with user verification only preferred, Chromium
/// refuses the pair outright (#704). webauthn-rs asks for it only
/// opportunistically, and every sign-in's signature is checked regardless.
fn without_cred_protect(options: &mut Value) {
    if let Some(extensions) = options
        .pointer_mut("/publicKey/extensions")
        .and_then(Value::as_object_mut)
    {
        extensions.remove("credentialProtectionPolicy");
        extensions.remove("enforceCredentialProtectionPolicy");
    }
}

/// Finishes adding a key from the browser's answer.
pub(crate) async fn finish_add(
    client: &mut Client,
    webauthn: &Webauthn,
    user_id: &str,
    name: &str,
    answer: &RegisterPublicKeyCredential,
) -> Result<Added, StoreError> {
    let now = Utc::now();
    let Some(state) = console_security_keys::take_ceremony(client, user_id, "add", now).await?
    else {
        return Ok(Added::Failed);
    };
    let Ok(registration) = serde_json::from_value::<SecurityKeyRegistration>(state) else {
        return Ok(Added::Failed);
    };
    let Ok(credential) = webauthn.finish_securitykey_registration(answer, &registration) else {
        return Ok(Added::Failed);
    };
    let record = serde_json::to_value(&credential).map_err(failed)?;
    let (codes, hashes) = super::recovery::new_codes().ok_or(StoreError::Query)?;
    let added = console_security_keys::add_key(
        client,
        &console_security_keys::NewKey {
            user_id,
            name,
            credential_id: credential.cred_id().as_ref(),
            credential: &record,
            codes: &hashes,
            now,
        },
    )
    .await?;
    Ok(match added {
        console_security_keys::Added::WithCodes => Added::Codes(codes),
        console_security_keys::Added::Added => Added::Codes(Vec::new()),
        console_security_keys::Added::Duplicate => Added::Duplicate,
    })
}

/// Starts a sign-in with one of `user_id`'s keys: the options for
/// `navigator.credentials.get()`, or `None` without keys.
pub(crate) async fn start_sign_in(
    client: &Client,
    webauthn: &Webauthn,
    user_id: &str,
) -> Result<Option<Value>, StoreError> {
    let keys = console_security_keys::keys(client, user_id).await?;
    let known: Vec<Credential> = credentials(&keys).into_iter().map(|(_, c)| c).collect();
    if known.is_empty() {
        return Ok(None);
    }
    let (options, authentication) = webauthn
        .start_securitykey_authentication(&known)
        .map_err(failed)?;
    let state = serde_json::to_value(&authentication).map_err(failed)?;
    let expires = Utc::now() + Duration::seconds(CEREMONY_SECONDS);
    console_security_keys::put_ceremony(client, user_id, "sign_in", &state, expires).await?;
    serde_json::to_value(options).map(Some).map_err(failed)
}

/// Whether the browser's answer passes the sign-in started for `user_id`;
/// the key's last use (and signature counter) is kept.
pub(crate) async fn finish_sign_in(
    client: &Client,
    webauthn: &Webauthn,
    user_id: &str,
    answer: &PublicKeyCredential,
) -> Result<bool, StoreError> {
    let now = Utc::now();
    let Some(state) = console_security_keys::take_ceremony(client, user_id, "sign_in", now).await?
    else {
        return Ok(false);
    };
    let Ok(authentication) = serde_json::from_value::<SecurityKeyAuthentication>(state) else {
        return Ok(false);
    };
    let Ok(result) = webauthn.finish_securitykey_authentication(answer, &authentication) else {
        return Ok(false);
    };
    let keys = console_security_keys::keys(client, user_id).await?;
    let Some((key_id, mut credential)) = credentials(&keys)
        .into_iter()
        .find(|(_, c)| c.cred_id() == result.cred_id())
    else {
        return Ok(false);
    };
    let changed = credential.update_credential(&result) == Some(true);
    let record = if changed {
        Some(serde_json::to_value(&credential).map_err(failed)?)
    } else {
        None
    };
    console_security_keys::key_used(client, user_id, &key_id, record.as_ref(), now).await?;
    Ok(true)
}

/// The keys as the dialog lists them.
pub(crate) fn views(keys: Vec<console_security_keys::SecurityKey>) -> Vec<KeyView> {
    keys.into_iter()
        .map(|k| KeyView {
            key_id: k.key_id,
            name: k.name,
            created_at: k.created_at.to_rfc3339(),
            last_used_at: k.last_used_at.map(|t| t.to_rfc3339()),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{clean_name, relying_party};

    #[test]
    fn keys_need_a_name_not_an_address() {
        assert!(relying_party("https://console.example.test").is_some());
        assert!(relying_party("https://console.example.test:8443").is_some());
        assert!(relying_party("http://localhost:8443").is_some());
        assert!(relying_party("https://192.168.1.10").is_none());
        assert!(relying_party("https://[fd00::1]:8443").is_none());
    }

    #[test]
    fn chromium_gets_no_cred_protect_request() {
        let webauthn = relying_party("https://console.example.test").unwrap();
        let id = webauthn_rs::prelude::Uuid::nil();
        let (options, _) = webauthn
            .start_securitykey_registration(id, "ann", "Ann", None, None, None)
            .unwrap();
        let mut options = serde_json::to_value(options).unwrap();
        let extensions = &options["publicKey"]["extensions"];
        assert!(
            extensions.get("credentialProtectionPolicy").is_some(),
            "the library asks for it"
        );
        super::without_cred_protect(&mut options);
        let extensions = &options["publicKey"]["extensions"];
        assert!(extensions.get("credentialProtectionPolicy").is_none());
        assert!(
            extensions
                .get("enforceCredentialProtectionPolicy")
                .is_none()
        );
        assert_eq!(extensions["credProps"], true, "the rest stays");
    }

    #[test]
    fn names_are_trimmed_and_bounded() {
        assert_eq!(
            clean_name("  YubiKey 5 (blue) "),
            Some("YubiKey 5 (blue)".into())
        );
        assert_eq!(clean_name(""), None);
        assert_eq!(clean_name("   "), None);
        assert_eq!(clean_name("a\nb"), None);
        assert_eq!(clean_name(&"k".repeat(64)).map(|n| n.len()), Some(64));
        assert_eq!(clean_name(&"k".repeat(65)), None);
    }
}
