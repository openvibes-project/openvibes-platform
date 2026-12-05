//! The ID token check (#690): a compact JWS signed with one of the
//! provider's keys (RS256/384/512, PS256, ES256/384, EdDSA; never `none`,
//! never an HMAC), then its claims: issuer, audience (and `azp` when there
//! are several), expiry, issued-at and not-before with a small clock skew,
//! and the nonce this sign-in sent. Whatever is wrong gives one fixed
//! reason word for the audit log.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use serde::Deserialize;
use serde_json::{Map, Value};

/// How far the provider's clock may be from ours.
const SKEW_SECONDS: i64 = 120;
/// An ID token is small; anything larger is refused before parsing.
pub(super) const MAX_TOKEN_BYTES: usize = 64 * 1024;

/// One key from the provider's JWKS.
#[derive(Clone, Debug, Deserialize)]
pub(super) struct Jwk {
    pub(super) kty: String,
    #[serde(default)]
    pub(super) kid: Option<String>,
    #[serde(default)]
    pub(super) alg: Option<String>,
    #[serde(default, rename = "use")]
    pub(super) usage: Option<String>,
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

/// What the token must match.
pub(super) struct Expected<'a> {
    pub(super) issuer: &'a str,
    pub(super) client_id: &'a str,
    pub(super) nonce: &'a str,
    /// Now, seconds since the epoch.
    pub(super) now: i64,
}

fn b64(part: &str) -> Result<Vec<u8>, &'static str> {
    URL_SAFE_NO_PAD.decode(part).map_err(|_| "invalid_token")
}

/// Whether `key` may check `alg`: its type and curve fit, and its own
/// `alg` and `use`, when given, agree.
fn fits(key: &Jwk, alg: &str) -> bool {
    let kind = match alg {
        "RS256" | "RS384" | "RS512" | "PS256" => key.kty == "RSA",
        "ES256" => key.kty == "EC" && key.crv.as_deref() == Some("P-256"),
        "ES384" => key.kty == "EC" && key.crv.as_deref() == Some("P-384"),
        "EdDSA" => key.kty == "OKP" && key.crv.as_deref() == Some("Ed25519"),
        _ => false,
    };
    kind && key.alg.as_deref().is_none_or(|a| a == alg)
        && key.usage.as_deref().is_none_or(|u| u == "sig")
}

fn verify_with(key: &Jwk, alg: &str, message: &[u8], sig: &[u8]) -> Result<(), &'static str> {
    let part = |v: &Option<String>| v.as_deref().ok_or("invalid_key").and_then(b64);
    let ok = match alg {
        "RS256" | "RS384" | "RS512" | "PS256" => {
            let params: &signature::RsaParameters = match alg {
                "RS256" => &signature::RSA_PKCS1_2048_8192_SHA256,
                "RS384" => &signature::RSA_PKCS1_2048_8192_SHA384,
                "RS512" => &signature::RSA_PKCS1_2048_8192_SHA512,
                _ => &signature::RSA_PSS_2048_8192_SHA256,
            };
            let (n, e) = (part(&key.n)?, part(&key.e)?);
            RsaPublicKeyComponents { n: &n, e: &e }
                .verify(params, message, sig)
                .is_ok()
        }
        "ES256" | "ES384" => {
            let params = if alg == "ES256" {
                &signature::ECDSA_P256_SHA256_FIXED
            } else {
                &signature::ECDSA_P384_SHA384_FIXED
            };
            let point = [vec![4], part(&key.x)?, part(&key.y)?].concat();
            UnparsedPublicKey::new(params, point)
                .verify(message, sig)
                .is_ok()
        }
        "EdDSA" => UnparsedPublicKey::new(&signature::ED25519, part(&key.x)?)
            .verify(message, sig)
            .is_ok(),
        _ => false,
    };
    if ok { Ok(()) } else { Err("bad_signature") }
}

/// The key the header names (`kid`), or the only one that fits; `None`
/// when no key can check it, which may mean the provider rotated its keys.
pub(super) fn key_for<'a>(token: &str, keys: &'a [Jwk]) -> Result<Option<&'a Jwk>, &'static str> {
    let header = token.split('.').next().ok_or("invalid_token")?;
    let header: Header = serde_json::from_slice(&b64(header)?).map_err(|_| "invalid_token")?;
    let mut fitting = keys.iter().filter(|k| fits(k, &header.alg));
    Ok(match &header.kid {
        Some(kid) => fitting.find(|k| k.kid.as_deref() == Some(kid)),
        None => {
            let first = fitting.next();
            if fitting.next().is_some() {
                None
            } else {
                first
            }
        }
    })
}

fn seconds(claims: &Map<String, Value>, name: &str) -> Option<i64> {
    claims.get(name).and_then(Value::as_i64)
}

/// Checks `token` against `key` and `expected`: its claims.
pub(super) fn verify(
    token: &str,
    key: &Jwk,
    expected: &Expected<'_>,
) -> Result<Map<String, Value>, &'static str> {
    if token.len() > MAX_TOKEN_BYTES {
        return Err("invalid_token");
    }
    let mut parts = token.split('.');
    let (Some(head), Some(body), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("invalid_token");
    };
    let header: Header = serde_json::from_slice(&b64(head)?).map_err(|_| "invalid_token")?;
    // `none` and HMAC never fit a key: refused here.
    if !fits(key, &header.alg) {
        return Err("bad_algorithm");
    }
    let message = format!("{head}.{body}");
    verify_with(key, &header.alg, message.as_bytes(), &b64(sig)?)?;
    let claims: Map<String, Value> =
        serde_json::from_slice(&b64(body)?).map_err(|_| "invalid_token")?;
    if claims.get("iss").and_then(Value::as_str) != Some(expected.issuer) {
        return Err("wrong_issuer");
    }
    let audiences: Vec<&str> = match claims.get("aud") {
        Some(Value::String(one)) => vec![one.as_str()],
        Some(Value::Array(many)) => many.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    if !audiences.contains(&expected.client_id) {
        return Err("wrong_audience");
    }
    let azp = claims.get("azp").and_then(Value::as_str);
    if (audiences.len() > 1 || azp.is_some()) && azp != Some(expected.client_id) {
        return Err("wrong_audience");
    }
    let now = expected.now;
    match seconds(&claims, "exp") {
        Some(exp) if exp + SKEW_SECONDS > now => {}
        _ => return Err("expired"),
    }
    if seconds(&claims, "iat").is_none_or(|iat| iat > now + SKEW_SECONDS)
        || seconds(&claims, "nbf").is_some_and(|nbf| nbf > now + SKEW_SECONDS)
    {
        return Err("not_yet_valid");
    }
    if claims.get("nonce").and_then(Value::as_str) != Some(expected.nonce) {
        return Err("wrong_nonce");
    }
    match claims.get("sub").and_then(Value::as_str) {
        Some(sub) if !sub.is_empty() && sub.len() <= 255 => Ok(claims),
        _ => Err("invalid_token"),
    }
}

#[cfg(test)]
#[path = "jwt_tests.rs"]
mod tests;
