//! The provider's configuration (`/.well-known/openid-configuration` under
//! the issuer) and signing keys (its JWKS), fetched with a short timeout,
//! no redirects and size limits, kept for an hour and fetched again when a
//! token names a key we do not have (at most once a minute).

use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

use serde::Deserialize;

use super::jwt::Jwk;

const TIMEOUT: Duration = Duration::from_secs(10);
const KEEP: Duration = Duration::from_secs(3600);
const REFETCH_AFTER: Duration = Duration::from_secs(60);
const MAX_BYTES: u64 = 512 * 1024;

/// What the provider says about itself, checked.
#[derive(Clone, Debug)]
pub(super) struct Provider {
    pub(super) issuer: String,
    pub(super) authorization_endpoint: String,
    pub(super) token_endpoint: String,
    pub(super) keys: Vec<Jwk>,
    /// It lists S256 among its PKCE methods (PKCE is sent either way).
    pub(super) pkce_listed: bool,
    /// It lists the groups claim among the claims it supports.
    pub(super) groups_listed: Option<bool>,
}

#[derive(Deserialize)]
struct Metadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    code_challenge_methods_supported: Vec<String>,
    #[serde(default)]
    claims_supported: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct KeySet {
    keys: Vec<Jwk>,
}

/// https, or plain http to this machine only (for testing), as SAML's
/// sign-in address.
pub(super) fn allowed_url(url: &str) -> bool {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://").filter(|r| local(r)));
    rest.is_some_and(|r| !r.is_empty() && !r.starts_with('/') && !url.contains(['#', ' ']))
}

fn local(rest: &str) -> bool {
    let host = rest.split(['/', ':']).next().unwrap_or_default();
    matches!(host, "localhost" | "127.0.0.1") || rest.starts_with("[::1]")
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(TIMEOUT))
        .max_redirects(0)
        .build()
        .into()
}

/// GETs `url` as JSON (blocking; call it off the async threads).
fn get_json<T: serde::de::DeserializeOwned>(url: &str, what: &str) -> Result<T, String> {
    let mut response = agent()
        .get(url)
        .header("Accept", "application/json")
        .call()
        .map_err(|error| match error {
            ureq::Error::StatusCode(code) => format!("{what} at {url} answered {code}"),
            other => format!("{what} at {url} cannot be reached: {}", cause(&other, url)),
        })?;
    response
        .body_mut()
        .with_config()
        .limit(MAX_BYTES)
        .read_to_string()
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .ok_or_else(|| format!("{what} at {url} is not valid JSON"))
}

/// Why `url` could not be fetched, in words that point at what to check
/// (#779): DNS, the connection, or the certificate. The library's own text
/// is kept only when the kind is none of these.
fn cause(error: &ureq::Error, url: &str) -> String {
    use rustls::CertificateError as Cert;
    use std::io::ErrorKind;
    let host = url
        .parse::<ureq::http::Uri>()
        .ok()
        .and_then(|u| u.host().map(str::to_owned))
        .unwrap_or_else(|| url.to_owned());
    let dns = || format!("{host} is not found in DNS: check the platform's DNS server");
    match error {
        ureq::Error::HostNotFound => dns(),
        // std reports a failed name lookup only by this text (getaddrinfo).
        ureq::Error::Io(e) if e.to_string().starts_with("failed to lookup address") => dns(),
        ureq::Error::Timeout(ureq::Timeout::Resolve) => {
            format!("the DNS server did not answer for {host}: check the platform's DNS server")
        }
        ureq::Error::Timeout(_) => {
            format!("{host} did not answer within {} seconds", TIMEOUT.as_secs())
        }
        ureq::Error::Io(e) if e.kind() == ErrorKind::ConnectionRefused => {
            format!("{host} refused the connection: check the address and port")
        }
        ureq::Error::Io(e)
            if matches!(
                e.kind(),
                ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable
            ) =>
        {
            format!("there is no route to {host}: check the platform's network")
        }
        ureq::Error::Rustls(rustls::Error::InvalidCertificate(c)) => match c {
            Cert::UnknownIssuer => {
                format!("{host}'s certificate is not signed by an authority the platform trusts")
            }
            Cert::NotValidForName | Cert::NotValidForNameContext { .. } => {
                format!("{host}'s certificate is for another name")
            }
            Cert::Expired | Cert::ExpiredContext { .. } => {
                format!("{host}'s certificate has expired")
            }
            other => format!("{host}'s certificate is not accepted ({other})"),
        },
        ureq::Error::Rustls(e) => format!("TLS with {host} failed ({e})"),
        other => other.to_string(),
    }
}

/// Fetches and checks the provider at `issuer` (blocking).
pub(super) fn fetch(issuer: &str) -> Result<Provider, String> {
    if !allowed_url(issuer) {
        return Err("The issuer must be an https address".into());
    }
    let well_known = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let meta: Metadata = get_json(&well_known, "The OpenID configuration")?;
    // The issuer it names must be the one configured, exactly (OpenID
    // Connect Discovery §4.3): otherwise tokens would be checked against
    // another provider's name.
    if meta.issuer != issuer {
        return Err(format!(
            "The provider calls itself {}, not {issuer}: use its issuer exactly",
            meta.issuer
        ));
    }
    for (name, url) in [
        ("authorization endpoint", &meta.authorization_endpoint),
        ("token endpoint", &meta.token_endpoint),
        ("signing keys (jwks_uri)", &meta.jwks_uri),
    ] {
        if !allowed_url(url) {
            return Err(format!("Its {name} is not an https address: {url}"));
        }
    }
    let keys = fetch_keys(&meta.jwks_uri)?;
    Ok(Provider {
        issuer: meta.issuer,
        authorization_endpoint: meta.authorization_endpoint,
        token_endpoint: meta.token_endpoint,
        keys,
        pkce_listed: meta
            .code_challenge_methods_supported
            .iter()
            .any(|m| m == "S256"),
        groups_listed: meta
            .claims_supported
            .map(|c| c.iter().any(|n| n == "groups")),
    })
}

fn fetch_keys(url: &str) -> Result<Vec<Jwk>, String> {
    let set: KeySet = get_json(url, "The signing keys")?;
    let keys: Vec<Jwk> = set
        .keys
        .into_iter()
        .filter(|k| k.usage.as_deref().is_none_or(|u| u == "sig"))
        .take(32)
        .collect();
    if keys.is_empty() {
        return Err(format!("The provider publishes no signing keys at {url}"));
    }
    Ok(keys)
}

struct Cached {
    issuer: String,
    fetched: Instant,
    provider: Provider,
}

static CACHE: Mutex<Option<Cached>> = Mutex::new(None);

/// The provider at `issuer`: kept for an hour; `fresh_keys` asks for its
/// keys again (a token named one we do not have), at most once a minute.
pub(super) async fn provider(issuer: &str, fresh_keys: bool) -> Result<Provider, String> {
    {
        let cache = CACHE.lock().map_err(|_| "unavailable".to_owned())?;
        if let Some(c) = cache.as_ref().filter(|c| c.issuer == issuer) {
            let age = c.fetched.elapsed();
            if age < KEEP && !(fresh_keys && age >= REFETCH_AFTER) {
                return Ok(c.provider.clone());
            }
        }
    }
    let wanted = issuer.to_owned();
    let provider = tokio::task::spawn_blocking(move || fetch(&wanted))
        .await
        .map_err(|_| "unavailable".to_owned())??;
    if let Ok(mut cache) = CACHE.lock() {
        *cache = Some(Cached {
            issuer: issuer.to_owned(),
            fetched: Instant::now(),
            provider: provider.clone(),
        });
    }
    Ok(provider)
}

/// The words of a passing check (the settings card).
pub(super) fn found(provider: &Provider) -> String {
    let issuer = &provider.issuer;
    let kind = if issuer.contains("/realms/") {
        "Keycloak"
    } else if issuer.contains("login.microsoftonline.com") {
        "Entra ID"
    } else if issuer.contains("accounts.google.com") {
        "Google"
    } else {
        "A provider"
    };
    let keys = match provider.keys.len() {
        1 => "1 signing key".to_owned(),
        n => format!("{n} signing keys"),
    };
    let pkce = if provider.pkce_listed {
        "PKCE supported"
    } else {
        "PKCE not listed (it is sent anyway)"
    };
    let groups = match provider.groups_listed {
        Some(true) => " · it lists a groups claim",
        Some(false) => " · it lists no groups claim: add one (see below)",
        None => "",
    };
    format!("{kind} at {issuer} · {keys} · {pkce}{groups}")
}

#[cfg(test)]
mod tests {
    use std::io::{Error, ErrorKind};

    use super::{allowed_url, cause};

    const URL: &str =
        "https://auth.example:9443/application/o/app/.well-known/openid-configuration";

    #[test]
    fn a_failure_names_its_cause_and_the_host() {
        let lookup =
            Error::other("failed to lookup address information: Name or service not known");
        for (error, want) in [
            (
                ureq::Error::Io(lookup),
                "auth.example is not found in DNS: check the platform's DNS server",
            ),
            (
                ureq::Error::HostNotFound,
                "auth.example is not found in DNS: check the platform's DNS server",
            ),
            (
                ureq::Error::Timeout(ureq::Timeout::Resolve),
                "the DNS server did not answer for auth.example: check the platform's DNS server",
            ),
            (
                ureq::Error::Timeout(ureq::Timeout::Global),
                "auth.example did not answer within 10 seconds",
            ),
            (
                ureq::Error::Io(Error::from(ErrorKind::ConnectionRefused)),
                "auth.example refused the connection: check the address and port",
            ),
            (
                ureq::Error::Io(Error::from(ErrorKind::HostUnreachable)),
                "there is no route to auth.example: check the platform's network",
            ),
            (
                ureq::Error::Rustls(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::UnknownIssuer,
                )),
                "auth.example's certificate is not signed by an authority the platform trusts",
            ),
            (
                ureq::Error::Rustls(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::NotValidForName,
                )),
                "auth.example's certificate is for another name",
            ),
            (
                ureq::Error::Rustls(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::Expired,
                )),
                "auth.example's certificate has expired",
            ),
        ] {
            assert_eq!(cause(&error, URL), want);
        }
    }

    #[test]
    fn only_https_or_this_machine() {
        assert!(allowed_url("https://id.example.com/realms/lime"));
        assert!(allowed_url("http://localhost:8080/realms/test"));
        assert!(allowed_url("http://127.0.0.1:9000"));
        assert!(!allowed_url("http://id.example.com"));
        assert!(!allowed_url("http://localhost.evil.com"));
        assert!(!allowed_url("ftp://id.example.com"));
        assert!(!allowed_url("https://"));
        assert!(!allowed_url("https://id.example.com/#x"));
    }
}
