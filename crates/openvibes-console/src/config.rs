use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

use platform_config::{MAX_TRUSTED_PROXIES, TrustedProxy};
use serde::Deserialize;

use crate::ConsoleError;

/// Public-listener transport selected by the operator.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ConsoleTransportMode {
    /// Loopback-only cleartext mode for local development.
    #[default]
    Development,
    /// TLS 1.3 terminates in the console process.
    DirectTls,
    /// Cleartext loopback TCP or Unix socket upstream behind trusted proxies.
    ReverseProxy,
}

/// Strict configuration for the console public and health listeners.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleConfig {
    /// TCP listener for development, direct TLS, or TCP proxy mode; unused with a Unix socket.
    pub development_listen: SocketAddr,
    /// Separate loopback-only process health listener.
    pub health_listen: SocketAddr,
    /// Explicit public listener transport.
    #[serde(default)]
    pub transport_mode: ConsoleTransportMode,
    /// Optional PostgreSQL pool URL; when paired, enables local C3 authentication.
    #[serde(default)]
    pub database_url: Option<String>,
    /// Canonical HTTP origin on loopback for local authentication development.
    #[serde(default)]
    pub public_origin: Option<String>,
    /// Absolute PEM server certificate chain for direct TLS 1.3.
    #[serde(default)]
    pub server_certificate_file: Option<PathBuf>,
    /// Absolute PEM server private key for direct TLS 1.3.
    #[serde(default)]
    pub server_key_file: Option<PathBuf>,
    /// Reverse proxies whose `X-Forwarded-For` is believed: addresses or
    /// networks. With direct TLS anyone else may connect too, as themselves;
    /// in reverse-proxy mode only these may, and all must be loopback.
    #[serde(default)]
    pub trusted_proxy_addresses: Vec<TrustedProxy>,
    /// Absolute Unix socket path used instead of `development_listen` in proxy mode.
    #[serde(default)]
    pub unix_socket_file: Option<PathBuf>,
    /// Exact Unix effective UIDs allowed to connect to `unix_socket_file`.
    #[serde(default)]
    pub trusted_proxy_uids: Vec<u32>,
    /// Optional assistant, backed by your own model server or a provider's API. Omitted or disabled means no model connection.
    #[serde(default)]
    pub assistant: Option<platform_assistant::AssistantConfig>,
    /// Lets the About page ask GitHub for the latest release. Turn off on
    /// hosts that must make no outbound connections.
    #[serde(default = "default_update_check")]
    pub update_check: bool,
    /// Where agents reach this platform, for the agent install package the
    /// console generates. Omitted: the package is not offered.
    #[serde(default)]
    pub agent_install: Option<AgentInstallConfig>,
}

/// Settings for the agent install package.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AgentInstallConfig {
    /// This platform's name or address. An address is offered first; a name
    /// only when the certificate holds no address agents can use.
    pub platform: String,
    /// Agent port (default 18423).
    #[serde(default = "default_ingest_port")]
    pub ingest_port: u16,
    /// Rule distribution port (default 18424).
    #[serde(default = "default_distribution_port")]
    pub distribution_port: u16,
    /// The root certificate agents will trust.
    #[serde(default = "default_root_cert")]
    pub root_cert_file: PathBuf,
    /// The agent server's certificate: the addresses in it are the ones
    /// agents can connect to (decision #766).
    #[serde(default = "default_agent_server_cert")]
    pub server_certificate_file: PathBuf,
    /// The agent packages this platform release carries (decision #706),
    /// where the `openvibes-distribution` RPM installs them.
    #[serde(default = "default_agent_packages_dir")]
    pub agent_packages_dir: PathBuf,
}

fn default_agent_packages_dir() -> PathBuf {
    PathBuf::from("/usr/share/openvibes/agent-packages")
}

fn default_ingest_port() -> u16 {
    18423
}

fn default_distribution_port() -> u16 {
    18424
}

fn default_root_cert() -> PathBuf {
    PathBuf::from("/etc/openvibes/pki/root.crt")
}

fn default_agent_server_cert() -> PathBuf {
    PathBuf::from("/etc/openvibes/tls/ingest.crt")
}

fn default_update_check() -> bool {
    true
}

impl fmt::Debug for ConsoleConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConsoleConfig")
            .field("development_listen", &self.development_listen)
            .field("health_listen", &self.health_listen)
            .field("transport_mode", &self.transport_mode)
            .field(
                "database_url",
                &self.database_url.as_ref().map(|_| "[REDACTED]"),
            )
            .field("public_origin", &self.public_origin)
            .field("server_certificate_file", &self.server_certificate_file)
            .field("server_key_file", &self.server_key_file)
            .field("trusted_proxy_addresses", &self.trusted_proxy_addresses)
            .field("unix_socket_file", &self.unix_socket_file)
            .field("trusted_proxy_uids", &self.trusted_proxy_uids)
            .field(
                "assistant",
                &self.assistant.as_ref().map(|_| "[CONFIGURED]"),
            )
            .field("update_check", &self.update_check)
            .field("agent_install", &self.agent_install)
            .finish()
    }
}

impl ConsoleConfig {
    /// Rejects unsafe transport combinations and shared public/health binds.
    pub fn validate(&self) -> Result<(), ConsoleError> {
        if let Some(config) = self.assistant.as_ref().filter(|config| config.enabled) {
            let assistant = config.validate().map_err(|_| ConsoleError::Config)?;
            if assistant.enabled
                && assistant.backend.as_ref().is_some_and(|backend| {
                    backend.location == platform_assistant::Location::External
                        || backend.proxy_url.is_some()
                })
                || !config.backend.as_ref().is_some_and(private_backend_url)
            {
                return Err(ConsoleError::Config);
            }
        }
        let tls_configured = self.transport_mode == ConsoleTransportMode::DirectTls;
        let tls_paths_valid = match (&self.server_certificate_file, &self.server_key_file) {
            (None, None) if !tls_configured => true,
            (Some(certificate), Some(key))
                if tls_configured && certificate.is_absolute() && key.is_absolute() =>
            {
                true
            }
            _ => false,
        };
        let proxy_mode = self.transport_mode == ConsoleTransportMode::ReverseProxy;
        let proxy_addresses_valid = if proxy_mode {
            let tcp_valid = !self.trusted_proxy_addresses.is_empty()
                && self.trusted_proxy_addresses.len() <= MAX_TRUSTED_PROXIES
                && self
                    .trusted_proxy_addresses
                    .iter()
                    .all(TrustedProxy::is_loopback)
                && self.unix_socket_file.is_none()
                && self.trusted_proxy_uids.is_empty();
            let unix_valid = self.trusted_proxy_addresses.is_empty()
                && self
                    .unix_socket_file
                    .as_ref()
                    .is_some_and(|path| path.is_absolute())
                && !self.trusted_proxy_uids.is_empty()
                && self.trusted_proxy_uids.len() <= 64
                && self
                    .trusted_proxy_uids
                    .iter()
                    .collect::<std::collections::HashSet<_>>()
                    .len()
                    == self.trusted_proxy_uids.len();
            tcp_valid || unix_valid
        } else {
            // With direct TLS, proxies on other machines (#749).
            (self.trusted_proxy_addresses.is_empty()
                || tls_configured && self.trusted_proxy_addresses.len() <= MAX_TRUSTED_PROXIES)
                && self.unix_socket_file.is_none()
                && self.trusted_proxy_uids.is_empty()
        };
        if !tls_paths_valid
            || !proxy_addresses_valid
            || !self.health_listen.ip().is_loopback()
            || (self.unix_socket_file.is_none() && self.development_listen == self.health_listen)
            || (self.transport_mode != ConsoleTransportMode::DirectTls
                && self.unix_socket_file.is_none()
                && !self.development_listen.ip().is_loopback())
        {
            return Err(ConsoleError::Config);
        }
        match (&self.database_url, &self.public_origin) {
            (None, None) if self.transport_mode == ConsoleTransportMode::Development => {}
            (Some(database_url), Some(public_origin))
                if !database_url.trim().is_empty()
                    && match self.transport_mode {
                        ConsoleTransportMode::Development => valid_local_origin(public_origin),
                        ConsoleTransportMode::DirectTls | ConsoleTransportMode::ReverseProxy => {
                            valid_public_origin(public_origin)
                                && public_origin.starts_with("https://")
                        }
                    } => {}
            _ => return Err(ConsoleError::Config),
        }
        Ok(())
    }
}

fn private_backend_url(backend: &platform_assistant::BackendConfig) -> bool {
    let Some((_, remainder)) = backend.url.split_once("://") else {
        return false;
    };
    let authority = remainder.split('/').next().unwrap_or_default();
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or_default()
    };
    let Ok(address) = host.parse::<IpAddr>() else {
        return false;
    };
    match address {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local(),
    }
}

pub(crate) fn valid_public_origin(origin: &str) -> bool {
    let Ok(uri) = origin.parse::<axum::http::Uri>() else {
        return false;
    };
    let Some(scheme) = uri.scheme_str() else {
        return false;
    };
    let Some(authority) = uri.authority() else {
        return false;
    };
    let Some((_, raw_authority)) = origin.split_once("://") else {
        return false;
    };
    if raw_authority.contains(['/', '?', '#'])
        || uri
            .path_and_query()
            .is_some_and(|path| path.as_str() != "/")
        || authority.as_str().contains('@')
        || origin != origin.to_ascii_lowercase()
    {
        return false;
    }
    match scheme {
        "https" => true,
        "http" => loopback_host(authority.as_str()),
        _ => false,
    }
}

fn valid_local_origin(origin: &str) -> bool {
    if !valid_public_origin(origin) {
        return false;
    }
    origin.parse::<axum::http::Uri>().ok().is_some_and(|uri| {
        uri.scheme_str() == Some("http")
            && uri
                .authority()
                .is_some_and(|authority| loopback_host(authority.as_str()))
    })
}

fn loopback_host(host: &str) -> bool {
    let name = match host.strip_prefix('[') {
        Some(rest) => rest.split_once(']').map_or("", |(name, _)| name),
        None => host.rsplit_once(':').map_or(host, |(name, _)| name),
    };
    name.eq_ignore_ascii_case("localhost") || name == "127.0.0.1" || name == "::1"
}

/// Loads and validates a C0 console configuration file.
pub fn load_config(path: &Path) -> Result<ConsoleConfig, ConsoleError> {
    let config: ConsoleConfig = platform_config::load(path).map_err(|_| ConsoleError::Config)?;
    config.validate()?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::{ConsoleConfig, ConsoleTransportMode};

    #[test]
    fn accepts_separate_loopback_listeners() {
        let config = ConsoleConfig {
            development_listen: "127.0.0.1:8443".parse().unwrap(),
            health_listen: "127.0.0.1:18481".parse().unwrap(),
            transport_mode: ConsoleTransportMode::Development,
            database_url: None,
            public_origin: None,
            server_certificate_file: None,
            server_key_file: None,
            trusted_proxy_addresses: vec![],
            unix_socket_file: None,
            trusted_proxy_uids: vec![],
            assistant: None,
            update_check: true,
            agent_install: None,
        };

        assert!(config.validate().is_ok());
    }

    #[test]
    fn rejects_exposed_or_shared_listeners() {
        for config in [
            ConsoleConfig {
                development_listen: "0.0.0.0:8443".parse().unwrap(),
                health_listen: "127.0.0.1:18481".parse().unwrap(),
                transport_mode: ConsoleTransportMode::Development,
                database_url: None,
                public_origin: None,
                server_certificate_file: None,
                server_key_file: None,
                trusted_proxy_addresses: vec![],
                unix_socket_file: None,
                trusted_proxy_uids: vec![],
                assistant: None,
                update_check: true,
                agent_install: None,
            },
            ConsoleConfig {
                development_listen: "127.0.0.1:8443".parse().unwrap(),
                health_listen: "[::]:18481".parse().unwrap(),
                transport_mode: ConsoleTransportMode::Development,
                database_url: None,
                public_origin: None,
                server_certificate_file: None,
                server_key_file: None,
                trusted_proxy_addresses: vec![],
                unix_socket_file: None,
                trusted_proxy_uids: vec![],
                assistant: None,
                update_check: true,
                agent_install: None,
            },
            ConsoleConfig {
                development_listen: "127.0.0.1:8443".parse().unwrap(),
                health_listen: "127.0.0.1:8443".parse().unwrap(),
                transport_mode: ConsoleTransportMode::Development,
                database_url: None,
                public_origin: None,
                server_certificate_file: None,
                server_key_file: None,
                trusted_proxy_addresses: vec![],
                unix_socket_file: None,
                trusted_proxy_uids: vec![],
                assistant: None,
                update_check: true,
                agent_install: None,
            },
        ] {
            assert!(config.validate().is_err());
        }
    }

    #[test]
    fn authentication_config_is_paired_redacted_and_loopback_safe() {
        let valid = ConsoleConfig {
            development_listen: "127.0.0.1:8443".parse().unwrap(),
            health_listen: "127.0.0.1:18481".parse().unwrap(),
            transport_mode: ConsoleTransportMode::Development,
            database_url: Some("postgresql://user:secret@localhost/console".into()),
            public_origin: Some("http://localhost:8443".into()),
            server_certificate_file: None,
            server_key_file: None,
            trusted_proxy_addresses: vec![],
            unix_socket_file: None,
            trusted_proxy_uids: vec![],
            assistant: None,
            update_check: true,
            agent_install: None,
        };
        assert!(valid.validate().is_ok());
        assert!(!format!("{valid:?}").contains("secret"));

        // A proxy on another machine: with direct TLS only (#749).
        let proxied = ConsoleConfig {
            trusted_proxy_addresses: vec!["192.168.1.20".parse().unwrap()],
            ..valid.clone()
        };
        assert!(proxied.validate().is_err());
        let direct = ConsoleConfig {
            transport_mode: ConsoleTransportMode::DirectTls,
            public_origin: Some("https://vibes.example.com".into()),
            server_certificate_file: Some("/tls/crt".into()),
            server_key_file: Some("/tls/key".into()),
            ..proxied.clone()
        };
        assert!(direct.validate().is_ok());
        let cleartext = ConsoleConfig {
            transport_mode: ConsoleTransportMode::ReverseProxy,
            public_origin: Some("https://vibes.example.com".into()),
            ..proxied
        };
        assert!(cleartext.validate().is_err());

        let invalid = ConsoleConfig {
            database_url: Some("postgresql://localhost/console".into()),
            public_origin: None,
            ..valid.clone()
        };
        assert!(invalid.validate().is_err());
        for origin in [
            "null",
            "http://console.example",
            "https://console.example/path",
        ] {
            let invalid = ConsoleConfig {
                database_url: Some("postgresql://localhost/console".into()),
                public_origin: Some(origin.into()),
                ..valid.clone()
            };
            assert!(invalid.validate().is_err());
        }
    }
}
