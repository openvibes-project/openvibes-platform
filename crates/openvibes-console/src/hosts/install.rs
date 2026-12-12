//! The Enrollment page's install lines and package (#747).

use axum::{
    extract::{Json, Query, State, rejection::QueryRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::IntoResponse,
};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::http::failure::{Failure, Handled};
use crate::{
    access::guard::authenticated_permission,
    hosts::{
        agent_addresses, agent_package as package,
        agent_package::{PackageError, PackageSpec},
        bundled::{self, Bundled},
    },
    http::headers::no_store,
    http::{
        AuthHttpState,
        problem::{ProblemDetails, problem_response},
    },
};

/// What the platform serves for rule set `set`: its trust line, only when a
/// current, non-retired bundle is signed by a key the set trusts, so agents
/// are never told to fetch what they cannot verify.
pub async fn served_rule_trust(
    client: &platform_store::Client,
    set: &str,
) -> Option<crate::hosts::agent_package::RuleTrust> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use platform_store::rules;
    rules::list(client).await.ok()?.into_iter().find(|row| {
        row.rule_set_id == set && row.current_version.is_some() && row.retired_at.is_none()
    })?;
    let issuer = rules::bundles(client, set)
        .await
        .ok()?
        .into_iter()
        .next()?
        .issuer_key_id;
    let (key, _) = rules::active_trust_keys(client, set)
        .await
        .ok()?
        .into_iter()
        .find(|(_, id)| *id == issuer)?;
    Some(crate::hosts::agent_package::RuleTrust {
        set: set.to_owned(),
        issuer,
        key: URL_SAFE_NO_PAD.encode(key),
    })
}

/// What the lines and the package are made from, for a global
/// `tokens.installer` caller. Both carry the standing token.
struct Install {
    config: std::sync::Arc<crate::AgentInstallConfig>,
    root_cert: String,
    token: Zeroizing<String>,
    rules: Option<package::RuleTrust>,
    alarm_rules: Option<package::RuleTrust>,
    bundled: Option<Bundled>,
    addresses: Vec<String>,
    client: platform_store::Client,
    actor: String,
}

impl Install {
    async fn load(state: &AuthHttpState, headers: &HeaderMap) -> Result<Self, Failure> {
        use platform_store::console_read::AgentScope;
        let (scope, actor) =
            authenticated_permission(state, headers, crate::Permission::TokensInstaller, false)
                .await?;
        if !matches!(scope, AgentScope::Global) {
            return Err(Failure::from(problem_response(ProblemDetails::new(
                StatusCode::FORBIDDEN,
                "permission_denied",
                "Access is not available",
            ))));
        }
        let Some(config) = state.agent_install.clone() else {
            return Err(Failure::from(problem_response(ProblemDetails::not_found(
                "agent_package_not_configured",
                "Set agent_install in console.toml to offer the agent install package",
            ))));
        };
        let root_cert = match tokio::fs::read_to_string(&config.root_cert_file).await {
            Ok(pem) => pem,
            Err(error) => return Err(package_unavailable(&format!("root certificate: {error}"))),
        };
        let client = state.pool.get().await?;
        let token = match platform_store::tokens::live_standing(&client).await? {
            Some((_, secret)) => Zeroizing::new(secret),
            None => {
                return Err(Failure::from(problem_response(ProblemDetails::not_found(
                    "no_standing_token",
                    "There is no standing enrollment token; create one with `openvibes-admin token fleet`",
                ))));
            }
        };
        let rules = served_rule_trust(&client, "baseline").await;
        let alarm_rules = match rules {
            Some(_) => served_rule_trust(&client, "baseline-alarms").await,
            None => None,
        };
        Ok(Self {
            bundled: bundled::release(&config.agent_packages_dir),
            addresses: agent_addresses::offered(&config),
            config,
            root_cert,
            token,
            rules,
            alarm_rules,
            client,
            actor,
        })
    }

    fn spec<'a>(&'a self, address: &'a str) -> PackageSpec<'a> {
        PackageSpec {
            platform: address,
            ingest_port: self.config.ingest_port,
            distribution_port: self.config.distribution_port,
            root_cert_pem: &self.root_cert,
            rules: self.rules.clone(),
            alarm_rules: self.alarm_rules.clone(),
            token: &self.token,
            installer_sha256: self.bundled.as_ref().map(|b| b.installer_sha256.as_str()),
        }
    }

    async fn audit(&self, action: &str) -> Result<(), Failure> {
        platform_store::audit::record(
            &self.client,
            &self.actor,
            action,
            Some("agent_package"),
            "success",
        )
        .await?;
        Ok(())
    }

    /// The install package: one script each for Linux and Windows, the
    /// Windows agent and the CA it checks. Without a bundled MSI, or on a
    /// distribution port the MSI cannot be given, Linux alone.
    fn package(&self, address: &str) -> Result<Vec<u8>, String> {
        let refused = |error: PackageError| format!("{error:?}");
        let spec = self.spec(address);
        let mut files = vec![(
            package::LINUX_NAME.to_owned(),
            0o755,
            package::render(&spec).map_err(refused)?.into_bytes(),
        )];
        if let Some(msi) = self.bundled.as_ref().and_then(|b| b.msi.as_ref())
            && let Some(script) = package::windows_script(&spec, &msi.name).map_err(refused)?
        {
            files.push((package::WINDOWS_NAME.to_owned(), 0o644, script.into_bytes()));
            files.push((msi.name.clone(), 0o644, msi.read()?));
            files.push((
                package::CA_FILE_NAME.to_owned(),
                0o644,
                package::ca_file(&spec).map_err(refused)?.into_bytes(),
            ));
        }
        zipped(&files).map_err(|error| format!("zip: {error}"))
    }
}

/// `(name, mode, contents)` as a zip, stored: the MSI is compressed already.
fn zipped(files: &[(String, u32, Vec<u8>)]) -> zip::result::ZipResult<Vec<u8>> {
    use std::io::Write;
    let now = chrono::Utc::now().naive_utc();
    let made = zip::DateTime::try_from(now).unwrap_or_default();
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, mode, contents) in files {
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored)
            .unix_permissions(*mode)
            .last_modified_time(made);
        zip.start_file(name.as_str(), options)?;
        zip.write_all(contents)?;
    }
    Ok(zip.finish()?.into_inner())
}

/// The package cannot be made from `agent_install` as configured: the root
/// certificate file is unreadable or the spec is refused. Logged with the
/// cause; the caller is told where to look.
fn package_unavailable(cause: &str) -> Failure {
    tracing::error!(cause, "agent install package could not be made");
    Failure::Answer(problem_response(ProblemDetails::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "agent_package_unavailable",
        "The agent install package cannot be made; check agent_install in console.toml",
    )))
}

/// Which address the package's agents connect to.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub(crate) struct PackageQuery {
    /// One of `/api/v1/agent-command`'s addresses; the first when left out.
    address: Option<String>,
}

/// Downloads the install package: a zip that installs and enrolls an agent
/// on Linux and Windows without the internet, the same on every host,
/// carrying the standing fleet token.
#[utoipa::path(get,path="/api/v1/agent-package",tag="enrollment",params(PackageQuery),responses((status=200,description="Install package (zip) carrying the standing fleet token",content_type="application/zip"),(status=400,description="Not an address agents can connect to",body=ProblemDetails),(status=404,description="The package is not configured or there is no standing token",body=ProblemDetails)))]
pub(crate) async fn authenticated_agent_package(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
    query: Result<Query<PackageQuery>, QueryRejection>,
) -> Handled {
    let install = Install::load(&state, &headers).await?;
    let wanted = query.ok().map(|Query(query)| query.address);
    let address = match &wanted {
        Some(None) => install.addresses.first(),
        Some(Some(address)) => install.addresses.iter().find(|a| *a == address),
        None => None,
    };
    let Some(address) = address else {
        return Err(Failure::from(problem_response(ProblemDetails::new(
            StatusCode::BAD_REQUEST,
            "invalid_address",
            "Agents cannot connect to that address; reload the page and choose one of those it shows",
        ))));
    };
    let package = install
        .package(address)
        .map_err(|cause| package_unavailable(&cause))?;
    install.audit("agent_package.downloaded").await?;
    let mut response = package.into_response();
    let response_headers = response.headers_mut();
    response_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/zip"),
    );
    response_headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"openvibes-agent-install.zip\""),
    );
    Ok(no_store(response))
}

/// The addresses agents can connect to, each with its install lines.
#[utoipa::path(get,path="/api/v1/agent-command",tag="enrollment",responses((status=200,description="The addresses agents can connect to and their install lines, carrying the standing fleet token",body=crate::AgentCommandView),(status=404,description="The package is not configured or there is no standing token",body=ProblemDetails)))]
pub(crate) async fn authenticated_agent_command(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
) -> Handled {
    let install = Install::load(&state, &headers).await?;
    let addresses: Result<Vec<_>, PackageError> = install
        .addresses
        .iter()
        .map(|address| {
            let spec = install.spec(address);
            Ok(crate::AgentAddressView {
                address: address.clone(),
                linux: package::linux_line(&spec)?,
                windows: package::windows_line(&spec)?,
            })
        })
        .collect();
    let addresses = addresses.map_err(|error| package_unavailable(&format!("{error:?}")))?;
    install.audit("agent_command.viewed").await?;
    Ok(no_store(
        Json(crate::AgentCommandView {
            package_windows: addresses.iter().all(|a| a.windows.is_some())
                && install.bundled.as_ref().is_some_and(|b| b.msi.is_some()),
            addresses,
            agent_version: install.bundled.map(|b| b.version),
        })
        .into_response(),
    ))
}
