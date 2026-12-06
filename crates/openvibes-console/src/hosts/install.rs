//! The agent install package and command.

use axum::{
    extract::{Json, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::IntoResponse,
};
use zeroize::Zeroizing;

use crate::http::failure::{Failure, Handled};
use crate::{
    access::guard::authenticated_permission,
    http::headers::no_store,
    http::{
        AuthHttpState,
        problem::{ProblemDetails, problem_response},
    },
};

/// What the platform serves for rule set `set`: its trust line, only when a
/// current, non-retired bundle is signed by a key the set trusts, so agents
/// are never told to fetch what they cannot verify.
async fn served_rule_trust(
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

/// The agent install spec for a global `tokens.installer` caller, built into
/// `T` by `build`, the hand-out audited as `action`. The package and the
/// command both carry the standing token.
async fn with_install_spec<T>(
    state: &AuthHttpState,
    headers: &HeaderMap,
    action: &str,
    build: impl FnOnce(
        &crate::hosts::agent_package::PackageSpec<'_>,
    ) -> Result<T, crate::hosts::agent_package::PackageError>,
) -> Result<T, Failure> {
    use platform_store::console_read::AgentScope;
    let (scope, actor) =
        authenticated_permission(state, headers, crate::Permission::TokensInstaller, false).await?;
    if !matches!(scope, AgentScope::Global) {
        return Err(Failure::from(problem_response(ProblemDetails::new(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "Access is not available",
        ))));
    }
    let Some(config) = state.agent_install.as_deref() else {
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
    let built = build(&crate::hosts::agent_package::PackageSpec {
        platform: &config.platform,
        ingest_port: config.ingest_port,
        distribution_port: config.distribution_port,
        root_cert_pem: &root_cert,
        rules,
        alarm_rules,
        token: &token,
    })
    .map_err(|error| package_unavailable(&format!("{error:?}")))?;
    platform_store::audit::record(&client, &actor, action, Some("agent_package"), "success")
        .await?;
    Ok(built)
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

/// Downloads the agent install package: one script that installs and enrolls
/// an agent, the same on every host, carrying the standing fleet token.
#[utoipa::path(get,path="/api/v1/agent-package",tag="enrollment",responses((status=200,description="Install script (text/x-shellscript) carrying the standing fleet token",content_type="text/x-shellscript"),(status=404,description="The package is not configured or there is no standing token",body=ProblemDetails)))]
pub(crate) async fn authenticated_agent_package(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
) -> Handled {
    let script = with_install_spec(
        &state,
        &headers,
        "agent_package.downloaded",
        crate::hosts::agent_package::render,
    )
    .await?;
    let mut response = script.into_response();
    let response_headers = response.headers_mut();
    response_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/x-shellscript; charset=utf-8"),
    );
    response_headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"openvibes-agent-install.sh\""),
    );
    Ok(no_store(response))
}

/// The one-line agent install command to copy (install walkthrough,
/// 2026-10-08): what `openvibes-admin agent command` prints.
#[utoipa::path(get,path="/api/v1/agent-command",tag="enrollment",responses((status=200,description="The install command, carrying the standing fleet token",body=crate::AgentCommandView),(status=404,description="The package is not configured or there is no standing token",body=ProblemDetails)))]
pub(crate) async fn authenticated_agent_command(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
) -> Handled {
    let (command, windows) = with_install_spec(&state, &headers, "agent_command.viewed", |spec| {
        Ok((
            crate::hosts::agent_package::command(spec)?,
            crate::hosts::agent_package::windows_command(spec)?,
        ))
    })
    .await?;
    let agent_msi = state
        .agent_install
        .as_deref()
        .and_then(|config| crate::hosts::bundled::msi(&config.agent_packages_dir))
        .map(|(name, _)| name);
    Ok(no_store(
        Json(crate::AgentCommandView {
            command,
            windows,
            agent_msi,
        })
        .into_response(),
    ))
}

/// Downloads the Windows agent MSI this platform release carries (#388), so
/// adding a Windows host needs no internet. Same permission and checks as
/// the CA beside it.
#[utoipa::path(get,path="/api/v1/agent-msi",tag="enrollment",responses((status=200,description="The bundled agent MSI as an attachment",content_type="application/x-msi"),(status=404,description="agent_msi_not_bundled, or the package is not configured or there is no standing token",body=ProblemDetails)))]
pub(crate) async fn authenticated_agent_msi(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
) -> Handled {
    with_install_spec(&state, &headers, "agent_msi.downloaded", |_| Ok(())).await?;
    let found = state
        .agent_install
        .as_deref()
        .and_then(|config| crate::hosts::bundled::msi(&config.agent_packages_dir));
    let Some((name, path)) = found else {
        return Ok(problem_response(ProblemDetails::not_found(
            "agent_msi_not_bundled",
            "This platform release carries no agent MSI",
        )));
    };
    let bytes = tokio::fs::read(&path).await.map_err(|_| {
        Failure::from(problem_response(ProblemDetails::not_found(
            "agent_msi_not_bundled",
            "This platform release carries no agent MSI",
        )))
    })?;
    let mut response = bytes.into_response();
    let response_headers = response.headers_mut();
    response_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-msi"),
    );
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
        response_headers.insert(header::CONTENT_DISPOSITION, value);
    }
    Ok(no_store(response))
}

/// Downloads the platform's CA (`openvibes-platform-ca.crt`) for the Windows
/// agent MSI, which takes it from its own folder (#540). The certificate is
/// public, but it comes from the signed-in console, like the install line.
#[utoipa::path(get,path="/api/v1/agent-ca",tag="enrollment",responses((status=200,description="The platform's root certificate (PEM) as openvibes-platform-ca.crt",content_type="application/x-pem-file"),(status=404,description="The package is not configured or there is no standing token",body=ProblemDetails)))]
pub(crate) async fn authenticated_agent_ca(
    State(state): State<AuthHttpState>,
    headers: HeaderMap,
) -> Handled {
    let pem = with_install_spec(
        &state,
        &headers,
        "agent_ca.downloaded",
        crate::hosts::agent_package::ca,
    )
    .await?;
    let mut response = pem.into_response();
    let response_headers = response.headers_mut();
    response_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-pem-file"),
    );
    response_headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"openvibes-platform-ca.crt\""),
    );
    Ok(no_store(response))
}
