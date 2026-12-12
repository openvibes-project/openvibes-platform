//! Step 8: the console's public origin and the first admin account
//! (packaging.md "Console RPM setup"). The TLS files come from step 7.

use platform_host::{
    Service, StepState,
    runner::{
        Program::{Runuser, Systemctl, Usermod},
        Runner,
    },
};
use zeroize::Zeroizing;

use super::{Ctx, plan::Component};
use crate::config_file;

const CONSOLE_TOML: &str = "/etc/openvibes/console.toml";

fn listen<R: Runner>(ctx: &Ctx<R>) -> String {
    super::ports::any_address(ctx, ctx.plan.console_port)
}

/// The origin, and with direct TLS the listener and the trusted proxies, are
/// the plan's. In reverse-proxy mode those two are the admin's own.
fn origin_set<R: Runner>(ctx: &Ctx<R>) -> Result<bool, String> {
    let table: toml::Table = toml::from_str(&ctx.read(CONSOLE_TOML)?)
        .map_err(|error| format!("{CONSOLE_TOML}: {error}"))?;
    let text = |key: &str| table.get(key).and_then(toml::Value::as_str);
    let agent_install = table.get("agent_install").and_then(toml::Value::as_table);
    let port = |key: &str| agent_install.and_then(|t| t.get(key)?.as_integer());
    let trusted: Vec<&str> = (table.get("trusted_proxy_addresses"))
        .and_then(toml::Value::as_array)
        .map(|list| list.iter().filter_map(toml::Value::as_str).collect())
        .unwrap_or_default();
    Ok(
        text("public_origin") == Some(ctx.plan.web_address().as_str())
            && agent_install.and_then(|t| t.get("platform")?.as_str())
                == Some(ctx.plan.hostname.as_str())
            && port("ingest_port") == Some(i64::from(ctx.plan.ingest_port))
            && port("distribution_port") == Some(i64::from(ctx.plan.distribution_port))
            && (text("transport_mode") != Some("direct_tls")
                || text("development_listen") == Some(listen(ctx).as_str())
                    && trusted
                        == ctx
                            .plan
                            .trusted_proxies
                            .iter()
                            .map(String::as_str)
                            .collect::<Vec<_>>()),
    )
}

fn admin_exists<R: Runner>(ctx: &Ctx<R>) -> Result<bool, String> {
    Ok(ctx
        .as_admin(&["user", "list"])?
        .lines()
        .skip(1)
        .any(|line| line.split('\t').next() == Some("admin")))
}

const SIGNER_DIR: &str = "/var/lib/openvibes-signer";
const SIGNER_CLIENTS: &str = "openvibes-signer-clients";
/// Who may reach the signer's socket: the console, and the admin CLI
/// (`rules publish-site`). The signer's own password, permission and limit
/// checks are the boundary, not the group (lead, #2110).
const SIGNER_USERS: [&str; 2] = ["openvibes-console", "openvibes-admin"];

/// The signer (own rules, board #107): its site key and version state
/// exist, and the console may reach its socket.
fn signer_ready<R: Runner>(ctx: &Ctx<R>) -> Result<bool, String> {
    if !ctx.plan.has(Component::Signer) {
        return Ok(true);
    }
    let groups = ctx.read("/etc/group")?;
    let members = groups
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{SIGNER_CLIENTS}:")))
        .and_then(|rest| rest.rsplit(':').next())
        .unwrap_or("");
    let joined = SIGNER_USERS
        .iter()
        .all(|user| members.split(',').any(|m| m == *user));
    Ok(joined
        && ctx.exists(&format!("{SIGNER_DIR}/site.key"))
        && ctx.exists(&format!("{SIGNER_DIR}/versions.json"))
        && ctx.exists(super::SITE_KEY))
}

/// Creates the site key and version state as the signer's user (the next
/// version signed is 1; an existing state is kept), and lets the console
/// reach the signer's socket.
fn signer_apply<R: Runner>(ctx: &Ctx<R>) -> Result<(), String> {
    let lines = ctx.ok(
        Runuser,
        &[
            "-u",
            "openvibes-signer",
            "-g",
            SIGNER_CLIENTS,
            "--",
            "/usr/bin/openvibes-signer",
            "seed",
            "--min-version",
            "1",
        ],
    )?;
    // Exactly the two trust lines, each one `rules_arg` accepts, before
    // they are saved for `agent command`.
    let trust: Vec<&str> = lines.lines().collect();
    let sets: Vec<&str> = trust
        .iter()
        .filter(|line| super::rules_arg(line).is_some())
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    if sets != ["site", "site-alarms"] {
        return Err(format!(
            "openvibes-signer seed printed no trust lines: {lines:?}"
        ));
    }
    // Distribution must trust the key before it serves a site bundle.
    for line in &trust {
        let fields: Vec<&str> = line.split_whitespace().collect();
        ctx.as_admin(&["rules", "trust", "add", fields[0], fields[1], fields[2]])?;
    }
    ctx.put(super::SITE_KEY, lines.as_bytes(), None, 0o644)?;
    for user in SIGNER_USERS {
        ctx.ok(Usermod, &["-aG", SIGNER_CLIENTS, user])?;
    }
    // The console's group list is read at start.
    ctx.ok(Systemctl, &["try-restart", "openvibes-console"])?;
    Ok(())
}

fn signer_note<R: Runner>(ctx: &Ctx<R>) -> &'static str {
    if ctx.plan.has(Component::Signer) {
        " · rule signer ready"
    } else {
        ""
    }
}

pub fn console_check<R: Runner>(ctx: &Ctx<R>) -> Result<StepState, String> {
    if !ctx.plan.has(Component::Console) {
        return Ok(StepState::Skipped("console not chosen".into()));
    }
    Ok(
        if origin_set(ctx)?
            && super::fetch_domain::set(ctx)?
            && admin_exists(ctx)?
            && signer_ready(ctx)?
        {
            StepState::Done(format!(
                "{} · console admin: admin{}",
                ctx.plan.web_address(),
                signer_note(ctx)
            ))
        } else {
            StepState::Todo
        },
    )
}

pub fn console_apply<R: Runner>(ctx: &Ctx<R>) -> Result<StepState, String> {
    if !ctx.plan.has(Component::Console) {
        return console_check(ctx);
    }
    if !origin_set(ctx)? {
        let mut doc: toml_edit::DocumentMut = ctx
            .read(CONSOLE_TOML)?
            .parse()
            .map_err(|error| format!("{CONSOLE_TOML}: {error}"))?;
        doc["public_origin"] = toml_edit::value(ctx.plan.web_address());
        // Where agents reach the platform, for the console's agent install
        // package (Enrollment page).
        if !doc.contains_table("agent_install") {
            doc["agent_install"] = toml_edit::table();
        }
        doc["agent_install"]["platform"] = toml_edit::value(ctx.plan.hostname.as_str());
        doc["agent_install"]["ingest_port"] = toml_edit::value(i64::from(ctx.plan.ingest_port));
        doc["agent_install"]["distribution_port"] =
            toml_edit::value(i64::from(ctx.plan.distribution_port));
        if doc.get("transport_mode").and_then(|v| v.as_str()) == Some("direct_tls") {
            doc["development_listen"] = toml_edit::value(listen(ctx));
            if ctx.plan.trusted_proxies.is_empty() {
                doc.remove("trusted_proxy_addresses");
            } else {
                let list: toml_edit::Array = ctx.plan.trusted_proxies.iter().collect();
                doc["trusted_proxy_addresses"] = toml_edit::value(list);
            }
        }
        config_file::replace(
            &ctx.path("/etc/openvibes"),
            Service::Console,
            &doc.to_string(),
        )?;
        // A running console reads it only on a restart (#72: `[::]` on an
        // existing host); try-restart leaves a stopped one alone.
        ctx.ok(Systemctl, &["try-restart", "openvibes-console"])?;
    }
    super::fetch_domain::apply(ctx)?;
    if !signer_ready(ctx)? {
        signer_apply(ctx)?;
    }
    let mut shown = "console admin: admin".to_owned();
    if !admin_exists(ctx)? {
        let (password, generated) = match &ctx.plan.admin_password_file {
            Some(file) => {
                let text = Zeroizing::new(ctx.read(&file.display().to_string())?);
                (
                    Zeroizing::new(text.lines().next().unwrap_or("").to_owned()),
                    false,
                )
            }
            None => (super::admin_reset::readable_password()?, true),
        };
        let input = Zeroizing::new(format!("{}\n", *password));
        ctx.as_admin_with_input(
            &[
                "user",
                "create",
                "--username",
                "admin",
                "--display-name",
                "Administrator",
                "--role",
                "admin",
                "--password-stdin",
            ]
            .into_iter()
            // Generated: one-time, typed off the screen (#740), so the
            // console asks for the admin's own at the first sign-in.
            .chain(generated.then_some("--must-change"))
            .collect::<Vec<_>>(),
            input.as_bytes(),
        )?;
        if generated {
            shown = format!(
                "console admin: admin, password {} (shown only now; the console asks for a new one at the first sign-in)",
                *password
            );
        }
    }
    Ok(StepState::Done(format!(
        "{} · {shown}{}",
        ctx.plan.web_address(),
        signer_note(ctx)
    )))
}
