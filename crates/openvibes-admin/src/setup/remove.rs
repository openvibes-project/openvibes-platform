//! Removing components (keep data) and Remove everything (admin TUI spec
//! §6.5). `openvibes-admin` itself is removed by the last step, `admin`:
//! the running helper keeps its file open until it exits.

use std::{
    fs,
    path::{Path, PathBuf},
};

use platform_host::{
    RemoveStep, StepState,
    runner::{
        Program::{Dnf, FirewallCmd, Groupdel, Rpm, Systemctl, Userdel},
        Runner,
    },
};

use super::{
    Ctx, backup,
    base::{PG_MARK, PG_RECORD},
    plan::{Component, check_name},
    run::ports_for,
};

#[derive(clap::Args, Clone, Debug, Default)]
pub struct RemoveArgs {
    /// The components to remove.
    #[arg(long, value_delimiter = ',', value_enum)]
    pub components: Vec<Component>,
    /// Write a database backup here first (a new file).
    #[arg(long)]
    pub backup: Option<PathBuf>,
    /// This host's name, typed to confirm Remove everything.
    #[arg(long)]
    pub confirm: Option<String>,
    /// Record in backup.toml whether this run backs up first (the TUI's
    /// Back up first, remembered for next time).
    #[arg(long)]
    pub remember_choice: bool,
    /// The appliance's Reset (#667): Remove everything, with `--confirm`,
    /// that keeps the administration tool, the appliance's own files, its
    /// package source and accounts, so Setup opens next and works offline.
    #[arg(long)]
    pub reset: bool,
    /// With `--reset`: delete earlier backups too (the backup folder's
    /// `openvibes-*.dump` files and the automatic pre-migration dumps); the
    /// backup this run makes stays.
    #[arg(long)]
    pub delete_old_backups: bool,
}

impl RemoveArgs {
    pub fn check(&self) -> Result<(), String> {
        if self.components.is_empty() {
            return Err("--components is required".into());
        }
        if let Some(path) = &self.backup {
            backup::check_path(path)?;
        }
        if self.reset && self.confirm.is_none() {
            return Err("--reset needs --confirm with this host's name".into());
        }
        if self.delete_old_backups && !self.reset {
            return Err("--delete-old-backups goes with --reset".into());
        }
        if let Some(name) = &self.confirm {
            check_name(name)?;
            if let Some(folder) = self.backup.as_deref().and_then(removed_by_everything) {
                return Err(format!(
                    "Remove everything removes {folder}, and the backup with it: choose another folder"
                ));
            }
        }
        Ok(())
    }
}

/// The folder of Remove everything's that holds `path`, if any: a backup
/// there would be deleted by the same run (review C1).
pub(crate) fn removed_by_everything(path: &Path) -> Option<&'static str> {
    DATA.into_iter()
        .chain([admin::BACKUPS])
        .find(|folder| path.starts_with(folder))
}

/// Data directories Remove everything deletes (fixed; never from input).
const DATA: [&str; 12] = [
    "/etc/openvibes",
    // An import staged but not installed (its key included).
    "/run/openvibes-import",
    "/etc/openvibes-agent",
    "/var/lib/openvibes-admin",
    "/var/lib/openvibes-ingest",
    "/var/lib/openvibes-distribution",
    "/var/lib/openvibes-vulns",
    "/var/lib/openvibes-feed",
    "/var/lib/openvibes-console",
    "/var/lib/openvibes-llm",
    "/var/lib/openvibes-agent",
    // The site rule-signing key and version state (own rules).
    "/var/lib/openvibes-signer",
];
/// Service accounts (user and group of the same name) it deletes.
const ACCOUNTS: [&str; 11] = [
    "openvibes-ingest",
    "openvibes-netlog",
    "openvibes-distribution",
    "openvibes-vulns",
    "openvibes-console",
    "openvibes-llm",
    "openvibes-signer",
    "openvibes-fetch",
    "openvibes-feed",
    "openvibes_agent",
    "openvibes-admin",
];

pub(super) fn installed<R: Runner>(ctx: &Ctx<R>, package: &str) -> bool {
    ctx.succeeds(Rpm, &["-q", "--quiet", package])
}

/// The mirror's feed builder is no Setup component, but Remove everything
/// deletes its account and signing key, so it goes too when it is installed.
fn feed_goes<R: Runner>(ctx: &Ctx<R>, args: &RemoveArgs) -> bool {
    args.confirm.is_some() && installed(ctx, "openvibes-feed")
}

fn packages<R: Runner>(ctx: &Ctx<R>, args: &RemoveArgs) -> Vec<&'static str> {
    let mut packages: Vec<&'static str> = args
        .components
        .iter()
        .flat_map(|c| c.packages())
        .copied()
        .filter(|package| *package != "openvibes-admin" && installed(ctx, package))
        .collect();
    if feed_goes(ctx, args) {
        packages.push("openvibes-feed");
    }
    packages
}

fn stop<R: Runner>(ctx: &Ctx<R>, args: &RemoveArgs) -> Result<StepState, String> {
    let mut units: Vec<&str> = Vec::new();
    for component in &args.components {
        if component
            .packages()
            .iter()
            .any(|package| installed(ctx, package))
        {
            units.extend(component.units().iter().map(|unit| unit.name()));
            if *component == Component::Agent {
                units.push("openvibes-agent.service");
            }
            if *component == Component::Console && installed(ctx, "openvibes-fetch") {
                units.push("openvibes-fetch.socket");
            }
            if *component == Component::Assistant {
                units.extend([
                    "openvibes-llm.socket",
                    "openvibes-llm-proxy.service",
                    "openvibes-llm.service",
                ]);
            }
        }
    }
    if feed_goes(ctx, args) {
        units.extend(["openvibes-feed.timer", "openvibes-feed.service"]);
    }
    if units.is_empty() {
        return Ok(StepState::Skipped("nothing installed to stop".into()));
    }
    let mut argv = vec!["disable", "--now"];
    argv.extend(&units);
    ctx.ok(Systemctl, &argv)?;
    Ok(StepState::Done(format!(
        "stopped and disabled: {}",
        units.join(" ")
    )))
}

fn firewall<R: Runner>(ctx: &Ctx<R>, args: &RemoveArgs) -> Result<StepState, String> {
    if !ctx.succeeds(FirewallCmd, &["--state"]) {
        return Ok(StepState::Skipped("firewalld is not running".into()));
    }
    // The console's port is read from its config, which may be gone already.
    let mut ports = ports_for(ctx, &args.components).unwrap_or_default();
    // The appliance opened 514/udp for network devices too (#561); its
    // SSH port stays, the appliance's own.
    if super::appliance_fw::on_appliance(ctx) && args.components.contains(&Component::Ingest) {
        ports.push("514/udp".into());
    }
    let open: Vec<&String> = ports
        .iter()
        .filter(|port| ctx.succeeds(FirewallCmd, &["--permanent", "--query-port", port]))
        .collect();
    for port in &open {
        ctx.ok(FirewallCmd, &["--permanent", "--remove-port", port])?;
    }
    ctx.ok(FirewallCmd, &["--reload"])?;
    let closed: Vec<&str> = open.iter().map(|port| port.as_str()).collect();
    Ok(StepState::Done(format!("closed: {}", closed.join(" "))))
}

fn remove_packages<R: Runner>(ctx: &Ctx<R>, args: &RemoveArgs) -> Result<StepState, String> {
    let packages = packages(ctx, args);
    if !packages.is_empty() {
        let mut argv = vec!["remove", "-y"];
        argv.extend(&packages);
        ctx.ok(Dnf, &argv)?;
    }
    // An Update's "start the agent once ready" mark must not outlive it.
    if args.components.contains(&Component::Agent) {
        remove_file_or_dir(&ctx.path(super::update::AGENT_PENDING))?;
    }
    Ok(StepState::Done(format!("removed: {}", packages.join(" "))))
}

pub(super) fn remove_file_or_dir(path: &Path) -> Result<(), String> {
    match if path.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    } {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("{}: {error}", path.display()))
        }
        _ => Ok(()),
    }
}

fn purge<R: Runner>(ctx: &Ctx<R>, args: &RemoveArgs) -> Result<StepState, String> {
    if part::is_part_removal(ctx.plan, &args.components) {
        return part::purge(ctx, &args.components);
    }
    let Some(confirm) = &args.confirm else {
        return Ok(StepState::Skipped("data kept".into()));
    };
    if *confirm != ctx.plan.hostname {
        return Err(format!(
            "the typed name does not match this host's name ({}); nothing removed",
            ctx.plan.hostname
        ));
    }
    if !ctx
        .plan
        .components
        .iter()
        .all(|c| args.components.contains(c))
    {
        return Err("Remove everything applies to the whole platform: list every component".into());
    }
    // Once PostgreSQL's own removal has begun the cluster may be gone: the
    // database work was done before the mark was written.
    // A stale mark with the cluster answering still drops (review I2).
    // No server (removed by hand): nothing to drop, and /var/lib/pgsql stays.
    // Under our own removal mark the retry below still finishes the job.
    let server = installed(ctx, super::pg::flavour(ctx).server) || ctx.exists(PG_MARK);
    let roles = if !server {
        String::new()
    } else {
        match ctx.as_postgres(&[
            "/usr/bin/psql",
            "-Atqc",
            "SELECT rolname FROM pg_roles WHERE rolname LIKE 'openvibes-%' ORDER BY oid",
        ]) {
            Ok(roles) => {
                ctx.as_postgres(&["/usr/bin/dropdb", "--if-exists", "openvibes"])?;
                roles
            }
            Err(_) if ctx.exists(PG_MARK) => String::new(),
            Err(error) => return Err(error),
        }
    };
    for role in roles.lines().map(str::trim).filter(|r| {
        r.starts_with("openvibes-") && r.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
    }) {
        ctx.as_postgres(&["/usr/bin/dropuser", "--if-exists", role])?;
    }
    // #82: the admin package is removed last (this tool is part of it), so
    // its configuration file stays for rpm: deleting it here made `dnf
    // remove` warn, and a reinstall in between left it missing. The last
    // step removes what rpm kept.
    let kept = if installed(ctx, "openvibes-admin") {
        ctx.stdout(Rpm, &["-qc", "openvibes-admin"])?
    } else {
        String::new()
    };
    let mut kept: Vec<&str> = kept.lines().map(str::trim).collect();
    // The plan stays until the last step: every step loads it, so a retry
    // after a failure (or the `admin` step) still finds it.
    kept.push("/etc/openvibes/setup.toml");
    // So does the PostgreSQL record, until PostgreSQL is gone.
    kept.push(PG_RECORD);
    kept.push(PG_MARK);
    if args.reset {
        kept.extend(admin::APPLIANCE_KEEPS);
        // The tool stays, and so does its configuration.
        kept.push("/etc/openvibes/admin.toml");
    }
    let site_key = ctx.exists("/var/lib/openvibes-signer/site.key");
    let feed_key = ctx.exists("/var/lib/openvibes-feed/feed.key");
    // An install stopped before the CA step: the request's copy in the
    // operator's home goes too, before its record under /etc/openvibes.
    super::request::remove_copy(ctx);
    for dir in DATA {
        let path = ctx.path(dir);
        if !path.exists() {
            continue;
        }
        let fail = |error: std::io::Error| format!("{dir}: {error}");
        // One level only: kept files sit directly in the directory (today
        // just /etc/openvibes/admin.toml); a subdirectory goes whole.
        if kept.iter().any(|file| file.starts_with(&format!("{dir}/"))) {
            for entry in fs::read_dir(&path).map_err(fail)? {
                let entry = entry.map_err(fail)?;
                let name = format!("{dir}/{}", entry.file_name().to_string_lossy());
                if kept.contains(&name.as_str()) {
                    continue;
                }
                if entry.file_type().map_err(fail)?.is_dir() {
                    fs::remove_dir_all(entry.path()).map_err(fail)?;
                } else {
                    fs::remove_file(entry.path()).map_err(fail)?;
                }
            }
        } else {
            fs::remove_dir_all(&path).map_err(fail)?;
        }
    }
    let passwd = ctx.read("/etc/passwd")?;
    // Reset keeps the administration tool, and with it its package's own
    // account and group.
    let ours = |name: &&&str| !(args.reset && admin::TOOL_ACCOUNTS.contains(*name));
    for account in ACCOUNTS.iter().filter(ours) {
        if passwd
            .lines()
            .any(|line| line.starts_with(&format!("{account}:")))
        {
            ctx.ok(Userdel, &[*account])?;
        }
    }
    let groups = ctx.read("/etc/group")?;
    for group in ACCOUNTS
        .iter()
        .chain(&["openvibes-operators", "openvibes-signer-clients"])
        .filter(ours)
    {
        if groups
            .lines()
            .any(|line| line.starts_with(&format!("{group}:")))
        {
            // userdel already removed a user's own group on most hosts.
            let _ = ctx.ok(Groupdel, &[group]);
        }
    }
    let postgresql = if server {
        pg::postgresql(ctx)?
    } else {
        remove_file_or_dir(&ctx.path(PG_RECORD))?;
        remove_file_or_dir(&ctx.path(PG_MARK))?;
        "no PostgreSQL server: the database was not dropped and /var/lib/pgsql stays".into()
    };
    // A reinstalled signer makes a new site key (lead, #2086).
    let site_key = if site_key {
        "; the site rule key is gone: after a reinstall, agents need the new key's lines from `agent command`"
    } else {
        ""
    };
    // Platforms that trusted this mirror must trust its next key.
    let feed_key = if feed_key {
        "; the feed signing key is gone: platforms must trust the new key after a reinstall"
    } else {
        ""
    };
    let dropped = if server { "database, roles, " } else { "" };
    let reset = if args.reset {
        admin::finish_reset(ctx, args)?
    } else {
        String::new()
    };
    Ok(StepState::Done(format!(
        "{dropped}configuration, data and service accounts removed; {postgresql}{site_key}{feed_key}{reset}"
    )))
}

pub fn run<R: Runner>(ctx: &Ctx<R>, step: RemoveStep, args: &RemoveArgs) -> StepState {
    // A mistyped name stops the first step, not only the last: the user
    // asked for nothing to happen.
    if let Some(confirm) = &args.confirm
        && *confirm != ctx.plan.hostname
    {
        return StepState::Failed(format!(
            "the typed name does not match this host's name ({}); nothing removed",
            ctx.plan.hostname
        ));
    }
    if args.reset && !super::appliance_fw::on_appliance(ctx) {
        return StepState::Failed(
            "Reset is the appliance's: on this host, use Remove everything".into(),
        );
    }
    // A part removal is refused under any mark, an uninstall's too: it
    // leaves no mark of its own, so it must not finish someone else's job.
    let part = part::is_part_removal(ctx.plan, &args.components);
    if part && ctx.read("/run/openvibes-admin/job").is_ok() {
        let why = super::system::job_guard(ctx.root, "").err();
        return StepState::Failed(
            why.unwrap_or_else(|| "a job is half done on this host: finish it first".into()),
        );
    }
    // A half-done Update must not block an uninstall (#292); any other mark does.
    let after_update = !part
        && ctx
            .read("/run/openvibes-admin/job")
            .is_ok_and(|mark| mark.lines().next() == Some("update"));
    if !after_update && let Err(error) = super::system::job_guard(ctx.root, "uninstall") {
        return StepState::Failed(error);
    }
    // Its data may be gone already: never finish it as Keep the data (review I3).
    if args.confirm.is_none()
        && ctx
            .read("/run/openvibes-admin/job")
            .is_ok_and(|mark| mark.lines().nth(1) == Some("everything"))
    {
        return StepState::Failed(
            "a Remove everything is half done on this host: finish it with Remove everything"
                .into(),
        );
    }
    let result = match step {
        RemoveStep::Backup => {
            if args.remember_choice {
                // ponytail: best effort; the choice only presets a checkbox.
                let _ = backup::remember(ctx, None, Some(args.backup.is_some()));
            }
            match &args.backup {
                None => Ok(StepState::Skipped("no backup chosen".into())),
                Some(path) => backup::dump(ctx, path)
                    .map(StepState::Done)
                    .map_err(|error| match super::pg_health::problem(ctx) {
                        Some(p) => {
                            format!(
                                "{p}: untick Back up first to uninstall without a backup ({error})"
                            )
                        }
                        None => error,
                    }),
            }
        }
        // Always called: a no-op unless an Update left its records.
        RemoveStep::Stop => {
            let part = part::is_part_removal(ctx.plan, &args.components);
            // A part removal never touches an update's records.
            if !part {
                super::update::abandon(ctx, args.components.contains(&Component::Agent));
            }
            // A part removal is not a half-done whole uninstall: no mark.
            if part {
                stop(ctx, args)
            } else {
                ctx.job_begin(match args.confirm {
                    Some(_) => "uninstall\neverything",
                    None => "uninstall",
                })
                .and_then(|()| stop(ctx, args))
            }
        }
        RemoveStep::Firewall => firewall(ctx, args),
        RemoveStep::Packages => remove_packages(ctx, args),
        RemoveStep::Purge => purge(ctx, args),
        // Purge finished the reset; the tool stays.
        RemoveStep::Admin if args.reset => Ok(StepState::Skipped(
            "Reset keeps the administration tool".into(),
        )),
        RemoveStep::Admin => {
            let whole = !part::is_part_removal(ctx.plan, &args.components);
            admin::remove_admin(ctx, args).inspect(|state| {
                if whole {
                    admin::finish(ctx, state);
                }
            })
        }
    };
    result.unwrap_or_else(StepState::Failed)
}

#[path = "remove_admin.rs"]
mod admin;
#[path = "remove_part.rs"]
mod part;
#[path = "remove_pg.rs"]
mod pg;

#[cfg(test)]
#[path = "remove_part_tests.rs"]
mod part_tests;
#[cfg(test)]
#[path = "remove_reset_tests.rs"]
mod reset_tests;
#[cfg(test)]
#[path = "remove_tests.rs"]
mod tests;
