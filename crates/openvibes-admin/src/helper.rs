//! `openvibes-admin helper VERB …`: the root helper of the administration
//! TUI (admin TUI spec §3): `logs`, `config-read` (through
//! the RPM's sudoers drop-in), and Setup's `setup-plan`, `setup-status`,
//! `setup-step`, `update-step`, `remove-step`, `admin-reset`, `shell-open`,
//! `ca-request`, `ca-accept`, `ca-replace`, `ca-import`, `console-cert-set`,
//! `console-cert-reset` (helper_ca.rs), `unit-enable`, `unit-disable` (only
//! with the user's own sudo rights and password). A closed set of verbs,
//! each its own function; arguments are checked against the allow-lists
//! before anything else, and nothing runs unless the effective uid is 0.
//! Operators reach it through the RPM's sudoers drop-in. No shell, no
//! paths, no free unit names.

use std::{path::Path, process::ExitCode};

use clap::Subcommand;
use platform_host::{
    CONFIG_DIR, RemoveStep, Service, Step, Unit, UpdateStep,
    runner::{Runner, SystemRunner},
};

use crate::config_file;

#[derive(Subcommand)]
pub enum HelperCommand {
    /// The last LINES journal lines of an OpenVIBES unit.
    Logs {
        /// An allow-listed unit name, e.g. openvibes-ingest.service.
        unit: String,
        /// 1 to 500.
        lines: String,
    },
    /// Prints a service's configuration file.
    ConfigRead {
        /// ingest, distribution, vulns, console or admin.
        service: String,
    },
    /// Checks Setup's arguments and writes /etc/openvibes/setup.toml.
    SetupPlan {
        #[command(flatten)]
        args: crate::setup::plan::PlanArgs,
    },
    /// Prints every Setup step's state.
    SetupStatus,
    /// Checks one Setup step and runs it unless it is done.
    SetupStep {
        /// packages, postgres, operators, database, schema, ca,
        /// certificates, console, services, firewall, rules, agent, ready.
        step: String,
        /// Repair: never makes a new CA.
        #[arg(long)]
        repair: bool,
    },
    /// Runs one Update step.
    UpdateStep {
        /// backup, stop, upgrade, migrate, start, ready.
        step: String,
        #[command(flatten)]
        args: crate::setup::update::UpdateArgs,
    },
    /// Runs one step of removing components or uninstalling.
    RemoveStep {
        /// backup, stop, firewall, packages, purge.
        step: String,
        #[command(flatten)]
        args: crate::setup::remove::RemoveArgs,
    },
    /// Points the console's assistant at the bundled openvibes-llm model
    /// server and starts it.
    AssistantSetup {
        /// Replace an assistant backend that is already configured.
        #[arg(long)]
        force: bool,
        /// Fail instead of downloading the pinned model when it is missing.
        #[arg(long)]
        no_download: bool,
    },
    /// Measures the pinned model server and tunes it for this host.
    AssistantTune {
        /// Tune for the CPU (the only mode so far).
        #[arg(long)]
        cpu: bool,
        /// Accepted for the GPU plan; does nothing yet.
        #[arg(long)]
        no_install: bool,
        /// Print tune.json instead of the summary line.
        #[arg(long)]
        json: bool,
        /// Run by the package after an upgrade: tune only a host with the
        /// assistant on the pinned model that is not tuned yet; one log
        /// line, exit 0 whatever happens.
        #[arg(long)]
        auto: bool,
        /// Tests only: a directory standing in for `/`.
        #[cfg(debug_assertions)]
        #[arg(long, hide = true)]
        root: Option<std::path::PathBuf>,
    },
    /// Publishes the installed rules package like Update does (run by the
    /// package after it installs or upgrades rules); one log line, exit 0.
    RulesApply,
    /// Applies pending schema migrations after a package upgrade, backing up
    /// first when one changes stored data (run by openvibes-migrate.service).
    UpgradeMigrate,
    /// Adds the services collector to the list an older Setup wrote for the
    /// local agent (run by the package after an upgrade); exit 0.
    AgentConfigUpgrade,
    /// Gives the console's `admin` a new one-time password, unlocked and
    /// enabled; prints `done<TAB>PASSWORD` (Console sign-in, break-glass).
    AdminReset,
    /// Turns single sign-on off (Console sign-in); prints
    /// `done<TAB>off`, `done<TAB>already off` or `done<TAB>not set up`.
    SsoOff,
    /// Turns password sign-in on again (Console sign-in); prints
    /// `done<TAB>on` or `done<TAB>already on`.
    PasswordsOn,
    /// Removes the console admin's two-step sign-in (Console sign-in);
    /// prints `done<TAB>reset` or `done<TAB>not set up`.
    TwoStepReset,
    /// Renews the server certificates that expire within 30 days (run by
    /// openvibes-certificates.timer as root); one log line, exit 0 unless
    /// the renewal failed.
    CertificatesRenew,
    /// Asks dnf what operating system updates are waiting and keeps the
    /// answer; prints `done<TAB>TOTAL<TAB>SECURITY<TAB>RESTART<TAB>0`.
    OsCheck,
    /// Upgrades every package dnf has in its own systemd unit, then checks
    /// again; prints as `os-check` plus the number upgraded.
    OsUpdate,
    /// The appliance: asks GitHub for the latest release's update file;
    /// prints `done<TAB>VERSION<TAB>DATE<TAB>BYTES<TAB>NEW` or `done<TAB>none`.
    UpdateCheck,
    /// The appliance: downloads that release's update file.
    UpdateFetch {
        version: String,
        /// Its size, to check the free space first.
        #[arg(long)]
        size: Option<u64>,
    },
    /// The appliance: checks the downloaded update file against its own
    /// keys and makes it the package source; prints `done<TAB>VERSION`.
    UpdateUse {
        version: String,
        /// Take the file from the SFTP drop (#568) instead of a download.
        #[arg(long)]
        from_drop: bool,
    },
    /// Restarts the host; prints `done<TAB>restarting`.
    OsRestart,
    /// Shuts the host down; prints `done<TAB>shutting down`.
    OsPowerOff,
    /// Sets the wired connection's IPv4 settings; the old ones come back
    /// after 60 seconds unless `net-keep` is run.
    NetApply {
        #[command(flatten)]
        args: crate::setup::net::ApplyArgs,
    },
    /// Keeps the settings `net-apply` made.
    NetKeep,
    /// Puts the settings from before `net-apply` back.
    NetRevert,
    /// Sets the host name.
    HostnameSet {
        /// A valid host name.
        name: String,
    },
    /// Sets the NTP servers and the time zone.
    TimeSet {
        #[command(flatten)]
        args: crate::setup::time::SetArgs,
    },
    /// Sets the password of the account that ran sudo, from standard input.
    LoginPassword,
    /// Chooses whether keys, passwords or both may sign in over SSH.
    SshSet {
        #[command(flatten)]
        args: crate::setup::ssh::SetArgs,
    },
    /// Turns the appliance's SFTP drop for update files on or off (#568).
    DropSet {
        #[command(flatten)]
        args: crate::setup::drop::SetArgs,
    },
    /// Saves the appliance's automatic updates (Appliance settings › Updates).
    UpdatesSet {
        #[command(flatten)]
        args: crate::setup::auto_update::SetArgs,
    },
    /// Installs updates inside the window, once a day (run every hour by
    /// openvibes-auto-update.timer on the appliance); journal lines, exit 0.
    AutoUpdate,
    /// Does nothing and prints `done<TAB>opened`: sudo checks the password
    /// and the call is journalled before Maintenance › Shell opens a shell.
    ShellOpen,
    #[command(flatten)]
    Ca(crate::helper_ca::CaCommand),
    /// Starts an OpenVIBES unit at boot.
    UnitEnable { unit: String },
    /// Stops starting an OpenVIBES unit at boot.
    UnitDisable { unit: String },
}

/// A verb whose arguments passed the allow-lists.
enum Verb {
    Logs(Unit, u16),
    ConfigRead(Service),
    SetupPlan(Box<crate::setup::plan::Plan>),
    SetupStatus,
    SetupStep(Step, bool),
    UpdateStep(UpdateStep, crate::setup::update::UpdateArgs),
    RemoveStep(RemoveStep, crate::setup::remove::RemoveArgs),
    UnitFile(Unit, bool),
    AssistantSetup(bool, bool),
    AssistantTune(
        crate::tune_run::TuneOptions,
        Option<std::path::PathBuf>,
        bool,
    ),
    RulesApply,
    UpgradeMigrate,
    AgentConfigUpgrade,
    CertificatesRenew,
    AdminReset,
    SsoOff,
    PasswordsOn,
    TwoStepReset,
    ShellOpen,
    OsCheck,
    OsUpdate,
    OsRestart,
    OsPowerOff,
    UpdateCheck,
    UpdateFetch(String, Option<u64>),
    UpdateUse(String, bool),
    NetApply(crate::setup::net::ApplyArgs),
    NetKeep,
    NetRevert,
    HostnameSet(String),
    TimeSet(crate::setup::time::SetArgs),
    SshSet(crate::setup::ssh::SetArgs),
    UpdatesSet(crate::setup::auto_update::SetArgs),
    DropSet(crate::setup::drop::SetArgs),
    AutoUpdate,
    LoginPassword,
    Ca(crate::helper_ca::CaVerb),
}

fn verb(command: &HelperCommand) -> Result<Verb, String> {
    let service =
        |name: &str| Service::parse(name).ok_or_else(|| "not an OpenVIBES service".to_owned());
    Ok(match command {
        HelperCommand::Logs { unit, lines } => {
            let unit = Unit::parse(unit).ok_or_else(|| "not an OpenVIBES unit".to_owned())?;
            match lines.parse::<u16>() {
                Ok(n @ 1..=500) => Verb::Logs(unit, n),
                _ => return Err("lines must be 1 to 500".into()),
            }
        }
        HelperCommand::ConfigRead { service: name } => Verb::ConfigRead(service(name)?),
        HelperCommand::SetupPlan { args } => {
            // The plan's own checks; SUDO_USER is set by sudo, not the caller.
            match args.plan(crate::setup::plan::operator_from_env()) {
                Ok(plan) => Verb::SetupPlan(Box::new(plan)),
                Err(reason) => return Err(format!("invalid Setup arguments: {reason}")),
            }
        }
        HelperCommand::SetupStatus => Verb::SetupStatus,
        HelperCommand::SetupStep { step, repair } => Verb::SetupStep(
            Step::parse(step).ok_or_else(|| "not a Setup step".to_owned())?,
            *repair,
        ),
        HelperCommand::UpdateStep { step, args } => {
            args.check()?;
            Verb::UpdateStep(
                UpdateStep::parse(step).ok_or_else(|| "not an update step".to_owned())?,
                args.clone(),
            )
        }
        HelperCommand::RemoveStep { step, args } => {
            args.check()?;
            Verb::RemoveStep(
                RemoveStep::parse(step).ok_or_else(|| "not a remove step".to_owned())?,
                args.clone(),
            )
        }
        HelperCommand::AssistantSetup { force, no_download } => {
            Verb::AssistantSetup(*force, *no_download)
        }
        #[cfg(debug_assertions)]
        HelperCommand::AssistantTune {
            cpu,
            no_install,
            json,
            auto,
            root,
        } => Verb::AssistantTune(
            crate::tune_run::TuneOptions {
                cpu: *cpu,
                no_install: *no_install,
                json: *json,
            },
            root.clone(),
            *auto,
        ),
        #[cfg(not(debug_assertions))]
        HelperCommand::AssistantTune {
            cpu,
            no_install,
            json,
            auto,
        } => Verb::AssistantTune(
            crate::tune_run::TuneOptions {
                cpu: *cpu,
                no_install: *no_install,
                json: *json,
            },
            None,
            *auto,
        ),
        HelperCommand::RulesApply => Verb::RulesApply,
        HelperCommand::UpgradeMigrate => Verb::UpgradeMigrate,
        HelperCommand::AgentConfigUpgrade => Verb::AgentConfigUpgrade,
        HelperCommand::CertificatesRenew => Verb::CertificatesRenew,
        HelperCommand::AdminReset => Verb::AdminReset,
        HelperCommand::SsoOff => Verb::SsoOff,
        HelperCommand::PasswordsOn => Verb::PasswordsOn,
        HelperCommand::TwoStepReset => Verb::TwoStepReset,
        HelperCommand::ShellOpen => Verb::ShellOpen,
        HelperCommand::OsCheck => Verb::OsCheck,
        HelperCommand::UpdateCheck => Verb::UpdateCheck,
        HelperCommand::UpdateFetch { version, size } => {
            crate::setup::appliance_update::check_version(version)?;
            Verb::UpdateFetch(version.clone(), *size)
        }
        HelperCommand::UpdateUse { version, from_drop } => {
            crate::setup::appliance_update::check_version(version)?;
            Verb::UpdateUse(version.clone(), *from_drop)
        }
        HelperCommand::OsUpdate => Verb::OsUpdate,
        HelperCommand::OsRestart => Verb::OsRestart,
        HelperCommand::OsPowerOff => Verb::OsPowerOff,
        HelperCommand::NetApply { args } => Verb::NetApply(args.clone()),
        HelperCommand::NetKeep => Verb::NetKeep,
        HelperCommand::NetRevert => Verb::NetRevert,
        HelperCommand::HostnameSet { name } => Verb::HostnameSet(name.clone()),
        HelperCommand::TimeSet { args } => Verb::TimeSet(args.clone()),
        HelperCommand::SshSet { args } => Verb::SshSet(args.clone()),
        HelperCommand::UpdatesSet { args } => {
            args.updates()?;
            Verb::UpdatesSet(args.clone())
        }
        HelperCommand::AutoUpdate => Verb::AutoUpdate,
        HelperCommand::DropSet { args } => {
            args.checked()?;
            Verb::DropSet(args.clone())
        }
        HelperCommand::LoginPassword => Verb::LoginPassword,
        HelperCommand::Ca(command) => Verb::Ca(crate::helper_ca::verb(command)?),
        HelperCommand::UnitEnable { unit } => Verb::UnitFile(
            Unit::parse(unit).ok_or_else(|| "not an OpenVIBES unit".to_owned())?,
            true,
        ),
        HelperCommand::UnitDisable { unit } => Verb::UnitFile(
            Unit::parse(unit).ok_or_else(|| "not an OpenVIBES unit".to_owned())?,
            false,
        ),
    })
}

/// The effective uid, from `/proc/self/status` (no `unsafe`).
pub(crate) fn effective_uid() -> Option<String> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let ids = status.lines().find_map(|line| line.strip_prefix("Uid:"))?;
    ids.split_whitespace().nth(1).map(str::to_owned)
}

/// Debug builds under a test root leave the host's services alone.
#[cfg(debug_assertions)]
fn restarter(root: &Path) -> Box<dyn crate::tune_run::Restarter> {
    if root == Path::new("/") {
        Box::new(crate::tune_run::Systemd)
    } else {
        Box::new(crate::tune_run::NoRestart::default())
    }
}

#[cfg(not(debug_assertions))]
fn restarter(_: &Path) -> Box<dyn crate::tune_run::Restarter> {
    Box::new(crate::tune_run::Systemd)
}

fn refuse(reason: &str) -> ExitCode {
    eprintln!("openvibes-admin helper: not allowed: {reason}");
    ExitCode::from(2)
}

pub fn run(command: &HelperCommand) -> ExitCode {
    let verb = match verb(command) {
        Ok(verb) => verb,
        Err(reason) => return refuse(&reason),
    };
    // Debug builds only: a test tree stands in for `/`, no root needed.
    let test_root = match &verb {
        Verb::AssistantTune(_, Some(root), _)
            if cfg!(debug_assertions) && root != Path::new("/") =>
        {
            Some(root.clone())
        }
        _ => None,
    };
    if test_root.is_none() && effective_uid().as_deref() != Some("0") {
        eprintln!("openvibes-admin: helper must run as root (through sudo)");
        return ExitCode::from(1);
    }
    let dir = Path::new(CONFIG_DIR);
    match verb {
        Verb::SetupPlan(plan) => match crate::setup::lock(Path::new("/")).and_then(|lock| {
            // Ports the new plan leaves are closed once the run is ready (#69).
            // A 0.1.1 plan has no port fields: the ports in use, not defaults.
            if let Ok((old, _)) = crate::setup::plan::Plan::load_filled(Path::new("/")) {
                crate::setup::ports::remember_moved(Path::new("/"), &old, &plan)?;
            }
            plan.save(Path::new("/"))?;
            drop(lock);
            Ok(())
        }) {
            Ok(()) => {
                println!("{} written", platform_host::SETUP_FILE);
                ExitCode::SUCCESS
            }
            Err(error) => failed(&error),
        },
        Verb::SetupStatus => crate::setup::status(),
        Verb::SetupStep(step, repair) => crate::setup::step(step, repair),
        Verb::UpdateStep(step, args) => crate::setup::update(step, &args),
        Verb::RemoveStep(step, args) => crate::setup::remove(step, &args),
        Verb::UnitFile(unit, enable) => {
            let action = if enable { "enable" } else { "disable" };
            match platform_host::runner::SystemRunner.run(
                platform_host::runner::Program::Systemctl,
                &[action, unit.name()],
            ) {
                Ok(out) if out.status == 0 => ExitCode::SUCCESS,
                Ok(out) => failed(out.stderr.trim()),
                Err(error) => failed(&error.to_string()),
            }
        }
        Verb::AssistantSetup(force, no_download) => {
            match crate::assistant_setup::run(force, no_download) {
                Ok(text) => {
                    print!("{text}");
                    ExitCode::SUCCESS
                }
                Err(error) => failed(&error),
            }
        }
        Verb::RulesApply => crate::setup::rules_apply(),
        Verb::CertificatesRenew => crate::setup::renew(),
        Verb::UpgradeMigrate => crate::setup::upgrade_migrate(),
        Verb::AgentConfigUpgrade => crate::setup::agent_config_upgrade(),
        Verb::AdminReset => crate::setup::admin_reset::run(),
        Verb::SsoOff => crate::setup::sso_off::run(),
        Verb::PasswordsOn => crate::setup::sso_off::run_as_admin(&["sso", "passwords-on"]),
        Verb::TwoStepReset => crate::setup::sso_off::run_as_admin(&["two-step", "reset", "admin"]),
        Verb::Ca(verb) => crate::helper_ca::run(verb),
        Verb::OsCheck => os_result(crate::setup::os::run_check(&SystemRunner, Path::new("/"))),
        Verb::UpdateCheck => os_result(crate::setup::appliance_update::run_check(
            &SystemRunner,
            Path::new("/"),
        )),
        Verb::UpdateFetch(version, size) => os_result(crate::setup::appliance_update::run_fetch(
            &SystemRunner,
            Path::new("/"),
            &version,
            size,
        )),
        Verb::UpdateUse(version, from_drop) => os_result(crate::setup::appliance_update::run_use(
            &SystemRunner,
            Path::new("/"),
            &version,
            from_drop,
        )),
        Verb::OsUpdate => os_result(crate::setup::os::run_update(&SystemRunner, Path::new("/"))),
        Verb::OsRestart => os_result(crate::setup::os::run_restart(&SystemRunner, Path::new("/"))),
        Verb::NetApply(args) => os_result(crate::setup::net::run_apply(
            &SystemRunner,
            Path::new("/"),
            &args,
        )),
        Verb::NetKeep => os_result(crate::setup::net::run_keep(&SystemRunner, Path::new("/"))),
        Verb::NetRevert => os_result(crate::setup::net::run_revert(&SystemRunner, Path::new("/"))),
        Verb::HostnameSet(name) => os_result(crate::setup::net::run_hostname(&SystemRunner, &name)),
        Verb::LoginPassword => os_result(
            crate::setup::login::read_password(&mut std::io::stdin()).and_then(|password| {
                let user = std::env::var("SUDO_USER").ok();
                crate::setup::login::run_password(&SystemRunner, user.as_deref(), &password)
            }),
        ),
        Verb::UpdatesSet(args) => {
            os_result(crate::setup::auto_update::run_set(Path::new("/"), &args))
        }
        Verb::AutoUpdate => crate::setup::auto_update_now(),
        Verb::DropSet(args) => os_result(crate::setup::drop::run_set(
            &SystemRunner,
            Path::new("/"),
            &args,
        )),
        Verb::SshSet(args) => os_result(crate::setup::ssh::run_set(
            &SystemRunner,
            Path::new("/"),
            &args,
        )),
        Verb::TimeSet(args) => os_result(crate::setup::time::run_set(
            &SystemRunner,
            Path::new("/"),
            &args,
        )),
        Verb::OsPowerOff => os_result(crate::setup::os::run_power_off(
            &SystemRunner,
            Path::new("/"),
        )),
        Verb::ShellOpen => {
            println!("done\topened");
            ExitCode::SUCCESS
        }
        Verb::AssistantTune(opts, _, true) => {
            let root = test_root.unwrap_or_else(|| "/".into());
            println!(
                "{}",
                crate::tune_run::auto(&opts, &root, restarter(&root).as_ref())
            );
            ExitCode::SUCCESS
        }
        Verb::AssistantTune(opts, _, false) => {
            let root = test_root.unwrap_or_else(|| "/".into());
            let result = crate::tune_run::run(&opts, &root, restarter(&root).as_ref());
            match result {
                Ok(text) => {
                    print!("{text}");
                    ExitCode::SUCCESS
                }
                Err(error) => failed(&error),
            }
        }
        Verb::Logs(unit, lines) => logs(unit, lines),
        Verb::ConfigRead(service) => match config_file::read(dir, service) {
            Ok(text) => {
                print!("{text}");
                ExitCode::SUCCESS
            }
            Err(error) => failed(&error),
        },
    }
}

fn os_result(result: Result<String, String>) -> ExitCode {
    match result {
        Ok(line) => {
            println!("{line}");
            ExitCode::SUCCESS
        }
        Err(error) => failed(&error),
    }
}

fn failed(error: &str) -> ExitCode {
    eprintln!("openvibes-admin helper: {error}");
    ExitCode::FAILURE
}

/// The journal units of `unit`: the socket and the timer say little;
/// their services say why.
fn journal_units(unit: Unit) -> Vec<&'static str> {
    match unit {
        Unit::Llm => vec![
            unit.name(),
            "openvibes-llm.service",
            "openvibes-llm-proxy.service",
        ],
        Unit::Maintenance => vec![unit.name(), "openvibes-maintenance.service"],
        Unit::Certificates => vec![unit.name(), "openvibes-certificates.service"],
        _ => vec![unit.name()],
    }
}

// One of the two places the platform starts a process (clippy.toml): a fixed
// journalctl argument vector for an allow-listed unit.
#[allow(clippy::disallowed_types)]
fn logs(unit: Unit, lines: u16) -> ExitCode {
    let mut journalctl = std::process::Command::new("/usr/bin/journalctl");
    for name in journal_units(unit) {
        journalctl.args(["-u", name]);
    }
    let status = journalctl
        .args(["-n", &lines.to_string()])
        .args(["-o", "short-iso", "--no-pager"])
        .status();
    match status {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("openvibes-admin helper: journalctl: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod journal_tests {
    use platform_host::Unit;

    #[test]
    fn the_timer_and_socket_logs_include_their_services() {
        assert_eq!(
            super::journal_units(Unit::Maintenance),
            [
                "openvibes-maintenance.timer",
                "openvibes-maintenance.service"
            ]
        );
        assert_eq!(
            super::journal_units(Unit::Certificates),
            [
                "openvibes-certificates.timer",
                "openvibes-certificates.service"
            ]
        );
        assert_eq!(
            super::journal_units(Unit::Ingest),
            ["openvibes-ingest.service"]
        );
        assert_eq!(super::journal_units(Unit::Llm).len(), 3);
    }
}
