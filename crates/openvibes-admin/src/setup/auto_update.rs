//! The appliance's automatic updates (#675, approved.md 61, Decision #664).
//! `updates-set` saves Appliance settings › Updates; `auto-update`, run
//! every hour by `openvibes-auto-update.timer`, does nothing outside the
//! window and runs once inside it: the operating system's updates (as
//! `os-update`, security fixes only or everything), then a newer OpenVIBES
//! release (the update file from GitHub, checked against the appliance's
//! keys, then Update with a backup first), then a restart when one is needed
//! and allowed. Each part is a journal line; a failed part is tried again in
//! the next hour of the same window.

use std::{fs, path::Path};

use chrono::{Duration, NaiveDateTime, Timelike};
use platform_host::{
    StepState, UpdateStep,
    runner::{Program::Dnf, Runner},
    setup::APPLIANCE_FILE,
    ssh::parse_word,
    updates::{OsChoice, UPDATES_FILE, Updates, Window},
};

use super::{Ctx, appliance_update, os, plan::Plan, update};

/// The window start (`YYYY-MM-DD`) of the last run that finished.
pub const STAMP: &str = "/var/lib/openvibes-admin/auto-update";
/// The newest release seen, `VERSION YYYY-MM-DDTHH:MM` (local time of the
/// check), 0644: Home says when it installs. Checked at most every 6 hours.
pub const LATEST: &str = "/var/lib/openvibes-admin/latest-release";
/// Automatic backups go with the pre-migration dumps.
const BACKUPS: &str = "/var/backups/openvibes";

/// What `updates-set` takes, all text until it is checked.
#[derive(clap::Args, Clone, Debug)]
pub struct SetArgs {
    /// `yes` or `no`: new OpenVIBES releases install by themselves.
    #[arg(long)]
    pub releases: String,
    /// `security`, `everything` or `none`: the operating system's updates.
    #[arg(long)]
    pub os: String,
    /// `HH:MM-HH:MM`: when updates may install, every day.
    #[arg(long)]
    pub window: String,
    /// `yes` or `no`: restart when an update needs it, inside the window.
    #[arg(long)]
    pub restart: String,
}

impl SetArgs {
    pub fn updates(&self) -> Result<Updates, String> {
        Ok(Updates {
            releases: parse_word(&self.releases)?,
            os: OsChoice::parse(&self.os)?,
            window: Window::parse(&self.window)?,
            restart: parse_word(&self.restart)?,
        })
    }
}

/// `updates-set …`: prints `done<TAB>set`.
pub(crate) fn run_set(root: &Path, args: &SetArgs) -> Result<String, String> {
    let updates = args.updates()?;
    let path = root.join(UPDATES_FILE.trim_start_matches('/'));
    let new = path.with_extension("toml.new");
    let fail = |error: std::io::Error| format!("{}: {error}", path.display());
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(fail)?;
    }
    fs::write(&new, updates.encode()).map_err(fail)?;
    fs::rename(&new, &path).map_err(fail)?;
    Ok("done\tset".into())
}

/// The day the window holding `now` began: yesterday's, after midnight in
/// a window that runs past it.
fn window_day(window: Window, now: NaiveDateTime) -> String {
    let day = if minute_of(now) < window.start {
        now.date() - Duration::days(1)
    } else {
        now.date()
    };
    day.format("%Y-%m-%d").to_string()
}

fn minute_of(now: NaiveDateTime) -> u16 {
    u16::try_from(now.hour() * 60 + now.minute()).unwrap_or(0)
}

/// One hourly run; `clock` is local time, read again before a restart
/// (an update may end after the window). Its journal lines. `plan` is the
/// saved Setup plan, `None` before Setup (then only the OS updates).
pub fn run<R: Runner>(
    runner: &R,
    root: &Path,
    plan: Option<&Plan>,
    clock: impl Fn() -> NaiveDateTime,
) -> Vec<String> {
    let now = clock();
    let at = |p: &str| root.join(p.trim_start_matches('/'));
    if !at(APPLIANCE_FILE).exists() {
        return vec!["not the appliance: nothing to do".into()];
    }
    // Whatever waited in the SFTP drop over 24 hours goes, every hour.
    let expired: Vec<String> = super::drop::expire(root, std::time::SystemTime::now())
        .into_iter()
        .map(|name| format!("drop: {name} was there over 24 hours; deleted"))
        .collect();
    let mut log = run_hour(runner, root, plan, &clock, now);
    log.splice(0..0, expired);
    log
}

/// One hourly run after the drop's clean-up.
fn run_hour<R: Runner>(
    runner: &R,
    root: &Path,
    plan: Option<&Plan>,
    clock: &impl Fn() -> NaiveDateTime,
    now: NaiveDateTime,
) -> Vec<String> {
    let at = |p: &str| root.join(p.trim_start_matches('/'));
    let settings = Updates::load(root);
    if !settings.window.contains(minute_of(now)) {
        let mut log = vec![format!("outside the window {}", settings.window)];
        // GitHub every 6 hours; the SFTP drop (#568) every hour.
        let github = stale(root, now);
        let drop = !platform_host::drop::waiting(root).is_empty();
        if settings.releases && plan.is_some() && (github || drop) {
            log.push(match newest(runner, root, now, github) {
                Ok(Some(found)) if found.from_drop => {
                    format!("OpenVIBES: {} is in the drop", found.version)
                }
                Ok(Some(found)) => format!("OpenVIBES: {} is the latest release", found.version),
                Ok(None) => "OpenVIBES: no update file in the latest release".into(),
                Err(error) => format!("OpenVIBES: {error}"),
            });
        }
        return log;
    }
    let day = window_day(settings.window, now);
    if fs::read_to_string(at(STAMP)).is_ok_and(|t| t.trim() == day) {
        return vec![format!("already done in the window of {day}")];
    }
    let mut log = Vec::new();
    let mut ok = true;
    if settings.os == OsChoice::Nothing {
        log.push("operating system: off".into());
    } else {
        let security = settings.os == OsChoice::Security;
        match os::run_upgrade(runner, root, security) {
            Ok(line) => log.push(format!("operating system: {line}")),
            Err(error) => {
                ok = false;
                log.push(format!("operating system: {error}"));
            }
        }
    }
    match (settings.releases, plan) {
        (false, _) => log.push("OpenVIBES: off".into()),
        (true, None) => log.push("OpenVIBES: not set up yet".into()),
        (true, Some(plan)) => match release(runner, root, plan, now) {
            Ok(line) => log.push(format!("OpenVIBES: {line}")),
            Err(error) => {
                ok = false;
                log.push(format!("OpenVIBES: {error}"));
            }
        },
    }
    if ok {
        let stamp = at(STAMP);
        if let Some(dir) = stamp.parent() {
            let _ = fs::create_dir_all(dir);
        }
        if let Err(error) = fs::write(&stamp, format!("{day}\n")) {
            log.push(format!("{STAMP}: {error}"));
        }
    }
    // Last: a restart ends this run too. Only inside the window.
    if settings.restart && !settings.window.contains(minute_of(clock())) {
        log.push("restart: the window is over; the next one restarts if still needed".into());
    } else if settings.restart {
        let needed = runner
            .run(Dnf, &["-q", "needs-restarting", "-r"])
            .is_ok_and(|out| out.status == 1);
        if needed {
            log.push(match os::run_restart(runner, root) {
                Ok(_) => "restart: an update needs one; restarting".into(),
                Err(error) => format!("restart: {error}"),
            });
        }
    }
    log
}

/// The last check is missing or over 6 hours old.
fn stale(root: &Path, now: NaiveDateTime) -> bool {
    let text = fs::read_to_string(root.join(LATEST.trim_start_matches('/'))).unwrap_or_default();
    let at = text
        .split_whitespace()
        .nth(1)
        .and_then(|t| NaiveDateTime::parse_from_str(t, "%Y-%m-%dT%H:%M").ok());
    at.is_none_or(|at| now - at >= Duration::hours(6) || at > now)
}

/// The newest update file: GitHub's latest release, or the SFTP drop's.
struct Found {
    version: String,
    size: u64,
    from_drop: bool,
}

/// The newest update file (asking GitHub only with `github`), recorded for
/// Home with the time GitHub was asked.
fn newest<R: Runner>(
    runner: &R,
    root: &Path,
    now: NaiveDateTime,
    github: bool,
) -> Result<Option<Found>, String> {
    // `done<TAB>VERSION<TAB>DATE<TAB>BYTES<TAB>NEW<TAB>FROM`, or `done<TAB>none`.
    let line = appliance_update::run_check_from(runner, root, github)?;
    let fields: Vec<&str> = line.split('\t').collect();
    let (Some(version), Some(size)) = (
        fields.get(1).filter(|v| **v != "none"),
        fields.get(3).and_then(|b| b.parse::<u64>().ok()),
    ) else {
        return Ok(None);
    };
    let path = root.join(LATEST.trim_start_matches('/'));
    if let Some(dir) = path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    // When GitHub was not asked, the time of its last answer stays.
    let asked = if github {
        now.format("%Y-%m-%dT%H:%M").to_string()
    } else {
        fs::read_to_string(&path)
            .ok()
            .and_then(|t| t.split_whitespace().nth(1).map(str::to_owned))
            .unwrap_or_else(|| "1970-01-01T00:00".into())
    };
    // ponytail: best effort; only Home's line reads it.
    let _ = fs::write(&path, format!("{version} {asked}\n"));
    Ok(Some(Found {
        version: (*version).to_owned(),
        size,
        from_drop: fields.get(5).is_some_and(|f| f.starts_with("drop")),
    }))
}

/// The newest release recorded, for Home's line; `None` without one.
#[must_use]
pub fn latest_seen(root: &Path) -> Option<String> {
    let text = fs::read_to_string(root.join(LATEST.trim_start_matches('/'))).ok()?;
    let version = text.split_whitespace().next()?;
    appliance_update::check_version(version).ok()?;
    Some(version.to_owned())
}

/// A newer release, if there is one: the update file, then Update.
fn release<R: Runner>(
    runner: &R,
    root: &Path,
    plan: &Plan,
    now: NaiveDateTime,
) -> Result<String, String> {
    let Some(found) = newest(runner, root, now, true)? else {
        return Ok("no update file in the latest release".into());
    };
    let version = found.version.as_str();
    let installed = env!("CARGO_PKG_VERSION");
    if !appliance_update::newer(version, installed) {
        return Ok(format!("{installed} is the newest"));
    }
    if !found.from_drop {
        appliance_update::run_fetch(runner, root, version, Some(found.size))?;
    }
    appliance_update::run_use(runner, root, version, found.from_drop)?;
    let _lock = super::system::lock(root)?;
    let dir = root.join(BACKUPS.trim_start_matches('/'));
    fs::create_dir_all(&dir).map_err(|error| format!("{BACKUPS}: {error}"))?;
    // As the TUI names a backup (`openvibes-VERSION-YYYY-MM-DD-HHMM.dump`),
    // never over an existing one or its roles file.
    let base = format!(
        "{BACKUPS}/openvibes-{installed}-{}",
        now.format("%Y-%m-%d-%H%M")
    );
    let taken = |p: &str| {
        root.join(p.trim_start_matches('/')).exists()
            || root
                .join(format!("{p}.roles.sql").trim_start_matches('/'))
                .exists()
    };
    let file = std::iter::once(format!("{base}.dump"))
        .chain((2..).map(|n| format!("{base}-{n}.dump")))
        .find(|p| !taken(p))
        .unwrap_or_default();
    let ctx = Ctx {
        runner,
        plan,
        root,
        pause: std::time::Duration::from_secs(1),
        repair: false,
    };
    let args = update::UpdateArgs {
        backup: Some(file.clone().into()),
        ..Default::default()
    };
    for step in UpdateStep::ALL {
        if let StepState::Failed(why) = update::run(&ctx, step, &args) {
            return Err(format!("{} failed: {why}", step.title()));
        }
    }
    Ok(format!("updated to {version} (backup: {file})"))
}

#[cfg(test)]
#[path = "auto_update_tests.rs"]
mod tests;
