//! The last remove step, `admin`: the tool itself, what rpm kept of it, the
//! repository and its signing key. Split from `remove.rs` (size).

use std::{fs, io::ErrorKind};

use platform_host::{
    StepState,
    runner::{Program::Rpm, Runner},
};

use super::{Ctx, RemoveArgs, installed, remove_file_or_dir};

/// The package repository install.sh writes, and the signing key file it
/// installs next to it (removed once no other OpenVIBES package is left).
const REPO_DIR: &str = "/etc/yum.repos.d";
const KEY_FILE: &str = "/etc/pki/rpm-gpg/RPM-GPG-KEY-openvibes";
/// The OpenVIBES packages key in rpm's database, `gpg-pubkey-<VERSION>-<REL>`:
/// VERSION is the last eight hex digits of the fingerprint with RPM 4 and
/// the whole fingerprint with RPM 6 (see packaging/rpm/openvibes-packages.gpg).
/// Never another key.
const KEY_VERSIONS: [&str; 2] = ["7786da36", "710ad8afb7afe6e864c0cdc4e134baf37786da36"];
/// dnf's per-repository caches (`<repo id>-<16 hex digits>`), and dnf4's
/// top-level files for the repository, by exact name.
const CACHES: [&str; 2] = ["/var/cache/libdnf5", "/var/cache/dnf"];
const DNF4_FILES: [&str; 2] = ["openvibes.solv", "openvibes-filenames.solvx"];
/// Automatic pre-migration dumps (auto_migrate.rs).
pub(super) const BACKUPS: &str = "/var/backups/openvibes";
/// What Reset keeps in /etc/openvibes (#667): the appliance's marker, its
/// first account, the OS update status, the backup choices and Appliance
/// settings › Updates (#675) and the SFTP drop's keys (#568; its account,
/// folder and sshd drop-in are outside what Reset deletes); the
/// administration tool's own configuration stays as rpm's.
pub(super) const APPLIANCE_KEEPS: [&str; 6] = [
    platform_host::setup::APPLIANCE_FILE,
    "/etc/openvibes/first-account",
    platform_host::os_updates::OS_UPDATES_FILE,
    super::backup::MEMORY,
    "/etc/openvibes/updates.toml",
    platform_host::drop::KEYS_FILE,
];
/// The administration tool's package's account and group (sysusers).
pub(super) const TOOL_ACCOUNTS: [&str; 2] = ["openvibes-admin", "openvibes-operators"];

/// Removes every entry of `dir` that `ours` accepts; their paths. A missing
/// directory is fine; any other error stops the step.
fn remove_matching<R: Runner>(
    ctx: &Ctx<R>,
    dir: &str,
    ours: impl Fn(&str) -> bool,
) -> Result<Vec<String>, String> {
    let entries = match fs::read_dir(ctx.path(dir)) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("{dir}: {error}")),
    };
    let mut gone = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| format!("{dir}: {error}"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if ours(&name) {
            remove_file_or_dir(&entry.path())?;
            gone.push(format!("{dir}/{name}"));
        }
    }
    Ok(gone)
}

/// Last: the administration tool itself (this helper is part of it; the
/// running process keeps its file until it exits), what rpm kept of it,
/// its state, and the package repository, its signing key and caches once
/// no other OpenVIBES package is left. Only for the whole platform:
/// removing one part leaves the tool. With `--everything` (a confirmation)
/// nothing may stay; without it the configuration and data are kept and
/// listed.
///
/// Order matters: the package goes after every other fallible operation,
/// because without it no retry is possible; after it only unlinks of fixed
/// paths run. Every part first checks whether it is still there, so a
/// repeat is safe.
pub fn remove_admin<R: Runner>(ctx: &Ctx<R>, args: &RemoveArgs) -> Result<StepState, String> {
    if !ctx
        .plan
        .components
        .iter()
        .all(|c| args.components.contains(c))
    {
        return Ok(StepState::Skipped(
            "the administration tool stays: other parts remain".into(),
        ));
    }
    let mut done = Vec::new();
    let others: Vec<String> = ctx
        .ok(Rpm, &["-qa", "openvibes-*"])?
        .lines()
        .map(|l| l.trim().to_owned())
        .filter(|l| !l.is_empty() && !l.starts_with("openvibes-admin-"))
        .filter(|l| l != "openvibes-admin")
        .collect();
    let mut notes = Vec::new();
    if others.is_empty() {
        // The appliance's own package source (#558) belongs to the
        // appliance, not to Setup: it stays, so Setup works again offline.
        done.extend(remove_matching(ctx, REPO_DIR, |n| {
            n.starts_with("openvibes") && n.ends_with(".repo") && n != "openvibes-appliance.repo"
        })?);
        if ctx.exists(KEY_FILE) {
            remove_file_or_dir(&ctx.path(KEY_FILE))?;
            done.push(KEY_FILE.to_owned());
        }
        for cache in CACHES {
            done.extend(remove_matching(ctx, cache, |n| {
                DNF4_FILES.contains(&n)
                    || n.strip_prefix("openvibes-").is_some_and(|id| {
                        id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit())
                    })
            })?);
        }
        // Exit 1 when no key is installed: the output is what counts.
        let keys = ctx.stdout(
            Rpm,
            &[
                "-q",
                "gpg-pubkey",
                "--qf",
                "%{NAME}-%{VERSION}-%{RELEASE}\t%{VERSION}\t%{SUMMARY}\n",
            ],
        )?;
        for line in keys.lines() {
            let mut field = line.split('\t');
            let (Some(name), Some(version), Some(summary)) =
                (field.next(), field.next(), field.next())
            else {
                continue;
            };
            if KEY_VERSIONS.contains(&version) && summary.contains("OpenVIBES packages") {
                ctx.ok(Rpm, &["-e", name])?;
                done.push(name.to_owned());
            }
        }
    } else {
        notes.push(format!(
            "the package repository stays: {} still uses it",
            others.join(" ")
        ));
    }
    if args.confirm.is_some() {
        remove_file_or_dir(&ctx.path("/var/lib/openvibes-admin"))?;
        remove_file_or_dir(&ctx.path(BACKUPS))?;
        // Everything in /etc/openvibes except what the retry and rpm need.
        done.extend(remove_matching(ctx, "/etc/openvibes", |n| {
            n != "admin.toml" && n != "setup.toml"
        })?);
        done.push("its data and configuration".into());
    } else {
        notes.push(
            "kept: /etc/openvibes, /var/lib/openvibes-*, /etc/openvibes-agent, \
             the openvibes database and its roles, the service accounts and groups, \
             /var/backups/openvibes"
                .into(),
        );
    }
    // The last fallible call. `rpm -e` refuses when something depends on
    // the tool; dnf would silently remove the dependants.
    if installed(ctx, "openvibes-admin") {
        ctx.ok(Rpm, &["-e", "openvibes-admin"])?;
        done.insert(0, "openvibes-admin".to_owned());
    }
    if args.confirm.is_some() {
        // Only unlinks of fixed paths remain; there is nothing left to retry with.
        let _ = remove_matching(ctx, "/etc/sudoers.d", |n| {
            n.starts_with("openvibes-operators")
        });
        let _ = remove_file_or_dir(&ctx.path("/etc/openvibes"));
        // systemd's "last ran" stamp of the nightly clean-up timer.
        let _ = remove_matching(ctx, "/var/lib/systemd/timers", |n| {
            n.starts_with("stamp-openvibes-")
        });
    }
    let text = if done.is_empty() {
        "nothing left to remove".to_owned()
    } else {
        format!("removed {}", done.join(", "))
    };
    if others.is_empty() && args.confirm.is_some() {
        notes.push(
            "this program closes here: nothing of OpenVIBES remains to remove by hand".into(),
        );
    } else if others.is_empty() {
        notes.push("this program closes here; the rest is removed".into());
    } else {
        notes.push("this program closes here".into());
    }
    Ok(StepState::Done(format!("{text}; {}", notes.join("; "))))
}

/// The end of Reset's Purge (#667), once the data is gone: earlier backups
/// when asked, then the rest of /etc/openvibes but the tool's and the
/// appliance's files, the plan last, so Setup opens next. The job ends here.
pub fn finish_reset<R: Runner>(ctx: &Ctx<R>, args: &RemoveArgs) -> Result<String, String> {
    let mut gone = Vec::new();
    if args.delete_old_backups {
        if ctx.exists(BACKUPS) {
            remove_file_or_dir(&ctx.path(BACKUPS))?;
            gone.push(BACKUPS.to_owned());
        }
        if let Some(folder) = backup_folder(ctx, args) {
            let new = args.backup.as_ref().and_then(|p| p.file_name()?.to_str());
            let kept = |name: &str| {
                new.is_some_and(|new| name == new || name == format!("{new}.roles.sql"))
            };
            let dumps = remove_matching(ctx, &folder, |name| {
                let ours = name.starts_with("openvibes-")
                    && (name.ends_with(".dump") || name.ends_with(".dump.roles.sql"));
                // Files only: a folder or a link of that name is not a backup.
                let file = fs::symlink_metadata(ctx.path(&format!("{folder}/{name}")))
                    .is_ok_and(|m| m.is_file());
                ours && file && !kept(name)
            })?;
            gone.extend(dumps);
        }
    }
    let mut keeps: Vec<&str> = APPLIANCE_KEEPS
        .iter()
        .filter_map(|path| path.strip_prefix("/etc/openvibes/"))
        .collect();
    keeps.extend(["admin.toml", "setup.toml"]);
    remove_matching(ctx, "/etc/openvibes", |n| !keeps.contains(&n))?;
    // systemd's "last ran" stamp of the nightly clean-up timer.
    remove_matching(ctx, "/var/lib/systemd/timers", |n| {
        n.starts_with("stamp-openvibes-")
    })?;
    // The plan last: without it the tool opens Setup.
    remove_file_or_dir(&ctx.path(platform_host::SETUP_FILE))?;
    finish(ctx, &StepState::Done(String::new()));
    Ok(match gone.len() {
        0 => "; the appliance is reset".into(),
        n => format!("; the appliance is reset; {n} earlier backups deleted"),
    })
}

/// The folder of this run's backup, else the one the TUI remembered.
fn backup_folder<R: Runner>(ctx: &Ctx<R>, args: &RemoveArgs) -> Option<String> {
    let folder = match &args.backup {
        Some(file) => file.parent()?.to_str()?.to_owned(),
        None => {
            let table: toml::Table = ctx.read(super::backup::MEMORY).ok()?.parse().ok()?;
            table.get("folder")?.as_str()?.to_owned()
        }
    };
    super::backup::check_path(std::path::Path::new(&folder)).ok()?;
    // Never a folder Reset deletes anyway, nor the system's own.
    (folder != "/" && super::removed_by_everything(std::path::Path::new(&folder)).is_none())
        .then_some(folder)
}

/// The job is over. A finished whole-platform run also drops the lock file
/// it holds and a failed Replace's progress file (tmpfs, but nothing of ours
/// stays); a skipped one is not the end.
pub fn finish<R: Runner>(ctx: &Ctx<R>, state: &StepState) {
    ctx.job_end();
    if matches!(state, StepState::Done(_)) {
        let _ = fs::remove_file(ctx.path("/run/openvibes-admin/setup.lock"));
        // A failed Replace leaves its step list for the TUI, a download
        // its progress.
        for file in [crate::setup::replace::PROGRESS, crate::model_progress::FILE] {
            let progress = ctx.path(file);
            let _ = fs::remove_file(progress.with_extension("tmp"));
            let _ = fs::remove_file(progress);
        }
        let _ = fs::remove_dir(ctx.path("/run/openvibes-admin"));
    }
}
