//! The appliance's SFTP drop (#568, approved.md 63): `drop-set --on yes
//! --key LINE…` makes the account `openvibes-drop` (no shell, no home of
//! its own), its chroot and upload folder (root's; the account may write
//! into the folder but not list it), its keys file and its `sshd` drop-in,
//! checked with `sshd -t` and `sshd -T` before `sshd` reloads: the previous
//! drop-in comes back when a check fails. `--on no` takes all of it away,
//! uploads included. Before Setup too: no plan is needed.

use std::{
    fs,
    os::unix::fs::{PermissionsExt, chown},
    path::Path,
};

use platform_host::{
    drop::{
        ACCOUNT, CHROOT, DROP_IN, DropKey, KEYS_FILE, MAX_KEYS, UPLOAD, drop_in, keys_file,
        keys_text, parse_key,
    },
    runner::{
        Program::{Sshd, Systemctl, Useradd, Userdel},
        Runner,
    },
    ssh::parse_word,
};

use super::net::tail;

/// What `drop-set` takes, all text until it is checked.
#[derive(clap::Args, Clone, Debug)]
pub struct SetArgs {
    /// `yes` or `no`: the drop account is on.
    #[arg(long)]
    pub on: String,
    /// A public key that may upload (repeat for each).
    #[arg(long = "key")]
    pub keys: Vec<String>,
}

impl SetArgs {
    /// On or off, and the keys, checked.
    pub fn checked(&self) -> Result<(bool, Vec<DropKey>), String> {
        let on = parse_word(&self.on)?;
        if on && self.keys.is_empty() {
            return Err("Add a key first: the drop takes keys only".into());
        }
        if self.keys.len() > MAX_KEYS {
            return Err(format!("At most {MAX_KEYS} keys"));
        }
        let keys = self
            .keys
            .iter()
            .map(|k| parse_key(k))
            .collect::<Result<Vec<_>, _>>()?;
        Ok((on, keys))
    }
}

fn at(root: &Path, abs: &str) -> std::path::PathBuf {
    root.join(abs.trim_start_matches('/'))
}

/// The numeric id of `name` in `/etc/group`.
fn gid(root: &Path, name: &str) -> Option<u32> {
    fs::read_to_string(at(root, "/etc/group"))
        .ok()?
        .lines()
        .find_map(|line| {
            let mut f = line.split(':');
            (f.next() == Some(name)).then(|| f.nth(1)?.parse().ok())?
        })
}

fn has_account(root: &Path) -> bool {
    fs::read_to_string(at(root, "/etc/passwd"))
        .unwrap_or_default()
        .lines()
        .any(|line| line.starts_with(&format!("{ACCOUNT}:")))
}

fn write(path: &Path, text: &str, mode: u32) -> Result<(), String> {
    let fail = |error: std::io::Error| format!("{}: {error}", path.display());
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(fail)?;
    }
    let new = path.with_extension("new");
    fs::write(&new, text).map_err(fail)?;
    fs::set_permissions(&new, fs::Permissions::from_mode(mode)).map_err(fail)?;
    fs::rename(&new, path).map_err(fail)
}

fn put_back(path: &Path, previous: Option<&str>) -> Result<(), String> {
    match previous {
        Some(text) => write(path, text, 0o600),
        None => match fs::remove_file(path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                Err(format!("{}: {error}", path.display()))
            }
            _ => Ok(()),
        },
    }
}

/// `sshd -t`, then (on) what `sshd -T` says the account gets, then the
/// reload; the previous drop-in comes back on any failure.
fn check_and_reload<R: Runner>(
    runner: &R,
    path: &Path,
    previous: Option<&str>,
    on: bool,
) -> Result<(), String> {
    let run = |args: &[&str]| {
        runner
            .run(Sshd, args)
            .map_err(|error| format!("{}: {error}", Sshd.path()))
    };
    let checked = run(&["-t"])?;
    if checked.status != 0 {
        put_back(path, previous)?;
        return Err(format!(
            "sshd would not accept it, so nothing changed: {}",
            tail(&checked.stderr)
        ));
    }
    if on {
        let context = format!("user={ACCOUNT},host=localhost,addr=127.0.0.1");
        let shown = run(&["-T", "-C", &context])?;
        let text = shown.stdout.to_ascii_lowercase();
        let has = |line: &str| text.lines().any(|l| l.trim().starts_with(line));
        let ours = shown.status == 0
            && has(&format!("chrootdirectory {CHROOT}"))
            && has("forcecommand internal-sftp")
            && has("passwordauthentication no");
        if !ours {
            put_back(path, previous)?;
            return Err(
                "another file in /etc/ssh/sshd_config.d overrides the drop, so nothing changed"
                    .into(),
            );
        }
    }
    let reloaded = runner
        .run(Systemctl, &["reload", "sshd.service"])
        .map_err(|error| format!("{}: {error}", Systemctl.path()))?;
    if reloaded.status != 0 {
        put_back(path, previous)?;
        return Err(format!(
            "sshd did not reload, so nothing changed: {}",
            tail(&reloaded.stderr)
        ));
    }
    Ok(())
}

/// `drop-set --on yes|no [--key LINE]…`: prints `done<TAB>on` or `done<TAB>off`.
pub(crate) fn run_set<R: Runner>(
    runner: &R,
    root: &Path,
    args: &SetArgs,
) -> Result<String, String> {
    let (on, keys) = args.checked()?;
    let path = at(root, DROP_IN);
    let previous = fs::read_to_string(&path).ok();
    if !on {
        put_back(&path, None)?;
        check_and_reload(runner, &path, previous.as_deref(), false)?;
        // sshd no longer lets it in: the account, its folder and keys go.
        if has_account(root) {
            let out = runner
                .run(Userdel, &[ACCOUNT])
                .map_err(|error| format!("{}: {error}", Userdel.path()))?;
            if out.status != 0 {
                return Err(format!("userdel {ACCOUNT}: {}", tail(&out.stderr)));
            }
        }
        for gone in [CHROOT, KEYS_FILE] {
            let p = at(root, gone);
            let result = if p.is_dir() {
                fs::remove_dir_all(&p)
            } else {
                fs::remove_file(&p)
            };
            if let Err(error) = result
                && error.kind() != std::io::ErrorKind::NotFound
            {
                return Err(format!("{gone}: {error}"));
            }
        }
        return Ok("done\toff".into());
    }
    if !has_account(root) {
        // A system account in its own group; the chroot's upload folder is
        // where the session starts.
        let out = runner
            .run(
                Useradd,
                &[
                    "--system",
                    "--user-group",
                    "--no-create-home",
                    "--home-dir",
                    "/upload",
                    "--shell",
                    "/sbin/nologin",
                    "--comment",
                    "OpenVIBES update drop",
                    ACCOUNT,
                ],
            )
            .map_err(|error| format!("{}: {error}", Useradd.path()))?;
        if out.status != 0 {
            return Err(format!("useradd {ACCOUNT}: {}", tail(&out.stderr)));
        }
    }
    let group = gid(root, ACCOUNT).ok_or_else(|| format!("{ACCOUNT} has no group"))?;
    let fail = |p: &'static str| move |error: std::io::Error| format!("{p}: {error}");
    // sshd requires a chroot owned by root and writable by nobody else;
    // the account passes through it by its group, others get nothing.
    fs::create_dir_all(at(root, UPLOAD)).map_err(fail(UPLOAD))?;
    chown(at(root, CHROOT), None, Some(group)).map_err(fail(CHROOT))?;
    fs::set_permissions(at(root, CHROOT), fs::Permissions::from_mode(0o750))
        .map_err(fail(CHROOT))?;
    // The account may write into the folder and pass through it, not list it.
    // Root made it; only its group changes.
    chown(at(root, UPLOAD), None, Some(group)).map_err(fail(UPLOAD))?;
    fs::set_permissions(at(root, UPLOAD), fs::Permissions::from_mode(0o730))
        .map_err(fail(UPLOAD))?;
    let keys_path = at(root, KEYS_FILE);
    let old_keys = fs::read_to_string(&keys_path).ok();
    // A key already there keeps the day it was added.
    let before = keys_text(old_keys.as_deref().unwrap_or_default());
    let keys: Vec<DropKey> = keys
        .into_iter()
        .map(|mut key| {
            key.added = before
                .iter()
                .find(|b| b.line == key.line)
                .and_then(|b| b.added.clone());
            key
        })
        .collect();
    let today = chrono::Local::now().format("%Y-%m-%d").to_string();
    write(&keys_path, &keys_file(&keys, &today), 0o644)?;
    write(&path, &drop_in(), 0o600)?;
    if let Err(error) = check_and_reload(runner, &path, previous.as_deref(), true) {
        // The keys as they were, too: nothing changed.
        let _ = match old_keys {
            Some(text) => write(&keys_path, &text, 0o644),
            None => fs::remove_file(&keys_path).map_err(|e| e.to_string()),
        };
        return Err(error);
    }
    Ok("done\ton".into())
}

/// How long a file may wait in the drop (user, 2026-12-05).
pub const KEEP: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

/// Deletes what has been in the drop longer than [`KEEP`] at `now`: files
/// (finished or half-uploaded, any name) by their inode's last change, and
/// anything else the account managed to leave. Run every hour by
/// `auto-update`. The names deleted.
pub(crate) fn expire(root: &Path, now: std::time::SystemTime) -> Vec<String> {
    let Ok(entries) = fs::read_dir(at(root, UPLOAD)) else {
        return Vec::new();
    };
    let mut gone = Vec::new();
    for entry in entries.flatten() {
        let Ok(meta) = entry.path().symlink_metadata() else {
            continue;
        };
        // The inode's change time: the uploader may set a file's times over
        // SFTP, but setting them changes this one (security review).
        use std::os::unix::fs::MetadataExt;
        let changed = std::time::UNIX_EPOCH
            + std::time::Duration::from_secs(u64::try_from(meta.ctime()).unwrap_or(0));
        let old = now.duration_since(changed).is_ok_and(|age| age >= KEEP);
        if !old {
            continue;
        }
        let removed = if meta.is_dir() {
            fs::remove_dir_all(entry.path())
        } else {
            fs::remove_file(entry.path())
        };
        if removed.is_ok() {
            gone.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    gone.sort();
    gone
}

#[cfg(test)]
#[path = "drop_tests.rs"]
mod tests;
