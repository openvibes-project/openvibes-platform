//! The appliance's SFTP drop (#568, approved.md 63; #782): the upload
//! folder and the `sshd` drop-in for upload accounts, made with the first
//! upload account and taken away with the last (`accounts.rs`). Root owns
//! the chroot and the folder; the upload group may write into the folder
//! but not list it. The drop-in is checked with `sshd -t` and `sshd -T`
//! before `sshd` reloads: the previous one comes back when a check fails.
//! The first version's single account keeps working: its keys move to
//! their new place once the new drop-in is in force.

use std::{
    fs,
    os::unix::fs::{PermissionsExt, chown},
    path::{Path, PathBuf},
};

use platform_host::{
    accounts::{UPLOAD_GROUP, UPLOAD_KEYS},
    drop::{CHROOT, DROP_IN, KEYS_FILE, UPLOAD, drop_in},
    runner::{
        Program::{Sshd, Systemctl},
        Runner,
    },
};

use super::net::tail;

pub(super) fn at(root: &Path, abs: &str) -> PathBuf {
    root.join(abs.trim_start_matches('/'))
}

/// The numeric id of `name` in `/etc/group`.
pub(super) fn gid(root: &Path, name: &str) -> Option<u32> {
    fs::read_to_string(at(root, "/etc/group"))
        .ok()?
        .lines()
        .find_map(|line| {
            let mut f = line.split(':');
            (f.next() == Some(name)).then(|| f.nth(1)?.parse().ok())?
        })
}

/// Writes `text` through a `.new` file and a rename, with `mode`.
pub(super) fn write(path: &Path, text: &str, mode: u32) -> Result<(), String> {
    let fail = |error: std::io::Error| format!("{}: {error}", path.display());
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(fail)?;
    }
    let new = path.with_extension("new");
    // Never through a link left there (a person's own `.ssh`): a new file.
    remove(&new)?;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&new)
        .and_then(|mut file| std::io::Write::write_all(&mut file, text.as_bytes()))
        .map_err(fail)?;
    fs::set_permissions(&new, fs::Permissions::from_mode(mode)).map_err(fail)?;
    fs::rename(&new, path).map_err(fail)
}

/// Removes a file or a folder; one that is not there is fine.
pub(super) fn remove(path: &Path) -> Result<(), String> {
    let result = if path.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    };
    match result {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("{}: {error}", path.display()))
        }
        _ => Ok(()),
    }
}

fn put_back(path: &Path, previous: Option<&str>) -> Result<(), String> {
    match previous {
        Some(text) => write(path, text, 0o600),
        None => remove(path),
    }
}

/// `sshd -t`, then (with `user`, an upload account) what `sshd -T` says it
/// gets, then the reload; the previous drop-in comes back on any failure.
fn check_and_reload<R: Runner>(
    runner: &R,
    path: &Path,
    previous: Option<&str>,
    user: Option<&str>,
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
    if let Some(user) = user {
        let context = format!("user={user},host=localhost,addr=127.0.0.1");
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

/// The drop for `user`, an upload account that exists: the chroot and the
/// folder, the first version's keys copied to their new place, and the
/// drop-in, checked. The old keys file goes once the drop-in is in force.
pub(super) fn on<R: Runner>(runner: &R, root: &Path, user: &str) -> Result<(), String> {
    let group = gid(root, UPLOAD_GROUP).ok_or_else(|| format!("{UPLOAD_GROUP} has no group"))?;
    let fail = |p: &'static str| move |error: std::io::Error| format!("{p}: {error}");
    // sshd requires a chroot owned by root and writable by nobody else;
    // the group passes through it, others get nothing.
    fs::create_dir_all(at(root, UPLOAD)).map_err(fail(UPLOAD))?;
    chown(at(root, CHROOT), None, Some(group)).map_err(fail(CHROOT))?;
    fs::set_permissions(at(root, CHROOT), fs::Permissions::from_mode(0o750))
        .map_err(fail(CHROOT))?;
    // The group may write into the folder and pass through it, not list it.
    chown(at(root, UPLOAD), None, Some(group)).map_err(fail(UPLOAD))?;
    // Sticky: an upload account may rename only its own files (several
    // share the folder; `remove` is denied anyway).
    fs::set_permissions(at(root, UPLOAD), fs::Permissions::from_mode(0o1730))
        .map_err(fail(UPLOAD))?;
    let old_keys = at(root, KEYS_FILE);
    let moved = at(root, UPLOAD_KEYS).join(UPLOAD_GROUP);
    if old_keys.exists() && !moved.exists() {
        let text = fs::read_to_string(&old_keys).map_err(fail(KEYS_FILE))?;
        write(&moved, &text, 0o644)?;
    }
    let path = at(root, DROP_IN);
    let previous = fs::read_to_string(&path).ok();
    write(&path, &drop_in(), 0o600)?;
    check_and_reload(runner, &path, previous.as_deref(), Some(user))?;
    remove(&old_keys)
}

/// No upload account is left: the drop-in, then the chroot (uploads
/// included) and the keys go.
pub(super) fn off<R: Runner>(runner: &R, root: &Path) -> Result<(), String> {
    let path = at(root, DROP_IN);
    let previous = fs::read_to_string(&path).ok();
    put_back(&path, None)?;
    check_and_reload(runner, &path, previous.as_deref(), None)?;
    for gone in [CHROOT, KEYS_FILE, UPLOAD_KEYS] {
        remove(&at(root, gone))?;
    }
    Ok(())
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
mod tests {
    use crate::setup::fake::Fake;

    #[test]
    fn files_older_than_a_day_leave_the_drop() {
        let fake = Fake::new("drop-expire");
        let up = fake.root.join("var/lib/openvibes-drop/upload");
        std::fs::create_dir_all(&up).unwrap();
        for name in ["openvibes-appliance-update-0.3.3.tar", "half.part"] {
            let file = std::fs::File::create(up.join(name)).unwrap();
            // A time set back (as an uploader may) changes nothing: the
            // inode's change time counts.
            file.set_modified(std::time::SystemTime::UNIX_EPOCH)
                .unwrap();
        }
        let now = std::time::SystemTime::now();
        assert!(super::expire(&fake.root, now).is_empty(), "just changed");
        let tomorrow = now + std::time::Duration::from_secs(25 * 3600);
        assert_eq!(
            super::expire(&fake.root, tomorrow),
            ["half.part", "openvibes-appliance-update-0.3.3.tar"]
        );
        assert!(super::expire(&fake.root.join("nowhere"), now).is_empty());
    }
}
