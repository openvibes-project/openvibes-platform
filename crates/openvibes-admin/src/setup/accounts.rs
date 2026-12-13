//! The appliance's account verbs (#782, approved.md 71): `account-add`
//! makes an administrator (in wheel, so sudo opens the menu; a home with
//! the key in `.ssh/authorized_keys`) or an upload account (in the upload
//! group, no shell, its key in its own file; the drop's folder and `sshd`
//! drop-in with the first one). Never a password: keys only. `account-key`
//! adds or removes one key, keeping every other line of the file;
//! `account-remove` takes an account away, never the one signed in or the
//! last administrator, and the drop with the last upload account.

use std::{
    fs,
    os::unix::fs::{PermissionsExt, chown},
    path::Path,
};

use platform_host::{
    accounts::{ADMIN_GROUP, Account, Kind, UPLOAD_GROUP, UPLOAD_KEYS, check_name, load},
    drop::{KEYS_FILE, MAX_KEYS, parse_key},
    runner::{
        Program,
        Program::{Groupadd, Groupdel, Restorecon, Useradd, Userdel},
        Runner,
    },
};

use super::{drop, net::tail};

/// What `account-add` takes, all text until it is checked.
#[derive(clap::Args, Clone, Debug)]
pub struct AddArgs {
    /// `admin` or `upload`.
    #[arg(long)]
    pub kind: String,
    #[arg(long)]
    pub name: String,
    /// Its first public key.
    #[arg(long)]
    pub key: String,
}

/// What `account-key` takes: one key to add or to remove.
#[derive(clap::Args, Clone, Debug)]
pub struct KeyArgs {
    #[arg(long)]
    pub name: String,
    #[arg(long, conflicts_with = "remove", required_unless_present = "remove")]
    pub add: Option<String>,
    #[arg(long)]
    pub remove: Option<String>,
}

fn ok<R: Runner>(runner: &R, program: Program, args: &[&str]) -> Result<(), String> {
    let out = runner
        .run(program, args)
        .map_err(|error| format!("{}: {error}", program.path()))?;
    if out.status != 0 {
        let name = program.path().rsplit('/').next().unwrap_or_default();
        return Err(format!("{name} {}: {}", args.join(" "), tail(&out.stderr)));
    }
    Ok(())
}

/// The account `name` as the page sees it.
fn find(root: &Path, name: &str) -> Result<Account, String> {
    load(root)
        .into_iter()
        .find(|a| a.name == name)
        .ok_or_else(|| format!("{name} is not an administrator or upload account"))
}

/// `name`'s uid and gid in `/etc/passwd`.
fn ids(root: &Path, name: &str) -> Option<(u32, u32)> {
    fs::read_to_string(drop::at(root, "/etc/passwd"))
        .ok()?
        .lines()
        .find_map(|line| {
            let f: Vec<&str> = line.split(':').collect();
            (f.first() == Some(&name))
                .then(|| Some((f.get(2)?.parse().ok()?, f.get(3)?.parse().ok()?)))?
        })
}

/// Writes an account's keys file: root's 0644 for an upload account; the
/// administrator's own 0600, in a 0700 `.ssh`, labelled for sshd.
fn write_keys<R: Runner>(
    runner: &R,
    root: &Path,
    account: &Account,
    text: &str,
) -> Result<(), String> {
    let path = account.keys_file(root);
    if account.kind == Kind::Upload {
        return drop::write(&path, text, 0o644);
    }
    let (uid, gid) =
        ids(root, &account.name).ok_or_else(|| format!("{} has no ids", account.name))?;
    let dir = path.parent().ok_or("no .ssh folder")?;
    let fail = |error: std::io::Error| format!("{}: {error}", dir.display());
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(fail)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(fail)?;
        chown(dir, Some(uid), Some(gid)).map_err(fail)?;
    }
    drop::write(&path, text, 0o600)?;
    chown(&path, Some(uid), Some(gid)).map_err(fail)?;
    let shown = format!("/{}", dir.strip_prefix(root).unwrap_or(dir).display());
    ok(runner, Restorecon, &["-RF", &shown])
}

fn today() -> String {
    chrono::Local::now().format("%Y-%m-%d").to_string()
}

/// `account-add --kind K --name N --key LINE`: prints `done<TAB>added`.
pub(crate) fn run_add<R: Runner>(
    runner: &R,
    root: &Path,
    args: &AddArgs,
) -> Result<String, String> {
    let kind = Kind::parse(&args.kind)?;
    check_name(root, &args.name)?;
    let key = parse_key(&args.key)?;
    let name = args.name.as_str();
    match kind {
        Kind::Admin => ok(
            runner,
            Useradd,
            &[
                "--create-home",
                "--groups",
                ADMIN_GROUP,
                "--shell",
                "/bin/bash",
                "--comment",
                "OpenVIBES administrator",
                name,
            ],
        )?,
        Kind::Upload => {
            if drop::gid(root, UPLOAD_GROUP).is_none() {
                ok(runner, Groupadd, &["--system", UPLOAD_GROUP])?;
            }
            ok(
                runner,
                Useradd,
                &[
                    "--system",
                    "--gid",
                    UPLOAD_GROUP,
                    "--no-create-home",
                    "--home-dir",
                    "/upload",
                    "--shell",
                    "/sbin/nologin",
                    "--comment",
                    "OpenVIBES upload",
                    name,
                ],
            )?;
        }
    }
    let made = || -> Result<(), String> {
        let account = find(root, name)?;
        write_keys(
            runner,
            root,
            &account,
            &format!("# added {}\n{}\n", today(), key.line),
        )?;
        if kind == Kind::Upload {
            drop::on(runner, root, name)?;
        }
        Ok(())
    };
    if let Err(why) = made() {
        // Nothing half made stays: the account goes again.
        let _ = drop::remove(&drop::at(root, UPLOAD_KEYS).join(name));
        let _ = ok(runner, Userdel, &["--remove", name]);
        return Err(why);
    }
    Ok("done\tadded".into())
}

/// `account-key --name N --add LINE | --remove LINE`: prints `done<TAB>keys`.
pub(crate) fn run_key<R: Runner>(
    runner: &R,
    root: &Path,
    args: &KeyArgs,
) -> Result<String, String> {
    let account = find(root, &args.name)?;
    let text = fs::read_to_string(account.keys_file(root)).unwrap_or_default();
    let new = if let Some(line) = &args.add {
        let key = parse_key(line)?;
        if account.keys.iter().any(|k| k.line == key.line) {
            return Err("This key is already there".into());
        }
        if account.keys.len() >= MAX_KEYS {
            return Err(format!("At most {MAX_KEYS} keys"));
        }
        let sep = if text.is_empty() || text.ends_with('\n') {
            ""
        } else {
            "\n"
        };
        format!("{text}{sep}# added {}\n{}\n", today(), key.line)
    } else {
        let key = parse_key(args.remove.as_deref().unwrap_or_default())?;
        if !account.keys.iter().any(|k| k.line == key.line) {
            return Err("That key is not there".into());
        }
        if account.keys.len() == 1 && !account.password {
            return Err(format!(
                "{} signs in with this key only: remove the account instead",
                account.name
            ));
        }
        let lines: Vec<&str> = text.lines().collect();
        let mut kept: Vec<&str> = Vec::new();
        for line in lines {
            if parse_key(line).is_ok_and(|k| k.line == key.line) {
                // Its `# added` line goes with it.
                if kept.last().is_some_and(|l| l.starts_with("# added ")) {
                    kept.pop();
                }
            } else {
                kept.push(line);
            }
        }
        kept.iter().map(|l| format!("{l}\n")).collect()
    };
    write_keys(runner, root, &account, &new)?;
    Ok("done\tkeys".into())
}

/// `account-remove NAME`; `me` is who ran sudo. Prints `done<TAB>removed`.
pub(crate) fn run_remove<R: Runner>(
    runner: &R,
    root: &Path,
    name: &str,
    me: Option<&str>,
) -> Result<String, String> {
    let account = find(root, name)?;
    if me == Some(name) {
        return Err("You are signed in as this account: it cannot be removed".into());
    }
    let all = load(root);
    if account.kind == Kind::Admin && all.iter().filter(|a| a.kind == Kind::Admin).count() == 1 {
        return Err("The last administrator cannot be removed".into());
    }
    match account.kind {
        Kind::Admin => ok(runner, Userdel, &["--remove", name])?,
        Kind::Upload => {
            ok(runner, Userdel, &[name])?;
            drop::remove(&drop::at(root, UPLOAD_KEYS).join(name))?;
            if name == UPLOAD_GROUP {
                drop::remove(&drop::at(root, KEYS_FILE))?;
            }
            if !all.iter().any(|a| a.kind == Kind::Upload && a.name != name) {
                drop::off(runner, root)?;
                if drop::gid(root, UPLOAD_GROUP).is_some() {
                    ok(runner, Groupdel, &[UPLOAD_GROUP])?;
                }
            }
        }
    }
    Ok("done\tremoved".into())
}

#[cfg(test)]
#[path = "accounts_tests.rs"]
mod tests;
