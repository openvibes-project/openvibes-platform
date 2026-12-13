//! The appliance's accounts (#782, approved.md 70–71): administrators, who
//! sign in to the admin menu over SSH, and upload accounts, which can only
//! drop files into the shared upload folder over SFTP. What the screens read
//! from `/etc/passwd`, `/etc/group` and `/etc/shadow` (the menu runs as
//! root) and the checks both the TUI and the helper run; the helper's
//! `account-add`, `account-key` and `account-remove` change them.

use std::path::{Path, PathBuf};

use crate::drop::{DropKey, KEYS_FILE, keys_text};

/// Upload accounts' group: the SFTP drop's `Match Group`. The first
/// version's single account, `openvibes-drop`, has it as its own group.
pub const UPLOAD_GROUP: &str = "openvibes-drop";
/// Upload accounts' keys, one file per account (0644 root); `sshd` reads it.
pub const UPLOAD_KEYS: &str = "/etc/openvibes/upload-keys";
/// Administrators' group: sudo opens the menu for it (the kickstart's rule).
pub const ADMIN_GROUP: &str = "wheel";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Admin,
    Upload,
}

impl Kind {
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Kind::Admin => "admin",
            Kind::Upload => "upload",
        }
    }

    pub fn parse(word: &str) -> Result<Kind, String> {
        match word {
            "admin" => Ok(Kind::Admin),
            "upload" => Ok(Kind::Upload),
            other => Err(format!("{other} is not admin or upload")),
        }
    }
}

/// One account, as the Accounts page lists it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Account {
    pub name: String,
    pub kind: Kind,
    pub home: String,
    pub keys: Vec<DropKey>,
    /// It has a usable password (`/etc/shadow`); new accounts never do.
    pub password: bool,
}

impl Account {
    /// The list's value: "administrator · password and 1 key".
    #[must_use]
    pub fn summary(&self) -> String {
        let kind = match self.kind {
            Kind::Admin => "administrator",
            Kind::Upload => "upload",
        };
        let keys = match self.keys.len() {
            0 => "no key".to_owned(),
            1 => "1 key".to_owned(),
            n => format!("{n} keys"),
        };
        if self.password {
            format!("{kind} · password and {keys}")
        } else {
            format!("{kind} · {keys}")
        }
    }

    /// Where its keys are: `authorized_keys` in an administrator's home, the
    /// upload account's file in [`UPLOAD_KEYS`] (the first version's account
    /// keeps [`KEYS_FILE`] until its keys change).
    #[must_use]
    pub fn keys_file(&self, root: &Path) -> PathBuf {
        let at = |p: &str| root.join(p.trim_start_matches('/'));
        match self.kind {
            Kind::Admin => at(&self.home).join(".ssh/authorized_keys"),
            Kind::Upload => {
                let own = at(UPLOAD_KEYS).join(&self.name);
                if !own.exists() && self.name == UPLOAD_GROUP && at(KEYS_FILE).exists() {
                    at(KEYS_FILE)
                } else {
                    own
                }
            }
        }
    }
}

/// `/etc/passwd` lines: (name, uid, gid, home).
fn passwd(root: &Path) -> Vec<(String, u32, u32, String)> {
    let text = std::fs::read_to_string(root.join("etc/passwd")).unwrap_or_default();
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split(':').collect();
            Some((
                (*f.first()?).to_owned(),
                f.get(2)?.parse().ok()?,
                f.get(3)?.parse().ok()?,
                (*f.get(5)?).to_owned(),
            ))
        })
        .collect()
}

/// A group's id and members from `/etc/group`.
fn group(root: &Path, name: &str) -> Option<(u32, Vec<String>)> {
    let text = std::fs::read_to_string(root.join("etc/group")).ok()?;
    text.lines().find_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        (f.first() == Some(&name)).then(|| {
            let gid = f.get(2)?.parse().ok()?;
            let members = f
                .get(3)
                .map(|m| {
                    m.split(',')
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            Some((gid, members))
        })?
    })
}

/// The accounts with a usable password in `/etc/shadow`.
fn with_password(root: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(root.join("etc/shadow")).unwrap_or_default();
    text.lines()
        .filter_map(|line| {
            let mut f = line.split(':');
            let name = f.next()?;
            let hash = f.next()?;
            let usable = !hash.is_empty() && !hash.starts_with(['!', '*']);
            usable.then(|| name.to_owned())
        })
        .collect()
}

/// Every account the page manages, administrators first, each by name:
/// people (uid 1000 to 59999) in [`ADMIN_GROUP`], and system accounts
/// (`useradd --system`) in [`UPLOAD_GROUP`]. Never root.
#[must_use]
pub fn load(root: &Path) -> Vec<Account> {
    let admins = group(root, ADMIN_GROUP).map(|g| g.1).unwrap_or_default();
    let upload = group(root, UPLOAD_GROUP);
    let passwords = with_password(root);
    let mut out: Vec<Account> = passwd(root)
        .into_iter()
        // Never root, whatever its groups.
        .filter(|(name, uid, ..)| *uid != 0 && name != "root")
        .filter_map(|(name, uid, gid, home)| {
            // People in wheel first: upload accounts are system accounts.
            let kind = if (1000..60000).contains(&uid) && admins.contains(&name) {
                Kind::Admin
            } else if uid < 1000
                && upload
                    .as_ref()
                    .is_some_and(|(g, m)| *g == gid || m.contains(&name))
            {
                Kind::Upload
            } else {
                return None;
            };
            let mut account = Account {
                password: kind == Kind::Admin && passwords.contains(&name),
                name,
                kind,
                home,
                keys: Vec::new(),
            };
            account.keys =
                keys_text(&std::fs::read_to_string(account.keys_file(root)).unwrap_or_default());
            Some(account)
        })
        .collect();
    out.sort_by(|a, b| (a.kind == Kind::Upload, &a.name).cmp(&(b.kind == Kind::Upload, &b.name)));
    out
}

/// A new account's name: lower-case letters, digits and `-`, starting with a
/// letter, at most 32, and not taken by any account on the host.
pub fn check_name(root: &Path, name: &str) -> Result<(), String> {
    let ok = name.len() <= 32
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if !ok {
        return Err("Lower-case letters, digits and -, starting with a letter".into());
    }
    if passwd(root).iter().any(|(n, ..)| n == name) {
        return Err(format!("{name} is already an account on this host"));
    }
    Ok(())
}

#[cfg(test)]
#[path = "accounts_tests.rs"]
mod tests;
