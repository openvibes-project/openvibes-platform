//! The appliance's SFTP drop (#568, approved.md 63, Decision #664): an
//! account, [`ACCOUNT`], that can only upload files over SFTP into
//! [`UPLOAD`], with public keys only. What the screens read without a
//! password and the checks both the TUI and the helper run; the helper's
//! `drop-set` makes the account, its folder and its `sshd` drop-in.

use std::path::Path;

use base64::Engine;

pub const ACCOUNT: &str = "openvibes-drop";
/// Its chroot: root's, not writable by the account (sshd requires it).
pub const CHROOT: &str = "/var/lib/openvibes-drop";
/// Where uploads land; the session starts here (the client's top folder).
pub const UPLOAD: &str = "/var/lib/openvibes-drop/upload";
/// The account's keys, one per line (0644 root); `sshd` reads it.
pub const KEYS_FILE: &str = "/etc/openvibes/drop-keys";
/// The `sshd` drop-in: present while the drop is on.
pub const DROP_IN: &str = "/etc/ssh/sshd_config.d/20-openvibes-drop.conf";
/// SFTP requests the account may not make: it uploads and nothing else.
const DENIED: &str = "read,opendir,readdir,remove,mkdir,rmdir,readlink,symlink,hardlink,copy-data";
/// At most this many keys.
pub const MAX_KEYS: usize = 20;

/// A public key, checked: its line as `sshd` reads it, its kind for the
/// screen ("ed25519", "rsa 4096") and its comment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DropKey {
    pub line: String,
    pub kind: String,
    pub comment: String,
    /// `YYYY-MM-DD`, from the `# added` line above it in the keys file.
    pub added: Option<String>,
}

impl DropKey {
    /// The name on the Keys list: its comment, else its kind.
    #[must_use]
    pub fn name(&self) -> &str {
        if self.comment.is_empty() {
            &self.kind
        } else {
            &self.comment
        }
    }
}

/// One SSH length-prefixed field of a key blob, and what follows it.
fn field(blob: &[u8]) -> Option<(&[u8], &[u8])> {
    let len = u32::from_be_bytes(blob.get(..4)?.try_into().ok()?) as usize;
    let rest = blob.get(4..)?;
    Some((rest.get(..len)?, rest.get(len..)?))
}

/// The modulus' bits of an `ssh-rsa` blob (type, exponent, modulus).
fn rsa_bits(blob: &[u8]) -> Option<usize> {
    let (_, rest) = field(blob)?;
    let (_, rest) = field(rest)?;
    let (modulus, _) = field(rest)?;
    let modulus = modulus.strip_prefix(&[0]).unwrap_or(modulus);
    let first = *modulus.first()?;
    Some(modulus.len() * 8 - first.leading_zeros() as usize)
}

/// One public key line, as in `id_ed25519.pub`: `TYPE BASE64 [COMMENT]`,
/// no options, a known type whose blob names the same type; RSA at least
/// 3072 bits.
pub fn parse_key(text: &str) -> Result<DropKey, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("Paste a public key: one line, as in id_ed25519.pub".into());
    }
    if text.chars().any(char::is_control) || text.len() > 16 * 1024 {
        return Err("A public key is one line of text".into());
    }
    let mut parts = text.splitn(3, ' ');
    let (kind, data) = (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    );
    let comment = parts.next().unwrap_or_default().trim();
    let short = match kind {
        "ssh-ed25519" => "ed25519",
        "ecdsa-sha2-nistp256" => "ecdsa 256",
        "ecdsa-sha2-nistp384" => "ecdsa 384",
        "ecdsa-sha2-nistp521" => "ecdsa 521",
        "ssh-rsa" => "rsa",
        _ if text.starts_with("-----BEGIN") => {
            return Err("That is a private key: paste the .pub file's line".into());
        }
        _ => return Err("Not a public key this appliance takes: ed25519, ecdsa or rsa".into()),
    };
    let blob = base64::engine::general_purpose::STANDARD
        .decode(data)
        .map_err(|_| "The key's data is damaged: copy the whole line again".to_owned())?;
    if field(&blob).map(|(name, _)| name) != Some(kind.as_bytes()) {
        return Err("The key's data is damaged: copy the whole line again".into());
    }
    let kind_text = if kind == "ssh-rsa" {
        let bits = rsa_bits(&blob).ok_or("The key's data is damaged: copy the whole line again")?;
        if bits < 3072 {
            return Err(format!(
                "An RSA key of {bits} bits is too weak: use ed25519, or RSA of 3072 or more"
            ));
        }
        format!("{short} {bits}")
    } else {
        short.to_owned()
    };
    let comment: String = comment.chars().take(60).collect();
    let line = if comment.is_empty() {
        format!("{kind} {data}")
    } else {
        format!("{kind} {data} {comment}")
    };
    Ok(DropKey {
        line,
        kind: kind_text,
        comment,
        added: None,
    })
}

/// The keys file's keys: each line that checks out, with the date of the
/// `# added YYYY-MM-DD` line above it.
#[must_use]
pub fn keys_text(text: &str) -> Vec<DropKey> {
    let mut added = None;
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(date) = line.strip_prefix("# added ") {
            added = Some(date.trim().to_owned());
        } else if let Ok(mut key) = parse_key(line) {
            key.added = added.take();
            out.push(key);
        }
    }
    out
}

/// The keys file for `keys`: each under its `# added` line (`today` for a
/// key without a date).
#[must_use]
pub fn keys_file(keys: &[DropKey], today: &str) -> String {
    keys.iter()
        .map(|k| {
            format!(
                "# added {}\n{}\n",
                k.added.as_deref().unwrap_or(today),
                k.line
            )
        })
        .collect()
}

/// The drop as the screens see it.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DropInfo {
    pub on: bool,
    pub keys: Vec<DropKey>,
}

impl DropInfo {
    /// From `root` (`/` on a host): on while the `sshd` drop-in exists; the
    /// keys file's lines that still check out.
    #[must_use]
    pub fn load(root: &Path) -> DropInfo {
        let at = |p: &str| root.join(p.trim_start_matches('/'));
        let keys = keys_text(&std::fs::read_to_string(at(KEYS_FILE)).unwrap_or_default());
        DropInfo {
            on: at(DROP_IN).exists(),
            keys,
        }
    }

    /// Appliance settings' line for the entry.
    #[must_use]
    pub fn menu_line(&self) -> String {
        match (self.on, self.keys.len()) {
            (false, _) => "off · an SFTP account for update files".into(),
            (true, 1) => "on · 1 key".into(),
            (true, n) => format!("on · {n} keys"),
        }
    }
}

/// The `sshd` drop-in for the account: SFTP only, chrooted, keys only from
/// [`KEYS_FILE`], new files write-only (umask 0477), and no request that
/// reads, lists or deletes.
#[must_use]
pub fn drop_in() -> String {
    format!(
        "# The appliance's SFTP drop (openvibes-admin, #568): upload only.\n\
         Match User {ACCOUNT}\n\
         \x20   AuthenticationMethods publickey\n\
         \x20   PubkeyAuthentication yes\n\
         \x20   PasswordAuthentication no\n\
         \x20   KbdInteractiveAuthentication no\n\
         \x20   AuthorizedKeysFile {KEYS_FILE}\n\
         \x20   ChrootDirectory {CHROOT}\n\
         \x20   ForceCommand internal-sftp -d /upload -u 0477 -P {DENIED}\n\
         \x20   AllowTcpForwarding no\n\
         \x20   AllowAgentForwarding no\n\
         \x20   AllowStreamLocalForwarding no\n\
         \x20   X11Forwarding no\n\
         \x20   PermitTTY no\n\
         \x20   PermitTunnel no\n"
    )
}

/// The update files waiting in the drop, `(version, path)`, newest first:
/// regular files named `openvibes-appliance-update-VERSION.tar` only.
#[must_use]
pub fn waiting(root: &Path) -> Vec<(String, std::path::PathBuf)> {
    let dir = root.join(UPLOAD.trim_start_matches('/'));
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<(String, std::path::PathBuf)> = entries
        .flatten()
        .filter(|e| e.path().symlink_metadata().is_ok_and(|m| m.is_file()))
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let version = name
                .strip_prefix("openvibes-appliance-update-")?
                .strip_suffix(".tar")?
                .to_owned();
            let ok = version.starts_with(|c: char| c.is_ascii_digit())
                && version.len() <= 40
                && version
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || ".+~_-".contains(c));
            ok.then(|| (version, e.path()))
        })
        .collect();
    let key = |v: &str| -> Vec<u64> {
        v.split(['.', '-'])
            .map(|p| p.parse().unwrap_or(0))
            .collect()
    };
    out.sort_by_key(|a| std::cmp::Reverse(key(&a.0)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl lime@laptop";

    #[test]
    fn a_public_key_is_checked_at_once() {
        let key = parse_key(&format!("  {ED}\n")).unwrap();
        assert_eq!((key.kind.as_str(), key.name()), ("ed25519", "lime@laptop"));
        assert_eq!(key.line, ED);
        assert!(parse_key("").is_err());
        assert!(
            parse_key("-----BEGIN OPENSSH PRIVATE KEY-----")
                .unwrap_err()
                .contains("private key")
        );
        assert!(parse_key("ssh-dss AAAAB3NzaC1kc3M=").is_err());
        // A blob that names another type.
        assert!(
            parse_key(
                "ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
            )
            .is_err()
        );
        assert!(parse_key("ssh-ed25519 !!!").is_err());
        assert!(parse_key(&format!("{ED}\nssh-ed25519 x")).is_err());
    }

    #[test]
    fn the_keys_file_keeps_when_each_key_was_added() {
        let mut key = parse_key(ED).unwrap();
        key.added = Some("2026-12-05".into());
        let text = keys_file(&[key.clone(), parse_key(ED).unwrap()], "2026-12-06");
        assert_eq!(text.matches("# added 2026-12-0").count(), 2);
        let read = keys_text(&text);
        assert_eq!(read[0], key);
        assert_eq!(read[1].added.as_deref(), Some("2026-12-06"));
    }

    #[test]
    fn a_weak_rsa_key_is_refused() {
        // ssh-rsa, e = 65537, a 2048-bit modulus.
        let mut blob = Vec::new();
        for part in [
            &b"ssh-rsa"[..],
            &[1, 0, 1],
            &[&[0x00_u8, 0xc0][..], &[0; 255]].concat(),
        ] {
            blob.extend((part.len() as u32).to_be_bytes());
            blob.extend(part);
        }
        let data = base64::engine::general_purpose::STANDARD.encode(&blob);
        let why = parse_key(&format!("ssh-rsa {data} old")).unwrap_err();
        assert!(why.contains("2048 bits"), "{why}");
    }

    #[test]
    fn the_drop_in_only_uploads() {
        let text = drop_in();
        for want in [
            "Match User openvibes-drop",
            "ChrootDirectory /var/lib/openvibes-drop",
            "ForceCommand internal-sftp -d /upload -u 0477 -P read,",
            "PasswordAuthentication no",
        ] {
            assert!(text.contains(want), "{want}");
        }
    }

    #[test]
    fn update_files_in_the_drop_newest_first() {
        let root = std::env::temp_dir().join(format!("ov-drop-{}", std::process::id()));
        let up = root.join(&UPLOAD[1..]);
        std::fs::create_dir_all(up.join("openvibes-appliance-update-9.9.9.tar")).unwrap();
        for name in [
            "openvibes-appliance-update-0.3.3.tar",
            "openvibes-appliance-update-0.3.10.tar",
            "notes.txt",
            "openvibes-appliance-update-../x.tar",
        ] {
            let _ = std::fs::write(up.join(name), "x");
        }
        let found: Vec<String> = waiting(&root).into_iter().map(|(v, _)| v).collect();
        assert_eq!(found, ["0.3.10", "0.3.3"]);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
