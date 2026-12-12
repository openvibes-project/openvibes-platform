//! What the install's Certificates step and OpenVIBES › Certificates ›
//! Replace both need around the CA: the helper's refusal as a sentence,
//! a file picked from the upload folder (#781), and reading it (at most `MAX`, or
//! `MAX_FILE` bytes for Import from your PKI).
//! Your own CA's request, paste box and two ways to add a certificate are
//! the install's screens (`install/certs.rs`, `install/paste.rs`), which
//! Replace opens as they are.

use std::{cell::Cell, io::Read, path::PathBuf};

use chrono::{DateTime, Local};

use super::{app::Key, maint::folder::Browse, ui::list::Scroll};

/// The most a paste or a file gives: a certificate or a key is ~1 KiB.
pub const MAX: usize = 64 * 1024;

/// The most an Import file gives: a .p12 with a long chain is a few KiB.
pub const MAX_FILE: u64 = 1024 * 1024;

/// What the helper's failure says, without its prefixes.
pub fn sentence(why: &str) -> String {
    match why.rsplit_once("openvibes-admin helper: ") {
        Some((_, said)) => said.trim().to_owned(),
        None => why
            .strip_prefix("failed: ")
            .unwrap_or(why)
            .trim()
            .to_owned(),
    }
}

/// What a key in the file browser did.
pub enum Picked {
    Nothing,
    /// Esc: the browser is closed.
    Closed,
    /// Enter on a file.
    File(PathBuf),
}

/// The file browser's keys: ⭡⭣ move, Enter opens a folder or picks a
/// file, Esc closes it.
pub fn pick(
    browse: &mut Option<Browse>,
    row: &mut usize,
    scroll: &Cell<Scroll>,
    key: Key,
) -> Picked {
    let Some(open) = browse.as_mut() else {
        return Picked::Nothing;
    };
    match key {
        Key::Down | Key::Char('j') if *row + 1 < open.rows().len() => *row += 1,
        Key::Up | Key::Char('k') => *row = row.saturating_sub(1),
        Key::Esc => {
            *browse = None;
            return Picked::Closed;
        }
        // Look again, after an upload.
        Key::Char('r') => {
            *open = Browse::uploads(open.dir.clone(), open.sftp.take());
            *row = 0;
            scroll.set(Scroll::default());
        }
        Key::Enter => {
            if let Some((path, false)) = open.target(*row) {
                // What the last pick said is for that file only.
                open.refused = None;
                open.error = None;
                return Picked::File(path);
            }
        }
        _ => {}
    }
    Picked::Nothing
}

/// The file's text, at most `MAX` bytes of it.
pub fn read(path: &std::path::Path) -> std::io::Result<String> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX as u64)
        .read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// The file's bytes, at most `MAX_FILE` of them: a .p12 is binary, so it
/// is never decoded as text here.
pub fn read_bytes(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_FILE)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// The picker of "From the upload folder" (#781): the SFTP drop's upload
/// folder only, listed even with the drop off (no upload account yet: it
/// says to add one under Accounts, #782).
pub fn uploads<H: platform_host::Host>(app: &super::app::App<H>) -> Browse {
    use platform_host::drop::{UPLOAD, is_on};
    let sftp = is_on(&app.root).then(|| {
        let (host, port) = app.drop_address();
        format!("an upload account @ {host}, port {port}")
    });
    Browse::uploads(app.root.join(UPLOAD.trim_start_matches('/')), sftp)
}

/// A file picked from the upload folder is deleted once read: a key must
/// not stay there. Refused when it cannot be, so the pick is refused too.
pub fn take(path: &std::path::Path) -> Result<(), String> {
    std::fs::remove_file(path).map_err(|e| {
        let name = path
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        format!("{name} cannot be deleted from the upload folder: {e}")
    })
}

impl Browse {
    /// The certificate and key files in the upload folder `dir`, newest
    /// first (#781). A missing folder (the drop never turned on) is empty.
    /// A symbolic link is not offered: the helper refuses them.
    pub fn uploads(dir: PathBuf, sftp: Option<String>) -> Browse {
        let mut found = Vec::new();
        let error = match std::fs::read_dir(&dir) {
            Ok(entries) => {
                for entry in entries.filter_map(Result::ok) {
                    let Ok(name) = entry.file_name().into_string() else {
                        continue;
                    };
                    let Ok(meta) = entry.metadata() else { continue };
                    if meta.file_type().is_file()
                        && !name.starts_with('.')
                        && certificate_file(&name)
                    {
                        let at = meta.modified().map(DateTime::<Local>::from).ok();
                        found.push((at, name, meta.len()));
                    }
                }
                None
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => Some(error.to_string()),
        };
        found.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let notes = found.iter().map(|(at, _, len)| note(*at, *len)).collect();
        Browse {
            dir,
            folders: Vec::new(),
            show_files: true,
            files: found.into_iter().map(|(_, name, _)| name).collect(),
            notes,
            sftp,
            error,
            refused: None,
        }
    }
}

/// Certificate and key files only: what the pickers offer.
fn certificate_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [".pem", ".crt", ".cer", ".key", ".p12", ".pfx"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

/// "4 KB · uploaded 14:02" (another day: "uploaded 5 Dec 14:02").
fn note(at: Option<DateTime<Local>>, len: u64) -> String {
    let size = if len < 1024 * 1024 {
        format!("{} KB", len.div_ceil(1024).max(1))
    } else {
        format!("{:.1} MB", len as f64 / (1024.0 * 1024.0))
    };
    match at {
        Some(at) if at.date_naive() == Local::now().date_naive() => {
            format!("{size} · uploaded {}", at.format("%H:%M"))
        }
        Some(at) => format!("{size} · uploaded {}", at.format("%-d %b %H:%M")),
        None => size,
    }
}
