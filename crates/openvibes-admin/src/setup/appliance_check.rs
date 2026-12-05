//! `update-check` (#674) and the SFTP drop's part of it (#568): GitHub's
//! latest release, or a file in the drop at least as new; and moving the
//! drop's file out before `update-use` checks it. Split from
//! `appliance_update.rs` (size).

use std::{fs, path::Path};

use platform_host::runner::{Program::Curl, Runner};

use super::{API, Release, file_name, free, latest, newer, tail};

/// No update file is larger (a release's is about 300 MB).
const MAX_DROP_FILE: u64 = 4_000_000_000;

/// The newest update file in the SFTP drop (#568): `(version, uploaded
/// YYYY-MM-DDTHH:MM local, bytes)`.
fn in_drop(root: &Path) -> Option<(String, String, u64)> {
    let (version, path) = platform_host::drop::waiting(root).into_iter().next()?;
    let meta = fs::metadata(&path).ok()?;
    let uploaded: chrono::DateTime<chrono::Local> = meta.modified().ok()?.into();
    Some((
        version,
        uploaded.format("%Y-%m-%dT%H:%M").to_string(),
        meta.len(),
    ))
}

/// `update-check`: `done<TAB>VERSION<TAB>DATE<TAB>BYTES<TAB>NEW<TAB>FROM`,
/// or `done<TAB>none` when there is no update file. FROM is `github`, or
/// `drop` for a file in the SFTP drop at least as new as GitHub's
/// (`drop-offline` when GitHub cannot be reached; DATE is then when it was
/// uploaded). Without a file in the drop, GitHub's failure is the error.
pub fn run_check<R: Runner>(runner: &R, root: &Path) -> Result<String, String> {
    run_check_from(runner, root, true)
}

/// As `run_check`; without `github`, the drop only (no network).
pub fn run_check_from<R: Runner>(runner: &R, root: &Path, github: bool) -> Result<String, String> {
    let drop = in_drop(root);
    let found = if github {
        ask_github(runner)
    } else {
        Err(String::new())
    };
    let drop_line = |(v, at, bytes): &(String, String, u64), from: &str| {
        format!("done\t{v}\t{at}\t{bytes}\t\t{from}")
    };
    Ok(match (found, &drop) {
        (Err(error), None) if github => return Err(error),
        (Err(_), None) => "done\tnone".into(),
        (Err(_), Some(d)) => drop_line(d, if github { "drop-offline" } else { "drop" }),
        (Ok(Some(r)), Some(d)) if newer(&r.version, &d.0) => github_line(&r),
        (Ok(_), Some(d)) => drop_line(d, "drop"),
        (Ok(Some(r)), None) => github_line(&r),
        (Ok(None), None) => "done\tnone".into(),
    })
}

fn github_line(r: &Release) -> String {
    format!(
        "done\t{}\t{}\t{}\t{}\tgithub",
        r.version,
        r.published,
        r.size,
        r.new.replace('\t', " ")
    )
}

/// The latest release's update file, from GitHub's API.
fn ask_github<R: Runner>(runner: &R) -> Result<Option<Release>, String> {
    let out = runner
        .run(
            Curl,
            &[
                "--silent",
                "--show-error",
                "--fail",
                "--location",
                "--max-time",
                "20",
                "--header",
                "Accept: application/vnd.github+json",
                API,
            ],
        )
        .map_err(|error| format!("{}: {error}", Curl.path()))?;
    if out.status != 0 {
        return Err(format!("GitHub cannot be reached: {}", tail(&out.stderr)));
    }
    latest(&out.stdout)
}

/// Moves the drop's update file for `version` to `to` (a regular file
/// only; copied when the drop is on another file system).
/// A plain POSIX tar: its first block a ustar header whose checksum adds
/// up, and no compression format's signature at the start (GNU tar picks
/// a decompressor from the first bytes, whatever follows).
fn plain_tar(path: &Path) -> bool {
    use std::io::Read;
    let mut head = [0_u8; 512];
    if fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut head))
        .is_err()
    {
        return false;
    }
    const COMPRESSED: [&[u8]; 8] = [
        &[0x1f, 0x8b],                   // gzip
        b"BZh",                          // bzip2
        &[0xfd, b'7', b'z', b'X', b'Z'], // xz
        &[0x28, 0xb5, 0x2f, 0xfd],       // zstd
        &[0x5d, 0x00, 0x00],             // lzma
        b"LZIP",                         // lzip
        &[0x04, 0x22, 0x4d, 0x18],       // lz4
        &[0x1f, 0x9d],                   // compress
    ];
    if COMPRESSED.iter().any(|magic| head.starts_with(magic)) || &head[257..262] != b"ustar" {
        return false;
    }
    // The header checksum: the octal number at 148..156, counted with
    // that field as spaces.
    let stored = std::str::from_utf8(&head[148..156])
        .ok()
        .and_then(|t| u32::from_str_radix(t.trim_matches(|c: char| c == '\0' || c == ' '), 8).ok());
    let sum: u32 = head
        .iter()
        .enumerate()
        .map(|(i, b)| {
            if (148..156).contains(&i) {
                32
            } else {
                u32::from(*b)
            }
        })
        .sum();
    stored == Some(sum)
}

pub(super) fn take_from_drop<R: Runner>(
    runner: &R,
    root: &Path,
    version: &str,
    to: &Path,
) -> Result<(), String> {
    let from = root
        .join(platform_host::drop::UPLOAD.trim_start_matches('/'))
        .join(file_name(version));
    let meta = fs::symlink_metadata(&from)
        .map_err(|_| format!("{} is not in the drop", file_name(version)))?;
    if !meta.is_file() {
        let _ = fs::remove_file(&from);
        return Err(format!("{} in the drop is not a file", file_name(version)));
    }
    let dir = to.parent().unwrap_or(Path::new("/"));
    // The size checked here is the most that is copied (it may still grow).
    let size = meta.len();
    if size > MAX_DROP_FILE {
        let _ = fs::remove_file(&from);
        return Err(format!(
            "{} is larger than any update file: it was deleted from the drop",
            file_name(version)
        ));
    }
    let need = size + (512 << 20);
    match free(runner, dir) {
        Some(free) if free >= need => {}
        // Not known is not enough (fail closed).
        _ => {
            return Err(format!(
                "{} needs {} MB free in {} to be checked; it stays in the drop",
                file_name(version),
                need / 1_000_000,
                dir.display()
            ));
        }
    }
    // Anyone with a drop key can upload anything, and may still hold the
    // file open: its bytes are copied into a new root-owned file (no more
    // than the size checked), the drop's copy goes, and every check runs
    // on the private copy (the security review of #568).
    let fail = |error: std::io::Error| format!("{}: {error}", from.display());
    {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;
        // A regular file (checked above); the account cannot make links.
        let source = fs::File::open(&from).map_err(fail)?;
        let _ = fs::remove_file(to);
        let mut target = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(to)
            .map_err(|error| format!("{}: {error}", to.display()))?;
        let copied = std::io::copy(&mut source.take(size + 1), &mut target)
            .map_err(|error| format!("{}: {error}", to.display()));
        let _ = fs::remove_file(&from);
        let copied = copied?;
        if copied != size {
            let _ = fs::remove_file(to);
            return Err(format!(
                "{} changed while it was taken from the drop: it was deleted; upload it again",
                file_name(version)
            ));
        }
    }
    // An update file is a plain tar: tar would unpack a compressed one,
    // and its size would say nothing about what it unpacks to.
    if !plain_tar(to) {
        let _ = fs::remove_file(to);
        return Err(format!(
            "{} is not an update file (not a plain tar): it was deleted from the drop",
            file_name(version)
        ));
    }
    Ok(())
}
