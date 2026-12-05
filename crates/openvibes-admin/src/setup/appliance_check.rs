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
/// A POSIX tar: "ustar" at offset 257 of its first block.
fn plain_tar(path: &Path) -> bool {
    use std::io::Read;
    let mut head = [0_u8; 262];
    fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut head))
        .is_ok()
        && &head[257..262] == b"ustar"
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
    // Anyone with a drop key can upload anything: a file larger than any
    // release is refused, and it is unpacked only with room to spare, as a
    // download is (the security review of #568).
    if meta.len() > MAX_DROP_FILE {
        let _ = fs::remove_file(&from);
        return Err(format!(
            "{} is {} GB, larger than any update file: it was deleted from the drop",
            file_name(version),
            meta.len() / 1_000_000_000
        ));
    }
    // An update file is a plain tar: tar would unpack a compressed one,
    // and its size would say nothing about what it unpacks to.
    if !plain_tar(&from) {
        let _ = fs::remove_file(&from);
        return Err(format!(
            "{} is not an update file (not a plain tar): it was deleted from the drop",
            file_name(version)
        ));
    }
    let dir = to.parent().unwrap_or(Path::new("/"));
    let need = meta.len() + (512 << 20);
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
    let fail = |error: std::io::Error| format!("{}: {error}", from.display());
    if fs::rename(&from, to).is_err() {
        fs::copy(&from, to).map_err(fail)?;
        fs::remove_file(&from).map_err(fail)?;
    }
    Ok(())
}
