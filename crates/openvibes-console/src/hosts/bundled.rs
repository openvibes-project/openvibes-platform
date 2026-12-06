//! The agent release this platform release carries (decision #706), as the
//! distribution service serves it: `<dir>/<version>/SHA256SUMS` and the
//! files it lists. The console's install command fetches the installer from
//! the platform and pins its SHA-256 from here (#391).

use std::path::Path;

/// What the console needs of the bundled release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Bundled {
    /// The agent version (the folder's name).
    pub(crate) version: String,
    /// The installer's SHA-256 (lowercase hex), from `SHA256SUMS`.
    pub(crate) installer_sha256: String,
}

/// The highest version folder under `dir` whose `SHA256SUMS` lists the
/// installer; `None` without one (an older pinned release, or none). The
/// distribution service serves the installer only when its bytes match.
pub(crate) fn release(dir: &Path) -> Option<Bundled> {
    let version = newest_version(dir)?;
    let sums = std::fs::read_to_string(dir.join(&version).join("SHA256SUMS")).ok()?;
    let sum = sums.lines().find_map(|line| {
        let (sum, name) = line.split_once("  ")?;
        (name == "openvibes-agent-install").then_some(sum)
    })?;
    (sum.len() == 64 && sum.bytes().all(|b| b.is_ascii_hexdigit())).then(|| Bundled {
        version,
        installer_sha256: sum.to_ascii_lowercase(),
    })
}

fn newest_version(dir: &Path) -> Option<String> {
    std::fs::read_dir(dir)
        .ok()?
        .filter_map(Result::ok)
        .filter(|e| e.path().join("SHA256SUMS").is_file())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter_map(|name| {
            let parts: Option<Vec<u64>> = name.split('.').map(|p| p.parse().ok()).collect();
            parts.map(|v| (v, name))
        })
        .max()
        .map(|(_, name)| name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_newest_release_that_carries_the_installer() {
        let root = std::env::temp_dir().join(format!("ov-bundled-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(release(&root), None, "nothing bundled");
        let put = |version: &str, sums: &str| {
            std::fs::create_dir_all(root.join(version)).unwrap();
            std::fs::write(root.join(version).join("SHA256SUMS"), sums).unwrap();
        };
        let a = "a".repeat(64);
        put("0.3.0", &format!("{a}  openvibes-agent-0.3.0-x64.msi\n"));
        assert_eq!(release(&root), None, "a release without the installer");
        put(
            "0.10.1",
            &format!("{}  openvibes-agent-install\n", "B".repeat(64)),
        );
        assert_eq!(
            release(&root),
            Some(Bundled {
                version: "0.10.1".into(),
                installer_sha256: "b".repeat(64)
            }),
            "numeric order; the sum in lowercase"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }
}
