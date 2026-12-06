//! The agent packages this platform release carries (decision #706), as the
//! distribution service serves them: `<dir>/<version>/SHA256SUMS` and the
//! files it lists. The console offers the Windows MSI from them, so adding a
//! Windows host needs no internet.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// The bundled Windows MSI: its file name and path, from the highest
/// version folder, only when its bytes match its line in `SHA256SUMS`.
pub(crate) fn msi(dir: &Path) -> Option<(String, PathBuf)> {
    let release = dir.join(newest_version(dir)?);
    let sums = std::fs::read_to_string(release.join("SHA256SUMS")).ok()?;
    let (sum, name) = sums
        .lines()
        .filter_map(|line| line.split_once("  "))
        .find(|(_, name)| {
            name.ends_with("-x64.msi")
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
        })?;
    let path = release.join(name);
    let bytes = std::fs::read(&path).ok()?;
    let hex: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    hex.eq_ignore_ascii_case(sum)
        .then(|| (name.to_owned(), path))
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

    fn release(root: &Path, version: &str, msi: &[u8], listed: &[u8]) {
        let dir = root.join(version);
        std::fs::create_dir_all(&dir).unwrap();
        let name = format!("openvibes-agent-{version}-x64.msi");
        std::fs::write(dir.join(&name), msi).unwrap();
        let sum: String = Sha256::digest(listed)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        std::fs::write(dir.join("SHA256SUMS"), format!("{sum}  {name}\n")).unwrap();
    }

    #[test]
    fn the_newest_msi_that_matches_its_sum() {
        let root = std::env::temp_dir().join(format!("ov-bundled-msi-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        assert!(msi(&root).is_none(), "nothing bundled");
        release(&root, "0.3.0", b"old", b"old");
        release(&root, "0.10.0", b"new", b"new");
        assert_eq!(msi(&root).unwrap().0, "openvibes-agent-0.10.0-x64.msi");
        release(&root, "0.11.0", b"changed", b"listed");
        assert!(
            msi(&root).is_none(),
            "the newest one does not match its sum"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }
}
