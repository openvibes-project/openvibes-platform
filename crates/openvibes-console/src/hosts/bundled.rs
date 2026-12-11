//! The agent release this platform release carries (decision #706), as the
//! distribution service serves it: `<dir>/<version>/SHA256SUMS` and the
//! files it lists. The install package fetches the installer from the
//! platform and pins its SHA-256 from here (#391); it carries the Windows
//! MSI itself (#747).

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// What the console needs of the bundled release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Bundled {
    /// The agent version (the folder's name).
    pub(crate) version: String,
    /// The installer's SHA-256 (lowercase hex), from `SHA256SUMS`.
    pub(crate) installer_sha256: String,
    /// The Windows agent's MSI, when the release carries one.
    pub(crate) msi: Option<Msi>,
}

/// A bundled MSI and the SHA-256 it must have.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Msi {
    pub(crate) name: String,
    path: PathBuf,
    sha256: String,
}

impl Msi {
    /// The MSI, only when its bytes are the release's.
    pub(crate) fn read(&self) -> Result<Vec<u8>, String> {
        let bytes = std::fs::read(&self.path).map_err(|e| format!("{}: {e}", self.name))?;
        let sum: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if sum != self.sha256 {
            return Err(format!("{} does not match SHA256SUMS", self.name));
        }
        Ok(bytes)
    }
}

/// The highest version folder under `dir` whose `SHA256SUMS` lists the
/// installer; `None` without one (an older pinned release, or none). The
/// distribution service serves the installer only when its bytes match.
pub(crate) fn release(dir: &Path) -> Option<Bundled> {
    let version = newest_version(dir)?;
    let sums = std::fs::read_to_string(dir.join(&version).join("SHA256SUMS")).ok()?;
    let sum_of = |wanted: &str| {
        let sum = sums.lines().find_map(|line| {
            let (sum, name) = line.split_once("  ")?;
            (name == wanted).then_some(sum)
        })?;
        (sum.len() == 64 && sum.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| sum.to_ascii_lowercase())
    };
    let name = format!("openvibes-agent-{version}-x64.msi");
    Some(Bundled {
        installer_sha256: sum_of("openvibes-agent-install")?,
        msi: sum_of(&name).map(|sha256| Msi {
            path: dir.join(&version).join(&name),
            name,
            sha256,
        }),
        version,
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
                installer_sha256: "b".repeat(64),
                msi: None,
            }),
            "numeric order; the sum in lowercase"
        );
        // Its MSI, only with the bytes the release lists.
        let msi = root.join("0.10.1/openvibes-agent-0.10.1-x64.msi");
        std::fs::write(&msi, "msi").unwrap();
        let sum = "7f1d49243ee662770bbdff7da2cec54eb382cd9d76dfa7b049a620ec457db57b";
        put(
            "0.10.1",
            &format!("{a}  openvibes-agent-install\n{sum}  openvibes-agent-0.10.1-x64.msi\n"),
        );
        let read = || release(&root).unwrap().msi.unwrap().read();
        assert_eq!(read().unwrap(), b"msi");
        std::fs::write(&msi, "another").unwrap();
        assert_eq!(
            read().unwrap_err(),
            "openvibes-agent-0.10.1-x64.msi does not match SHA256SUMS"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }
}
