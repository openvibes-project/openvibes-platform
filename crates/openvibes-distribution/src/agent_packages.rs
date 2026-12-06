//! Agent packages (protocol P23, decision #706): the packages the platform
//! release carries, served to hosts as signed files. An enrolled host
//! authenticates with its client certificate; a new host's first install
//! with an enrollment token as HTTP Basic (user `enroll`). Hosts check the
//! package signatures themselves, so this service only has to serve what
//! the release put on disk.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Arc,
};

use axum::{
    extract::{FromRef, FromRequestParts, Path as UrlPath, State},
    http::{HeaderMap, HeaderValue, header, request::Parts},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use platform_agent_server::{ApiError, AuthenticatedAgent};
use platform_store::Pool;
use sha2::{Digest, Sha256};

/// The bundled release: its `SHA256SUMS` and the files it lists.
pub(crate) struct AgentPackages {
    sums: Vec<u8>,
    files: HashMap<String, PathBuf>,
}

/// The release under `dir` (`<dir>/<version>/SHA256SUMS`, the highest
/// version when there are several), every file checked against its sum.
/// `None`, logged, when there is none or it does not check out: then every
/// path answers 404.
pub(crate) fn load(dir: &Path) -> Option<AgentPackages> {
    let Some(version) = newest_version(dir) else {
        tracing::info!(dir = %dir.display(), "no agent packages to serve");
        return None;
    };
    let release = dir.join(&version);
    match read_release(&release) {
        Ok((sums, files)) => {
            tracing::info!(%version, files = files.len(), "serving agent packages");
            Some(AgentPackages { sums, files })
        }
        Err(why) => {
            tracing::warn!(release = %release.display(), why, "agent packages not served");
            None
        }
    }
}

fn version_parts(name: &str) -> Option<Vec<u64>> {
    name.split('.').map(|p| p.parse().ok()).collect()
}

fn newest_version(dir: &Path) -> Option<String> {
    std::fs::read_dir(dir)
        .ok()?
        .filter_map(Result::ok)
        .filter(|e| e.path().join("SHA256SUMS").is_file())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter_map(|name| version_parts(&name).map(|v| (v, name)))
        .max()
        .map(|(_, name)| name)
}

/// A name the release may use: letters, digits, `.`, `_`, `+`, `-`, not
/// starting with a dot.
fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
}

type Release = (Vec<u8>, HashMap<String, PathBuf>);

fn read_release(release: &Path) -> Result<Release, &'static str> {
    let sums = std::fs::read(release.join("SHA256SUMS")).map_err(|_| "SHA256SUMS unreadable")?;
    let text = std::str::from_utf8(&sums).map_err(|_| "SHA256SUMS is not text")?;
    let mut files = HashMap::new();
    for line in text.lines() {
        let (sum, name) = line
            .split_once("  ")
            .ok_or("a SHA256SUMS line is malformed")?;
        if sum.len() != 64 || !sum.bytes().all(|b| b.is_ascii_hexdigit()) || !safe_name(name) {
            return Err("a SHA256SUMS line is malformed");
        }
        let path = release.join(name);
        let bytes = std::fs::read(&path).map_err(|_| "a listed file is missing")?;
        if !hex(&Sha256::digest(&bytes)).eq_ignore_ascii_case(sum) {
            return Err("a file does not match its sum");
        }
        files.insert(name.to_owned(), path);
    }
    if files.is_empty() {
        return Err("SHA256SUMS lists nothing");
    }
    Ok((sums, files))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A caller allowed to download: an enrolled host, or a new host holding an
/// enrollment token enrollment would accept now.
pub(crate) struct Downloader;

/// The token from `Authorization: Basic` with user `enroll`.
fn basic_token(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let encoded = value.strip_prefix("Basic ")?;
    let decoded = String::from_utf8(STANDARD.decode(encoded.trim()).ok()?).ok()?;
    let (user, token) = decoded.split_once(':')?;
    (user == "enroll" && !token.is_empty()).then(|| token.to_owned())
}

impl<S: Send + Sync> FromRequestParts<S> for Downloader
where
    Pool: FromRef<S>,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        match AuthenticatedAgent::from_request_parts(parts, state).await {
            Ok(_) => return Ok(Self),
            Err(ApiError::Unauthorized) => {}
            Err(other) => return Err(other),
        }
        let token = basic_token(&parts.headers).ok_or(ApiError::Unauthorized)?;
        let hash = platform_pki::enrollment_token_sha256(&token).ok_or(ApiError::Unauthorized)?;
        let client = Pool::from_ref(state)
            .get()
            .await
            .map_err(|_| ApiError::Unavailable)?;
        if platform_store::ingest::token_open(&client, hash, chrono::Utc::now()).await? {
            Ok(Self)
        } else {
            Err(ApiError::Unauthorized)
        }
    }
}

/// The packages being served, if any.
#[derive(Clone)]
pub(crate) struct Served(pub(crate) Option<Arc<AgentPackages>>);

/// `GET /v1/agent-packages/{name}`: `SHA256SUMS` or a file it lists.
/// Authentication runs first, so an unauthenticated caller learns nothing
/// about the names.
pub(crate) async fn file(
    _: Downloader,
    State(Served(packages)): State<Served>,
    UrlPath(name): UrlPath<String>,
) -> Result<Response, ApiError> {
    let packages = packages.ok_or(ApiError::NotFound)?;
    let (bytes, kind) = if name == "SHA256SUMS" {
        (packages.sums.clone(), "text/plain; charset=utf-8")
    } else {
        let path = packages.files.get(&name).ok_or(ApiError::NotFound)?;
        let bytes = tokio::fs::read(path)
            .await
            .map_err(|_| ApiError::Unavailable)?;
        (bytes, "application/octet-stream")
    };
    let mut response = bytes.into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(root: &Path, version: &str, files: &[(&str, &[u8])]) {
        let dir = root.join(version);
        std::fs::create_dir_all(&dir).unwrap();
        let mut sums = String::new();
        for (name, bytes) in files {
            std::fs::write(dir.join(name), bytes).unwrap();
            sums.push_str(&format!("{}  {name}\n", hex(&Sha256::digest(bytes))));
        }
        std::fs::write(dir.join("SHA256SUMS"), sums).unwrap();
    }

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("ov-agent-packages-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn the_newest_checked_release_is_served() {
        let root = scratch("newest");
        release(&root, "0.3.0", &[("a.rpm", b"old")]);
        release(&root, "0.10.1", &[("a.rpm", b"new"), ("a.deb.sig", b"sig")]);
        assert_eq!(
            newest_version(&root).as_deref(),
            Some("0.10.1"),
            "numeric, not text, order"
        );
        assert_eq!(load(&root).unwrap().files.len(), 2);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_damaged_or_odd_release_is_not_served() {
        let root = scratch("damaged");
        assert!(load(&root).is_none(), "no directory");
        release(&root, "0.3.0", &[("a.rpm", b"good")]);
        std::fs::write(root.join("0.3.0/a.rpm"), b"changed").unwrap();
        assert!(load(&root).is_none(), "a file does not match its sum");
        let sum = hex(&Sha256::digest(b"x"));
        std::fs::write(
            root.join("0.3.0/SHA256SUMS"),
            format!("{sum}  ../etc/passwd\n"),
        )
        .unwrap();
        assert!(load(&root).is_none(), "a name with a path");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn only_enroll_basic_carries_a_token() {
        let header = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::AUTHORIZATION, HeaderValue::from_str(value).unwrap());
            headers
        };
        let basic = |text: &str| format!("Basic {}", STANDARD.encode(text));
        assert_eq!(
            basic_token(&header(&basic("enroll:t0k:en"))).as_deref(),
            Some("t0k:en")
        );
        assert_eq!(basic_token(&header(&basic("admin:t0k"))), None);
        assert_eq!(basic_token(&header(&basic("enroll:"))), None);
        assert_eq!(basic_token(&header("Bearer t0k")), None);
        assert_eq!(basic_token(&HeaderMap::new()), None);
    }
}
