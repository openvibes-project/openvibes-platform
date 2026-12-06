//! Agent packages (P23): the files the platform release carries, served to
//! enrolled hosts and, with an enrollment token, to a new host's first
//! install; never anonymously.

mod support;

use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{Duration, Utc};
use platform_store::tokens::{self, NewToken};
use sha2::{Digest, Sha256};
use support::World;

const RPM: &[u8] = b"rpm bytes";
const DEB: &[u8] = b"deb bytes";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A release on disk, as the platform RPM installs it.
fn bundle(dir: &std::path::Path) -> String {
    let release = dir.join("0.3.0");
    std::fs::create_dir_all(&release).unwrap();
    let mut sums = String::new();
    for (name, bytes) in [
        ("openvibes-agent-0.3.0-1.fc44.x86_64.rpm", RPM),
        ("openvibes-agent_0.3.0-1_amd64.deb", DEB),
    ] {
        std::fs::write(release.join(name), bytes).unwrap();
        sums.push_str(&format!("{}  {name}\n", hex(&Sha256::digest(bytes))));
    }
    std::fs::write(release.join("SHA256SUMS"), &sums).unwrap();
    sums
}

fn basic(token: &str) -> String {
    format!(
        "Authorization: Basic {}\r\n",
        STANDARD.encode(format!("enroll:{token}"))
    )
}

#[tokio::test]
async fn enrolled_hosts_and_token_holders_get_the_packages_and_nobody_else() {
    let dir = std::env::temp_dir().join(format!("ov-agent-packages-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let sums = bundle(&dir);
    let packages = dir.clone();
    let world = World::start_with(move |config| config.agent_packages_dir = packages).await;
    let agent = world.agent(1).await;
    let token = "BwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSY"; // 32 bytes, base64url
    tokens::create(
        &world.db().await,
        &NewToken {
            token_sha256: platform_pki::enrollment_token_sha256(token).unwrap(),
            label: None,
            created_by: "test".into(),
            expires_at: Utc::now() + Duration::days(1),
            max_uses: 1,
        },
    )
    .await
    .unwrap();

    // An enrolled host: the index, then a package, byte for byte.
    let (status, head, body) = world
        .get("/v1/agent-packages/SHA256SUMS", Some(&agent), "")
        .await
        .unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, sums.as_bytes());
    assert!(
        head.to_ascii_lowercase()
            .contains("cache-control: no-store"),
        "{head}"
    );
    let rpm = "/v1/agent-packages/openvibes-agent-0.3.0-1.fc44.x86_64.rpm";
    let (status, _, body) = world.get(rpm, Some(&agent), "").await.unwrap();
    assert_eq!((status, body.as_slice()), (200, RPM));

    // A new host with the token; a download uses none of its uses.
    for _ in 0..2 {
        let (status, _, body) = world
            .get(
                "/v1/agent-packages/openvibes-agent_0.3.0-1_amd64.deb",
                None,
                &basic(token),
            )
            .await
            .unwrap();
        assert_eq!((status, body.as_slice()), (200, DEB));
    }

    // Names outside SHA256SUMS are not found, for anyone allowed in.
    for path in [
        "/v1/agent-packages/agent.toml",
        "/v1/agent-packages/..%2FSHA256SUMS",
    ] {
        let (status, _, _) = world.get(path, Some(&agent), "").await.unwrap();
        assert_eq!(status, 404, "{path}");
    }

    // Nobody else, before the path is looked at.
    for headers in [
        String::new(),
        basic("not-a-token"),
        "Authorization: Bearer x\r\n".into(),
    ] {
        let (status, _, _) = world.get(rpm, None, &headers).await.unwrap();
        assert_eq!(status, 401, "{headers:?}");
        let (status, _, _) = world
            .get("/v1/agent-packages/nothing-here", None, &headers)
            .await
            .unwrap();
        assert_eq!(status, 401, "unauthenticated callers learn no names");
    }
    world.revoke(&agent).await;
    let (status, _, _) = world.get(rpm, Some(&agent), "").await.unwrap();
    assert_eq!(status, 403, "a revoked host");
    world.stop().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn without_bundled_packages_every_path_is_not_found() {
    let world = World::start().await;
    let agent = world.agent(1).await;
    let (status, _, _) = world
        .get("/v1/agent-packages/SHA256SUMS", Some(&agent), "")
        .await
        .unwrap();
    assert_eq!(status, 404);
    world.stop().await;
}
