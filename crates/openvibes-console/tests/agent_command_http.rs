//! The Enrollment page's install command and package over HTTP: who may
//! get them, and what they carry (install walkthrough, 2026-10-08).

use std::{
    collections::BTreeMap,
    hash::{BuildHasher, Hasher},
    io::Read,
    net::SocketAddr,
};

use axum::{
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{Request, StatusCode, header},
};
use chrono::Utc;
use openvibes_console::{
    AgentInstallConfig, NormalizedPassword, TrustedPeer, authenticated_router_with_agent_install,
    hash_password,
};
use platform_store::console_auth::{NewLocalUser, create_local_user};
use serde_json::Value;
use sha2::Digest;
use tower::ServiceExt;

mod common;

struct TestDb {
    pool: platform_store::Pool,
    admin_url: String,
    name: String,
}

impl TestDb {
    async fn create() -> Self {
        let admin_url = std::env::var("OPENVIBES_TEST_DATABASE_URL")
            .expect("set OPENVIBES_TEST_DATABASE_URL via scripts/test-db.sh");
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u64(std::process::id().into());
        let name = format!("ov_console_agent_command_{:016x}", hasher.finish());
        let admin = platform_store::connect(&admin_url).await.unwrap();
        admin
            .get()
            .await
            .unwrap()
            .batch_execute(&format!("CREATE DATABASE {name}"))
            .await
            .unwrap();
        let pool = platform_store::connect(&database_url(&admin_url, &name))
            .await
            .unwrap();
        Self {
            pool,
            admin_url,
            name,
        }
    }

    async fn drop(self) {
        self.pool.close();
        let admin = platform_store::connect(&self.admin_url).await.unwrap();
        let drop_client = admin.get().await.unwrap();
        // DROP grows with partitions; no statement timeout for it.
        drop_client
            .batch_execute("SET statement_timeout = 0")
            .await
            .unwrap();
        drop_client
            .batch_execute(&format!("DROP DATABASE {} WITH (FORCE)", self.name))
            .await
            .unwrap();
    }
}

fn database_url(url: &str, name: &str) -> String {
    let (head, query) = url
        .split_once('?')
        .map_or((url, None), |(h, q)| (h, Some(q)));
    let head = &head[..head.rfind('/').expect("database URL has a path")];
    match query {
        Some(query) => format!("{head}/{name}?{query}"),
        None => format!("{head}/{name}"),
    }
}

fn cookie_pair(response: &axum::response::Response, name: &str) -> String {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find_map(|value| {
            value
                .starts_with(name)
                .then(|| value.split(';').next().unwrap().to_owned())
        })
        .unwrap_or_else(|| panic!("missing {name} cookie"))
}

async fn new_preauth(router: &axum::Router) -> (String, String, String) {
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/v1/preauth")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let preauth_cookie = cookie_pair(&response, "__Host-openvibes-preauth=");
    let browser_cookie = cookie_pair(&response, "__Host-openvibes-browser=");
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
    (
        preauth_cookie,
        browser_cookie,
        body["csrf_token"].as_str().unwrap().to_owned(),
    )
}

const PASSWORD: &str = "violet-satellite-mountain-otter-2026";

async fn user(
    client: &mut platform_store::Client,
    id: &str,
    binding: &str,
    name: &str,
    role: &str,
) {
    common::ensure_role(client, role).await;
    let phc = hash_password(&NormalizedPassword::new(PASSWORD).unwrap()).unwrap();
    create_local_user(
        client,
        &NewLocalUser {
            user_id: id,
            binding_id: binding,
            username: name,
            display_name: name,
            password_phc: phc.as_str(),
            role_id: role,
            actor_id: "test",
            actor_kind: "local_admin",
            password_must_change: false,
            now: Utc::now(),
        },
    )
    .await
    .unwrap();
}

/// Signs in and returns (session cookie, CSRF token).
async fn login(router: &axum::Router, username: &str) -> (String, String) {
    let (preauth, browser, csrf) = new_preauth(router).await;
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/v1/login")
                .header(header::ORIGIN, "https://console.example")
                .header("sec-fetch-site", "same-origin")
                .header("x-csrf-token", csrf)
                .header(header::COOKIE, format!("{preauth}; {browser}"))
                .header(header::CONTENT_TYPE, "application/json")
                .extension(ConnectInfo(TrustedPeer::new(
                    "127.0.0.1:4242".parse::<SocketAddr>().unwrap(),
                )))
                .body(Body::from(format!(
                    "{{\"username\":\"{username}\",\"password\":\"{PASSWORD}\"}}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = cookie_pair(&response, "__Host-openvibes-session=");
    // GET requests only here: no CSRF token needed.
    (cookie, String::new())
}

async fn get(
    router: &axum::Router,
    uri: &str,
    cookie: &str,
) -> (StatusCode, String, Option<String>) {
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(uri)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let cache = response
        .headers()
        .get(header::CACHE_CONTROL)
        .map(|v| v.to_str().unwrap().to_owned());
    let body = to_bytes(response.into_body(), 65_536).await.unwrap();
    (status, String::from_utf8(body.to_vec()).unwrap(), cache)
}

/// The package's files by name, as text.
async fn package(
    router: &axum::Router,
    uri: &str,
    cookie: &str,
) -> (StatusCode, BTreeMap<String, String>) {
    let request = Request::builder()
        .uri(uri)
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/zip");
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(body)).unwrap();
    let mut files = BTreeMap::new();
    for at in 0..zip.len() {
        let mut file = zip.by_index(at).unwrap();
        let mut text = String::new();
        file.read_to_string(&mut text).unwrap();
        files.insert(file.name().unwrap().into_owned(), text);
    }
    (status, files)
}

#[tokio::test]
async fn admins_get_the_install_command_and_package_viewers_do_not() {
    if std::env::var_os("OPENVIBES_TEST_DATABASE_URL").is_none() {
        return;
    }
    let db = TestDb::create().await;
    let mut client = db.pool.get().await.unwrap();
    platform_store::migrate(&mut client).await.unwrap();
    user(
        &mut client,
        "11111111-1111-4111-8111-111111111111",
        "21111111-1111-4111-8111-111111111111",
        "alice",
        "admin",
    )
    .await;
    user(
        &mut client,
        "11111111-1111-4111-8111-111111111112",
        "21111111-1111-4111-8111-111111111112",
        "vera",
        "viewer",
    )
    .await;
    let dir = std::env::temp_dir().join(format!("ov-agent-command-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let root = dir.join("root.crt");
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    std::fs::write(&root, params.self_signed(&key).unwrap().pem()).unwrap();
    // The agent server's certificate names the addresses to offer; these
    // are nobody's here (TEST-NET), so they keep its order.
    let server = dir.join("ingest.crt");
    let names = [
        "platform.example",
        "127.0.0.1",
        "192.0.2.10",
        "198.51.100.7",
    ];
    let params = rcgen::CertificateParams::new(names.map(str::to_owned)).unwrap();
    std::fs::write(&server, params.self_signed(&key).unwrap().pem()).unwrap();
    let router = authenticated_router_with_agent_install(
        db.pool.clone(),
        "https://console.example",
        AgentInstallConfig {
            platform: "platform.example".into(),
            ingest_port: 18423,
            distribution_port: 18424,
            root_cert_file: root.clone(),
            server_certificate_file: server,
            agent_packages_dir: dir.join("agent-packages"),
        },
    );
    let (admin, _) = login(&router, "alice").await;
    let (viewer, _) = login(&router, "vera").await;

    // No standing token yet: nothing to hand out.
    let (status, body, _) = get(&router, "/api/v1/agent-command", &admin).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body.contains("no_standing_token"), "{body}");

    const SECRET: &str = "StandingTokenSecret_0123456789-abcdefghijkw";
    platform_store::tokens::create_standing(&client, SECRET, [7; 32], "test", Utc::now())
        .await
        .unwrap();
    let (status, body, cache) = get(&router, "/api/v1/agent-command", &admin).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(cache.as_deref(), Some("no-store"));
    let body: Value = serde_json::from_str(&body).unwrap();
    // Nothing bundled: the package is for Linux and uses the website.
    assert_eq!(body["agent_version"], Value::Null);
    assert_eq!(body["package_windows"], false);
    let addresses = body["addresses"].as_array().unwrap();
    let offered: Vec<_> = addresses.iter().map(|a| &a["address"]).collect();
    assert_eq!(offered, ["192.0.2.10", "198.51.100.7"], "never the name");
    for (at, address) in addresses.iter().zip(["192.0.2.10", "198.51.100.7"]) {
        let linux = at["linux"].as_str().unwrap();
        let windows = at["windows"].as_str().unwrap();
        assert!(
            linux.starts_with(
                "curl -fsSL https://openvibes-project.github.io/install.sh | sudo sh -s -- "
            ) && linux.contains(&format!(" {address} {SECRET}")),
            "{linux}"
        );
        assert!(
            windows.contains(&format!("install.ps1))) {address} '{SECRET}")),
            "{windows}"
        );
    }
    let (status, files) = package(&router, "/api/v1/agent-package", &admin).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(files.len(), 1);
    assert!(files["install-linux.sh"].contains("github.io/install.sh"));

    // With the agent this platform release carries: both systems, from the
    // platform and the package's own folder, nothing from the internet.
    let release = dir.join("agent-packages/0.3.1");
    std::fs::create_dir_all(&release).unwrap();
    let msi = "openvibes-agent-0.3.1-x64.msi";
    std::fs::write(release.join(msi), "msi").unwrap();
    let sum = "d".repeat(64);
    let msi_sum: String = sha2::Sha256::digest(b"msi")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    std::fs::write(
        release.join("SHA256SUMS"),
        format!("{sum}  openvibes-agent-install\n{msi_sum}  {msi}\n"),
    )
    .unwrap();
    let (_, body, _) = get(&router, "/api/v1/agent-command", &admin).await;
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["agent_version"], "0.3.1");
    assert_eq!(body["package_windows"], true);
    for (uri, address) in [
        ("/api/v1/agent-package", "192.0.2.10"),
        ("/api/v1/agent-package?address=198.51.100.7", "198.51.100.7"),
    ] {
        let (status, files) = package(&router, uri, &admin).await;
        assert_eq!(status, StatusCode::OK);
        let names: Vec<_> = files.keys().map(String::as_str).collect();
        assert_eq!(
            names,
            [
                "install-linux.sh",
                "install-windows.cmd",
                msi,
                "openvibes-platform-ca.crt"
            ]
        );
        let linux = &files["install-linux.sh"];
        assert!(
            linux.contains(&format!("https://{address}:18424/v1/agent-packages/"))
                && linux.contains(&format!("--platform {address} "))
                && linux.contains(&format!("TOKEN='{SECRET}'"))
                && linux.contains(&sum)
                && !linux.contains("github.io"),
            "{linux}"
        );
        assert!(
            files["install-windows.cmd"].contains(&format!("PLATFORM_URL=https://{address} ")),
            "{}",
            files["install-windows.cmd"]
        );
        assert_eq!(files[msi], "msi");
        assert_eq!(
            files["openvibes-platform-ca.crt"],
            std::fs::read_to_string(&root).unwrap()
        );
    }
    // Only an address the platform has: the package sends hosts there.
    for bad in ["203.0.113.9", "platform.example", "", "192.0.2.10&x=1"] {
        let uri = format!("/api/v1/agent-package?address={bad}");
        let (status, body, _) = get(&router, &uri, &admin).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
        assert!(body.contains("invalid_address"), "{body}");
    }
    // An MSI that is not the release's is never handed out.
    std::fs::write(release.join(msi), "another").unwrap();
    let (status, body, _) = get(&router, "/api/v1/agent-package", &admin).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");

    // Both carry the standing token: viewers get neither.
    for uri in ["/api/v1/agent-command", "/api/v1/agent-package"] {
        let (status, _, _) = get(&router, uri, &viewer).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}");
    }
    for (action, times) in [("agent_command.viewed", 2), ("agent_package.downloaded", 3)] {
        let audited: i64 = client
            .query_one(
                "SELECT count(*) FROM audit_log WHERE action = $1",
                &[&action],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(audited, times, "{action}");
    }
    drop(client);
    std::fs::remove_dir_all(&dir).ok();
    db.drop().await;
}
