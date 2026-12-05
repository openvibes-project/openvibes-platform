//! Signing in through OpenID Connect (#690) against a provider served here
//! on 127.0.0.1: a good ID token signs the person in with roles from their
//! groups, PKCE and the client secret reach the token endpoint, and every
//! bad answer gets the same login page while the audit log keeps the reason.

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    body::Body,
    extract::State,
    http::{HeaderMap, Request, StatusCode, header},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use platform_store::console_roles::Reach;
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

mod common;
use common::people::Fx;

const CLIENT: &str = "openvibes";
const SECRET: &str = "s3cret";

/// The fake provider: its key, the ID token it hands out next and what the
/// token endpoint received.
struct Fake {
    issuer: String,
    key: Ed25519KeyPair,
    next: Mutex<Option<String>>,
    received: Mutex<Vec<(String, String)>>,
}

impl Fake {
    fn b64(bytes: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    /// An ID token for `claims` (changed from good ones by the test).
    fn token(&self, claims: &Value) -> String {
        let head = Self::b64(json!({"alg": "EdDSA", "kid": "k1"}).to_string().as_bytes());
        let body = Self::b64(claims.to_string().as_bytes());
        let message = format!("{head}.{body}");
        format!(
            "{message}.{}",
            Self::b64(self.key.sign(message.as_bytes()).as_ref())
        )
    }

    fn claims(&self, nonce: &str, sub: &str, groups: &[&str]) -> Value {
        let now = chrono::Utc::now().timestamp();
        json!({"iss": self.issuer, "aud": CLIENT, "sub": sub, "nonce": nonce,
               "exp": now + 300, "iat": now, "name": "Pat Example",
               "email": "pat@example.com", "groups": groups})
    }
}

async fn serve() -> Arc<Fake> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let rng = SystemRandom::new();
    let key =
        Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref()).unwrap();
    let fake = Arc::new(Fake {
        issuer,
        key,
        next: Mutex::new(None),
        received: Mutex::new(Vec::new()),
    });
    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(|State(f): State<Arc<Fake>>| async move {
                Json(json!({"issuer": f.issuer,
                    "authorization_endpoint": format!("{}/auth", f.issuer),
                    "token_endpoint": format!("{}/token", f.issuer),
                    "jwks_uri": format!("{}/jwks", f.issuer),
                    "code_challenge_methods_supported": ["S256"],
                    "claims_supported": ["sub", "groups"]}))
            }),
        )
        .route(
            "/jwks",
            get(|State(f): State<Arc<Fake>>| async move {
                Json(
                    json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k1",
                    "x": Fake::b64(f.key.public_key().as_ref())}]}),
                )
            }),
        )
        .route(
            "/token",
            post(
                |State(f): State<Arc<Fake>>, headers: HeaderMap, body: String| async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    f.received.lock().unwrap().push((auth, body));
                    match f.next.lock().unwrap().take() {
                        Some(token) => (
                            StatusCode::OK,
                            Json(json!({"id_token": token, "token_type": "Bearer"})),
                        ),
                        None => (
                            StatusCode::BAD_REQUEST,
                            Json(json!({"error": "invalid_grant"})),
                        ),
                    }
                },
            ),
        )
        .with_state(fake.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    fake
}

async fn configure(fx: &Fx, fake: &Fake) {
    for (key, value) in [
        ("sso.protocol", json!("oidc")),
        ("sso.oidc_issuer", json!(fake.issuer)),
        ("sso.oidc_client_id", json!(CLIENT)),
        ("sso.oidc_client_secret", json!(SECRET)),
        ("sso.enabled", json!(true)),
    ] {
        let (status, body) = fx
            .call(
                &fx.admin,
                "PATCH",
                &format!("/api/v1/settings/{key}"),
                Some(json!({"value": value})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{key}: {body}");
    }
}

struct Started {
    state: String,
    nonce: String,
    challenge: String,
    cookie: String,
}

fn param<'a>(url: &'a str, name: &str) -> &'a str {
    url.split(['?', '&'])
        .find_map(|p| p.strip_prefix(&format!("{name}=")))
        .unwrap_or_default()
}

async fn start(fx: &Fx, fake: &Fake) -> Started {
    let response = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/sso/start")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.headers()[header::LOCATION], "/auth/oidc/start");
    let response = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/oidc/start")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FOUND);
    let location = response.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        location.starts_with(&format!("{}/auth?", fake.issuer)),
        "{location}"
    );
    assert_eq!(param(&location, "code_challenge_method"), "S256");
    assert_eq!(param(&location, "client_id"), CLIENT);
    assert_eq!(param(&location, "scope"), "openid%20profile%20email");
    assert_eq!(
        param(&location, "redirect_uri"),
        "https%3A%2F%2Fconsole.example%2Fauth%2Foidc%2Fcallback"
    );
    let set_cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
    assert!(set_cookie.contains("SameSite=Lax") && set_cookie.contains("HttpOnly"));
    Started {
        state: param(&location, "state").to_owned(),
        nonce: param(&location, "nonce").to_owned(),
        challenge: param(&location, "code_challenge").to_owned(),
        cookie: set_cookie.split(';').next().unwrap().to_owned(),
    }
}

async fn callback(fx: &Fx, query: &str, cookie: Option<&str>) -> axum::response::Response {
    let mut request = Request::builder().uri(format!("/auth/oidc/callback?{query}"));
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    fx.router
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

fn session(response: &axum::response::Response) -> Option<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .find_map(|v| {
            let v = v.to_str().unwrap();
            v.starts_with("__Host-openvibes-session=")
                .then(|| v.split(';').next().unwrap().to_owned())
        })
}

fn refused(response: &axum::response::Response) -> bool {
    response.status() == StatusCode::SEE_OTHER
        && response.headers()[header::LOCATION] == "/login?sso=failed"
        && session(response).is_none()
}

async fn reasons(fx: &Fx) -> Vec<String> {
    let client = fx.db.pool.get().await.unwrap();
    client
        .query(
            "SELECT reason_code FROM audit_log WHERE action = 'auth.oidc.refused' ORDER BY id",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect()
}

#[tokio::test]
async fn a_good_token_signs_in_with_roles_from_groups() {
    let Some(fx) = Fx::new().await else { return };
    fx.role("Analyst", &["hosts.read"], Reach::All).await;
    let fake = serve().await;
    configure(&fx, &fake).await;
    let (status, body) = fx.call(&fx.admin, "GET", "/auth/v1/sso", None).await;
    assert_eq!((status, &body["enabled"]), (StatusCode::OK, &json!(true)));
    // SAML is off while OpenID Connect is chosen.
    let saml = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/saml/start")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(saml.headers()[header::LOCATION], "/login?sso=failed");

    let started = start(&fx, &fake).await;
    *fake.next.lock().unwrap() =
        Some(fake.token(&fake.claims(&started.nonce, "pat-1", &["Analyst"])));
    let response = callback(
        &fx,
        &format!("code=c-1&state={}", started.state),
        Some(&started.cookie),
    )
    .await;
    assert_eq!(
        response.headers()[header::LOCATION],
        "/",
        "{:?}",
        reasons(&fx).await
    );
    let cookie = session(&response).expect("a session cookie");

    // PKCE and the client secret reached the token endpoint.
    let (auth, body) = fake.received.lock().unwrap()[0].clone();
    assert_eq!(
        auth,
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{CLIENT}:{SECRET}"))
        )
    );
    let verifier = param(&format!("?{body}"), "code_verifier").to_owned();
    assert_eq!(
        URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
        started.challenge
    );
    assert!(body.contains("grant_type=authorization_code") && body.contains("code=c-1"));

    let (status, me) = fx
        .call(&(cookie, String::new()), "GET", "/api/v1/session", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["principal"]["display_name"], "Pat Example");
    assert_eq!(me["authentication_method"], "oidc");
    let client = fx.db.pool.get().await.unwrap();
    let method: String = client
        .query_one("SELECT authentication_method FROM audit_log WHERE action = 'auth.login.succeeded' ORDER BY id DESC LIMIT 1", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(method, "oidc");
    // Linked by issuer and subject.
    let (issuer, subject): (String, String) = {
        let row = client
            .query_one("SELECT issuer, subject FROM console_sso_users", &[])
            .await
            .unwrap();
        (row.get(0), row.get(1))
    };
    assert_eq!(
        (issuer.as_str(), subject.as_str()),
        (fake.issuer.as_str(), "pat-1")
    );
    fx.db.drop().await;
}

#[tokio::test]
async fn every_bad_answer_is_refused_alike_with_its_reason() {
    let Some(fx) = Fx::new().await else { return };
    fx.role("Analyst", &["hosts.read"], Reach::All).await;
    let fake = serve().await;
    configure(&fx, &fake).await;
    let mut want = Vec::new();

    // The provider said no.
    let started = start(&fx, &fake).await;
    let r = callback(
        &fx,
        &format!("error=access_denied&state={}", started.state),
        Some(&started.cookie),
    )
    .await;
    assert!(refused(&r));
    want.push("provider_error");

    // Another browser (no cookie).
    let started = start(&fx, &fake).await;
    assert!(refused(
        &callback(&fx, &format!("code=c&state={}", started.state), None).await
    ));
    want.push("other_browser");

    // A state nobody started.
    let started = start(&fx, &fake).await;
    assert!(refused(
        &callback(&fx, "code=c&state=forged", Some(&started.cookie)).await
    ));
    want.push("unknown_request");

    // The token endpoint refuses the code.
    let started = start(&fx, &fake).await;
    assert!(refused(
        &callback(
            &fx,
            &format!("code=c&state={}", started.state),
            Some(&started.cookie)
        )
        .await
    ));
    want.push("token_refused");

    // Tokens that fail a check: one start each.
    let cases: [(&str, Value, &str); 5] = [
        ("nonce", json!("someone-elses"), "wrong_nonce"),
        ("aud", json!("another-client"), "wrong_audience"),
        ("iss", json!("https://evil.example"), "wrong_issuer"),
        (
            "exp",
            json!(chrono::Utc::now().timestamp() - 600),
            "expired",
        ),
        ("groups", json!(["nobody-has-this"]), "no_role"),
    ];
    for (name, value, reason) in cases {
        let started = start(&fx, &fake).await;
        let mut claims = fake.claims(&started.nonce, "pat-2", &["analyst"]);
        claims[name] = value;
        *fake.next.lock().unwrap() = Some(fake.token(&claims));
        let r = callback(
            &fx,
            &format!("code=c&state={}", started.state),
            Some(&started.cookie),
        )
        .await;
        assert!(refused(&r), "{name}");
        want.push(reason);
    }

    // A token signed by another key.
    let started = start(&fx, &fake).await;
    let other = serve().await;
    *fake.next.lock().unwrap() =
        Some(other.token(&fake.claims(&started.nonce, "pat-3", &["analyst"])));
    assert!(refused(
        &callback(
            &fx,
            &format!("code=c&state={}", started.state),
            Some(&started.cookie)
        )
        .await
    ));
    want.push("bad_signature");

    // A good sign-in, then the same state again: used up.
    let started = start(&fx, &fake).await;
    *fake.next.lock().unwrap() =
        Some(fake.token(&fake.claims(&started.nonce, "pat-4", &["analyst"])));
    let query = format!("code=c&state={}", started.state);
    assert!(session(&callback(&fx, &query, Some(&started.cookie)).await).is_some());
    assert!(refused(&callback(&fx, &query, Some(&started.cookie)).await));
    want.push("unknown_request");

    assert_eq!(reasons(&fx).await, want);
    // Nobody but the good sign-in was created.
    let client = fx.db.pool.get().await.unwrap();
    let people: i64 = client
        .query_one("SELECT count(*) FROM console_sso_users", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(people, 1);
    fx.db.drop().await;
}

async fn on(fx: &Fx) -> (StatusCode, Value) {
    fx.call(
        &fx.admin,
        "PATCH",
        "/api/v1/settings/sso.enabled",
        Some(json!({"value": true})),
    )
    .await
}

#[tokio::test]
async fn openid_connect_turns_on_only_with_a_provider_that_answers() {
    let Some(fx) = Fx::new().await else { return };
    for (key, value) in [
        ("sso.protocol", json!("oidc")),
        ("sso.oidc_issuer", json!("http://127.0.0.1:9/nobody")),
        ("sso.oidc_client_id", json!(CLIENT)),
    ] {
        let (status, _) = fx
            .call(
                &fx.admin,
                "PATCH",
                &format!("/api/v1/settings/{key}"),
                Some(json!({"value": value})),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, body) = on(&fx).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        body["field_errors"][0]["message"]
            .as_str()
            .unwrap()
            .contains("secret"),
        "{body}"
    );
    let (status, _) = fx
        .call(
            &fx.admin,
            "PATCH",
            "/api/v1/settings/sso.oidc_client_secret",
            Some(json!({"value": SECRET})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = on(&fx).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        body["field_errors"][0]["message"]
            .as_str()
            .unwrap()
            .contains("cannot be reached"),
        "{body}"
    );
    // The check says the same.
    let (status, body) = fx
        .call(&fx.admin, "POST", "/api/v1/sso/oidc/check", None)
        .await;
    assert_eq!((status, &body["ok"]), (StatusCode::OK, &json!(false)));
    // With a provider that answers, the check passes and the switch turns on.
    let fake = serve().await;
    let (status, _) = fx
        .call(
            &fx.admin,
            "PATCH",
            "/api/v1/settings/sso.oidc_issuer",
            Some(json!({"value": fake.issuer})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = fx
        .call(&fx.admin, "POST", "/api/v1/sso/oidc/check", None)
        .await;
    assert_eq!(body["ok"], json!(true), "{body}");
    assert!(
        body["message"].as_str().unwrap().contains("1 signing key"),
        "{body}"
    );
    let (status, _) = on(&fx).await;
    assert_eq!(status, StatusCode::OK);
    // While on, the issuer cannot change.
    let (status, _) = fx
        .call(
            &fx.admin,
            "PATCH",
            "/api/v1/settings/sso.oidc_issuer",
            Some(json!({"value": "https://other.example"})),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    fx.db.drop().await;
}
