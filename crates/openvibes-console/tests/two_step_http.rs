//! Two-step sign-in (#691): setting an app up from the account, the second
//! step after the password (app code, recovery code, a code never twice,
//! the lockout), the forced set-up when required, an administrator's
//! reset, and password sign-in turned off.

use std::net::SocketAddr;

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode, header},
    response::Response,
};
use chrono::Utc;
use openvibes_console::TrustedPeer;
use ring::hmac;
use serde_json::{Value, json};
use tower::ServiceExt;

mod common;
use common::http::{ORIGIN, PASSWORD, Session, body, sign_in};
use common::people::{Fx, uid};

fn cookie(response: &Response, name: &str) -> Option<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with(name) && !v.contains("Max-Age=0"))
        .map(|v| v.split(';').next().unwrap().to_owned())
}

fn request(uri: &str, cookies: &str, csrf: &str, json: Option<Value>) -> Request<Body> {
    let address: SocketAddr = "127.0.0.1:4242".parse().unwrap();
    Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::ORIGIN, ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .header("x-csrf-token", csrf)
        .header(header::COOKIE, cookies)
        .header(header::CONTENT_TYPE, "application/json")
        .extension(ConnectInfo(TrustedPeer::new(address)))
        .body(Body::from(json.unwrap_or(Value::Null).to_string()))
        .unwrap()
}

/// The password half: the login's answer, and the cookies the second step
/// sends (step and browser) with its CSRF token, when one is asked for.
struct Half {
    status: StatusCode,
    body: Value,
    session: Option<String>,
    step: Option<(String, String)>,
}

async fn password(router: &axum::Router, username: &str) -> Half {
    let preauth = router
        .clone()
        .oneshot(
            Request::get("/auth/v1/preauth")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let preauth_cookie = cookie(&preauth, "__Host-openvibes-preauth=").unwrap();
    let browser = cookie(&preauth, "__Host-openvibes-browser=").unwrap();
    let csrf = body(preauth).await["csrf_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let login = router
        .clone()
        .oneshot(request(
            "/auth/v1/login",
            &format!("{preauth_cookie}; {browser}"),
            &csrf,
            Some(json!({"username": username, "password": PASSWORD})),
        ))
        .await
        .unwrap();
    let status = login.status();
    let session = cookie(&login, "__Host-openvibes-session=");
    let step_cookie = cookie(&login, "__Host-openvibes-step=");
    let body = body(login).await;
    let step = step_cookie.map(|step| {
        let csrf = body["second_step"]["csrf_token"]
            .as_str()
            .unwrap()
            .to_owned();
        (format!("{step}; {browser}"), csrf)
    });
    Half {
        status,
        body,
        session,
        step,
    }
}

async fn second(router: &axum::Router, half: &Half, uri: &str, code: &str) -> Response {
    let (cookies, csrf) = half.step.as_ref().unwrap();
    let json = (!code.is_empty()).then(|| json!({"code": code}));
    router
        .clone()
        .oneshot(request(uri, cookies, csrf, json))
        .await
        .unwrap()
}

fn base32_decode(text: &str) -> Vec<u8> {
    let (mut buffer, mut bits, mut out) = (0_u32, 0, Vec::new());
    for c in text.chars().filter(|c| !c.is_whitespace()) {
        let value = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".find(c).unwrap() as u32;
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    out
}

/// The app's code for now plus `ahead` steps.
fn code(key: &str, ahead: i64) -> String {
    let step = Utc::now().timestamp().div_euclid(30) + ahead;
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &base32_decode(key));
    let tag = hmac::sign(&key, &step.to_be_bytes());
    let d = tag.as_ref();
    let at = usize::from(d[19] & 0x0f);
    let value = u32::from_be_bytes([d[at] & 0x7f, d[at + 1], d[at + 2], d[at + 3]]);
    format!("{:06}", value % 1_000_000)
}

/// Sets an app up for `who` from the account; the key and recovery codes.
async fn set_up(fx: &Fx, who: &Session) -> (String, Vec<String>) {
    let (status, setup) = fx
        .call(who, "POST", "/api/v1/session/two-step/app", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{setup}");
    let key = setup["key"].as_str().unwrap().to_owned();
    assert_eq!(key.len(), 32 + 7, "base32 in groups of four: {key}");
    assert!(setup["qr_size"].as_i64().unwrap() >= 29);
    let (status, body) = fx
        .call(
            who,
            "POST",
            "/api/v1/session/two-step/app/confirm",
            Some(json!({"code": "000000"})),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let (status, body) = fx
        .call(
            who,
            "POST",
            "/api/v1/session/two-step/app/confirm",
            Some(json!({"code": code(&key, 0)})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let codes: Vec<String> = serde_json::from_value(body["recovery_codes"].clone()).unwrap();
    assert_eq!(codes.len(), 10);
    (key, codes)
}

#[tokio::test]
async fn an_app_and_recovery_codes_make_the_second_step() {
    let Some(fx) = Fx::new().await else { return };
    let (key, codes) = set_up(&fx, &fx.admin).await;
    let (status, view) = fx
        .call(&fx.admin, "GET", "/api/v1/session/two-step", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        view,
        json!({"password_user": true, "required": false, "app": true, "recovery_codes_left": 10})
    );

    // The password alone signs nobody in now.
    let half = password(&fx.router, "alice").await;
    assert_eq!(half.status, StatusCode::OK);
    assert_eq!(half.body["authenticated"], false);
    assert_eq!(half.body["second_step"]["kind"], "code");
    assert_eq!(half.body["second_step"]["name"], "alice");
    assert!(half.session.is_none(), "no session before the second step");

    let wrong = second(&fx.router, &half, "/auth/v1/second-step", "000000").await;
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    let wrong = body(wrong).await;
    assert_eq!(wrong["code"], "wrong_code");
    assert_eq!(
        wrong["title"],
        "That code is not right. 4 tries left before sign-in is locked for 15 minutes."
    );
    // The code that confirmed the app was taken: it never works twice.
    let again = second(&fx.router, &half, "/auth/v1/second-step", &code(&key, 0)).await;
    assert_eq!(again.status(), StatusCode::UNAUTHORIZED);
    let ok = second(&fx.router, &half, "/auth/v1/second-step", &code(&key, 1)).await;
    assert_eq!(ok.status(), StatusCode::OK);
    let session = cookie(&ok, "__Host-openvibes-session=").unwrap();
    let (_, me) = fx
        .call(&(session, String::new()), "GET", "/api/v1/session", None)
        .await;
    assert_eq!(me["authentication_level"], "multi_factor");
    let (_, me) = fx.call(&fx.admin, "GET", "/api/v1/session", None).await;
    assert_eq!(me["authentication_level"], "single_factor");
    // The step is used up.
    let reused = second(&fx.router, &half, "/auth/v1/second-step", &codes[0]).await;
    assert_eq!(body(reused).await["code"], "second_step_expired");

    // A recovery code works once, typed loosely.
    let half = password(&fx.router, "alice").await;
    let loose = codes[0].to_uppercase().replace('-', " ");
    let ok = second(&fx.router, &half, "/auth/v1/second-step", &loose).await;
    assert_eq!(ok.status(), StatusCode::OK);
    let half = password(&fx.router, "alice").await;
    let used = second(&fx.router, &half, "/auth/v1/second-step", &codes[0]).await;
    assert_eq!(used.status(), StatusCode::UNAUTHORIZED);
    let (_, view) = fx
        .call(&fx.admin, "GET", "/api/v1/session/two-step", None)
        .await;
    assert_eq!(view["recovery_codes_left"], 9);

    let actions = fx.db.audit_actions().await;
    for want in [
        "auth.two_step.app_added",
        "auth.two_step.failed",
        "auth.two_step.recovery_code_used",
    ] {
        assert!(actions.iter().any(|a| a == want), "{want}: {actions:?}");
    }
    let methods: Vec<String> = fx
        .db
        .pool
        .get()
        .await
        .unwrap()
        .query(
            "SELECT authentication_method FROM audit_log
             WHERE action = 'auth.login.succeeded' ORDER BY id",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(
        methods,
        [
            "local_password",
            "local_password+app",
            "local_password+recovery_code"
        ]
    );
    fx.db.drop().await;
}

#[tokio::test]
async fn five_wrong_codes_lock_the_account_like_wrong_passwords() {
    let Some(fx) = Fx::new().await else { return };
    let (key, _) = set_up(&fx, &fx.admin).await;
    let half = password(&fx.router, "alice").await;
    for left in [4, 3, 2, 1] {
        let wrong = body(second(&fx.router, &half, "/auth/v1/second-step", "000000").await).await;
        assert!(
            wrong["title"].as_str().unwrap().contains(&left.to_string()),
            "{wrong}"
        );
    }
    let last = body(second(&fx.router, &half, "/auth/v1/second-step", "000000").await).await;
    assert_eq!(last["code"], "second_step_locked");
    let right = body(second(&fx.router, &half, "/auth/v1/second-step", &code(&key, 1)).await).await;
    assert_eq!(
        right["code"], "second_step_locked",
        "locked even with the right code"
    );
    // A right password does not reset the count while a second step is due.
    let half = password(&fx.router, "alice").await;
    assert_ne!(half.status, StatusCode::OK, "the account is locked");
    fx.db.drop().await;
}

#[tokio::test]
async fn required_means_set_up_at_sign_in_and_an_admin_can_reset_it() {
    let Some(fx) = Fx::new().await else { return };
    fx.db.user("bob", "admin", 5).await;
    let bob_before = sign_in(&fx.router, "bob").await;
    let (status, body_) = fx
        .call(
            &fx.admin,
            "PATCH",
            "/api/v1/settings/two_step.required",
            Some(json!({"value": "everyone"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body_}");

    let half = password(&fx.router, "bob").await;
    assert_eq!(half.body["second_step"]["kind"], "set_up");
    let setup = second(&fx.router, &half, "/auth/v1/second-step/app", "").await;
    assert_eq!(setup.status(), StatusCode::OK);
    let key = body(setup).await["key"].as_str().unwrap().to_owned();
    let confirmed = second(
        &fx.router,
        &half,
        "/auth/v1/second-step/app/confirm",
        &code(&key, 0),
    )
    .await;
    assert_eq!(confirmed.status(), StatusCode::OK);
    assert!(cookie(&confirmed, "__Host-openvibes-session=").is_some());
    let answer = body(confirmed).await;
    assert_eq!(answer["recovery_codes"].as_array().unwrap().len(), 10);

    // Required: bob cannot remove it himself.
    let (status, body_) = fx
        .call(&bob_before, "DELETE", "/api/v1/session/two-step/app", None)
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body_}");
    assert_eq!(body_["code"], "two_step_required");

    // Nobody resets their own; an administrator resets bob's, ending his
    // sessions.
    let mine = format!("/api/v1/users/{}/two-step", uid(1));
    let (status, body_) = fx.call(&fx.admin, "DELETE", &mine, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body_["code"], "own_two_step");
    let bobs = format!("/api/v1/users/{}/two-step", uid(5));
    let (status, _) = fx.call(&fx.admin, "DELETE", &bobs, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = fx
        .call(&bob_before, "GET", "/api/v1/session/two-step", None)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "his sessions ended");
    let (status, _) = fx.call(&fx.admin, "DELETE", &bobs, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, people) = fx.call(&fx.admin, "GET", "/api/v1/users", None).await;
    assert_eq!(status, StatusCode::OK);
    let bob = people
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["username"] == "bob")
        .unwrap();
    assert_eq!(bob["two_step"], "required_not_set_up");
    assert!(
        fx.db
            .audit_actions()
            .await
            .contains(&"auth.two_step.reset".to_owned())
    );
    fx.db.drop().await;
}

#[tokio::test]
async fn password_sign_in_turns_off_only_while_single_sign_on_is_on() {
    let Some(fx) = Fx::new().await else { return };
    let uri = "/api/v1/settings/sso.password_signin";
    let (status, body_) = fx
        .call(&fx.admin, "PATCH", uri, Some(json!({"value": false})))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body_}");
    // Single sign-on on (stored directly: no identity provider here), then
    // passwords off.
    let mut client = fx.db.pool.get().await.unwrap();
    platform_store::console_settings::set(
        &mut client,
        "sso.enabled",
        &json!(true),
        "t",
        Utc::now(),
    )
    .await
    .unwrap();
    let (status, _) = fx
        .call(&fx.admin, "PATCH", uri, Some(json!({"value": false})))
        .await;
    assert_eq!(status, StatusCode::OK);
    let half = password(&fx.router, "alice").await;
    assert_eq!(half.status, StatusCode::FORBIDDEN);
    assert_eq!(half.body["code"], "password_signin_off");
    let sso = fx
        .router
        .clone()
        .oneshot(Request::get("/auth/v1/sso").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(body(sso).await["passwords"], false);
    // Turning single sign-on off turns passwords on again.
    let (status, _) = fx
        .call(
            &fx.admin,
            "PATCH",
            "/api/v1/settings/sso.enabled",
            Some(json!({"value": false})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let stored = platform_store::console_settings::values(&client)
        .await
        .unwrap();
    assert_eq!(stored["sso.password_signin"], json!(true));
    assert_eq!(password(&fx.router, "alice").await.status, StatusCode::OK);
    fx.db.drop().await;
}
