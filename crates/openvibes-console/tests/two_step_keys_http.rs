//! Security keys as the second step (#691), with a software key: adding
//! one from the account (the recovery codes come with the first method),
//! signing in with it, an answer never working twice, removing it, the
//! forced set-up with a key, and the allowed-methods settings.

use axum::http::StatusCode;
use serde_json::{Value, json};

mod common;
use common::http::{body, sign_in};
use common::people::Fx;
use common::second_step::{SoftKey, cookie, password, step_post};

#[tokio::test]
async fn a_security_key_makes_the_second_step() {
    let Some(fx) = Fx::new().await else { return };
    fx.db.user("bob", "admin", 5).await;
    let bob = sign_in(&fx.router, "bob").await;
    let mut key = SoftKey::new();

    let (status, options) = fx
        .call(&bob, "POST", "/api/v1/session/two-step/keys/start", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{options}");
    assert_eq!(options["publicKey"]["rp"]["id"], "console.example");
    // An answer to another challenge is refused, and uses this one up.
    let mut stale = options.clone();
    stale["publicKey"]["challenge"] = json!("AAAAAAAAAAAAAAAAAAAAAA");
    let credential = key.create(&stale);
    let (status, body_) = fx
        .call(
            &bob,
            "POST",
            "/api/v1/session/two-step/keys",
            Some(json!({"name": "Spare", "credential": credential})),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body_}");
    assert_eq!(body_["code"], "key_not_added");

    let (_, options) = fx
        .call(&bob, "POST", "/api/v1/session/two-step/keys/start", None)
        .await;
    let credential = key.create(&options);
    let (status, added) = fx
        .call(
            &bob,
            "POST",
            "/api/v1/session/two-step/keys",
            Some(json!({"name": "  YubiKey 5 (blue) ", "credential": credential})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{added}");
    assert_eq!(added["recovery_codes"].as_array().unwrap().len(), 10);

    let (_, view) = fx.call(&bob, "GET", "/api/v1/session/two-step", None).await;
    assert_eq!(view["keys"][0]["name"], "YubiKey 5 (blue)");
    assert_eq!(view["keys"][0]["last_used_at"], Value::Null);
    assert_eq!(view["keys_allowed"], true);
    assert_eq!(view["app"], false);
    assert_eq!(view["recovery_codes_left"], 10);

    // A password alone sets nothing new up for someone who has a key.
    let half = password(&fx.router, "bob").await;
    for uri in [
        "/auth/v1/second-step/app",
        "/auth/v1/second-step/key/set-up/start",
    ] {
        let refused = step_post(&fx.router, &half, uri, Value::Null).await;
        assert_eq!(refused.status(), StatusCode::CONFLICT, "{uri}");
    }
    let refused = step_post(
        &fx.router,
        &half,
        "/auth/v1/second-step/app/confirm",
        json!({"code": "123456"}),
    )
    .await;
    assert_eq!(refused.status(), StatusCode::CONFLICT);

    // The password, then the key.
    let half = password(&fx.router, "bob").await;
    assert_eq!(half.status, StatusCode::OK);
    assert!(half.session.is_none());
    let step = &half.body["second_step"];
    assert_eq!(
        (
            step["kind"].as_str(),
            step["key"].as_bool(),
            step["app"].as_bool()
        ),
        (Some("code"), Some(true), Some(false))
    );
    let started = step_post(
        &fx.router,
        &half,
        "/auth/v1/second-step/key/start",
        Value::Null,
    )
    .await;
    assert_eq!(started.status(), StatusCode::OK);
    let answer = key.get(&body(started).await);
    let passed = step_post(
        &fx.router,
        &half,
        "/auth/v1/second-step/key",
        json!({"credential": answer}),
    )
    .await;
    assert_eq!(passed.status(), StatusCode::OK);
    assert!(cookie(&passed, "__Host-openvibes-session=").is_some());

    // The same answer never works again, even after a new challenge.
    let half = password(&fx.router, "bob").await;
    let started = step_post(
        &fx.router,
        &half,
        "/auth/v1/second-step/key/start",
        Value::Null,
    )
    .await;
    assert_eq!(started.status(), StatusCode::OK);
    let replayed = step_post(
        &fx.router,
        &half,
        "/auth/v1/second-step/key",
        json!({"credential": answer}),
    )
    .await;
    assert_eq!(replayed.status(), StatusCode::UNAUTHORIZED);
    let refused = body(replayed).await;
    assert_eq!(refused["code"], "key_not_accepted");
    assert!(
        refused["title"].as_str().unwrap().contains("tries left"),
        "{refused}"
    );

    let (_, view) = fx.call(&bob, "GET", "/api/v1/session/two-step", None).await;
    assert!(view["keys"][0]["last_used_at"].is_string());
    let (_, people) = fx.call(&fx.admin, "GET", "/api/v1/users", None).await;
    let row = people
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["username"] == "bob")
        .unwrap()
        .clone();
    assert_eq!(
        (row["two_step"].as_str(), row["two_step_keys"].as_i64()),
        (Some("keys"), Some(1))
    );

    // Removing the last method takes the recovery codes with it.
    let id = view["keys"][0]["key_id"].as_str().unwrap();
    let (status, _) = fx
        .call(
            &bob,
            "DELETE",
            &format!("/api/v1/session/two-step/keys/{id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, view) = fx.call(&bob, "GET", "/api/v1/session/two-step", None).await;
    assert_eq!(view["keys"].as_array().unwrap().len(), 0);
    assert_eq!(view["recovery_codes_left"], 0);
    let half = password(&fx.router, "bob").await;
    assert!(half.session.is_some(), "no second step any more");

    let actions = fx.db.audit_actions().await;
    for action in ["auth.two_step.key_added", "auth.two_step.key_removed"] {
        assert!(actions.contains(&action.to_owned()), "{action}");
    }
    fx.db.drop().await;
}

#[tokio::test]
async fn required_can_be_met_with_a_key_and_one_method_stays_allowed() {
    let Some(fx) = Fx::new().await else { return };
    fx.db.user("carol", "admin", 6).await;
    let set = |key: &'static str, value: Value| {
        let fx = &fx;
        async move {
            fx.call(
                &fx.admin,
                "PATCH",
                &format!("/api/v1/settings/{key}"),
                Some(json!({"value": value})),
            )
            .await
        }
    };
    assert_eq!(
        set("two_step.required", json!("everyone")).await.0,
        StatusCode::OK
    );
    assert_eq!(set("two_step.apps", json!(false)).await.0, StatusCode::OK);
    let (status, refused) = set("two_step.keys", json!(false)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");

    // Apps are not allowed: carol is offered a key only, and adds one.
    let half = password(&fx.router, "carol").await;
    let step = &half.body["second_step"];
    assert_eq!(
        (
            step["kind"].as_str(),
            step["app"].as_bool(),
            step["key"].as_bool()
        ),
        (Some("set_up"), Some(false), Some(true))
    );
    let app = step_post(&fx.router, &half, "/auth/v1/second-step/app", Value::Null).await;
    assert_eq!(app.status(), StatusCode::CONFLICT);
    let started = step_post(
        &fx.router,
        &half,
        "/auth/v1/second-step/key/set-up/start",
        Value::Null,
    )
    .await;
    assert_eq!(started.status(), StatusCode::OK);
    let mut key = SoftKey::new();
    let credential = key.create(&body(started).await);
    let added = step_post(
        &fx.router,
        &half,
        "/auth/v1/second-step/key/set-up",
        json!({"name": "Laptop passkey", "credential": credential}),
    )
    .await;
    assert_eq!(added.status(), StatusCode::OK);
    assert!(cookie(&added, "__Host-openvibes-session=").is_some());
    assert_eq!(
        body(added).await["recovery_codes"]
            .as_array()
            .unwrap()
            .len(),
        10
    );

    // Her last method stays while it is required.
    let carol = sign_in_with_key(&fx, "carol", &mut key).await;
    let (_, view) = fx
        .call(&carol, "GET", "/api/v1/session/two-step", None)
        .await;
    assert_eq!(view["apps_allowed"], false);
    let id = view["keys"][0]["key_id"].as_str().unwrap();
    let (status, body_) = fx
        .call(
            &carol,
            "DELETE",
            &format!("/api/v1/session/two-step/keys/{id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body_}");
    assert_eq!(body_["code"], "two_step_required");
    let (status, _) = fx
        .call(&carol, "POST", "/api/v1/session/two-step/app", None)
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "apps are not allowed");
    fx.db.drop().await;
}

/// Signs `username` in with the password and `key`; the session.
async fn sign_in_with_key(fx: &Fx, username: &str, key: &mut SoftKey) -> common::http::Session {
    let half = password(&fx.router, username).await;
    let started = step_post(
        &fx.router,
        &half,
        "/auth/v1/second-step/key/start",
        Value::Null,
    )
    .await;
    let answer = key.get(&body(started).await);
    let passed = step_post(
        &fx.router,
        &half,
        "/auth/v1/second-step/key",
        json!({"credential": answer}),
    )
    .await;
    assert_eq!(passed.status(), StatusCode::OK);
    let session = (
        cookie(&passed, "__Host-openvibes-session=").unwrap(),
        String::new(),
    );
    let (_, me) = fx.call(&session, "GET", "/api/v1/session", None).await;
    (session.0, me["csrf_token"].as_str().unwrap().to_owned())
}
