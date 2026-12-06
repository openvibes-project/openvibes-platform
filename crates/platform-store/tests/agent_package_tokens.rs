//! Agent packages (P23): the distribution service, in its own role, accepts
//! an enrollment token for a first install exactly while enrollment would.

mod common;

use chrono::{Duration, Utc};
use common::TestDb;
use platform_store::{
    Client,
    ingest::token_open,
    tokens::{self, NewToken},
};

async fn token(client: &Client, byte: u8, max_uses: i32, expires_in: Duration) -> String {
    tokens::create(
        client,
        &NewToken {
            token_sha256: [byte; 32],
            label: None,
            created_by: "test".into(),
            expires_at: Utc::now() + expires_in,
            max_uses,
        },
    )
    .await
    .unwrap()
}

/// Records one enrollment with `token_id`.
async fn use_once(client: &Client, token_id: &str, n: u8) {
    let agent = format!("agent.00000000-0000-4000-8000-{n:012}");
    client
        .execute(
            "INSERT INTO agents (agent_id, status, enrolled_at) VALUES ($1, 'active', now())",
            &[&agent],
        )
        .await
        .unwrap();
    client
        .execute(
            "INSERT INTO certificates (serial, agent_id, spki_sha256, not_before, not_after,
                 issued_at, chain_pem)
             VALUES ($1, $2, $3, now(), now() + interval '1 day', now(), 'pem')",
            &[&vec![n; 16], &agent, &vec![n; 32]],
        )
        .await
        .unwrap();
    client
        .execute(
            "INSERT INTO token_uses (token_id, spki_sha256, agent_id, serial, used_at)
             VALUES ($1::text::uuid, $2, $3, $4, now())",
            &[&token_id, &vec![n; 32], &agent, &vec![n; 16]],
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn a_token_opens_downloads_while_enrollment_would_accept_it() {
    let db = TestDb::create().await;
    let mut admin = db.pool.get().await.unwrap();
    platform_store::migrate(&mut admin).await.unwrap();
    let open = token(&admin, 1, 2, Duration::days(1)).await;
    token(&admin, 2, 1, -Duration::minutes(1)).await;
    let revoked = token(&admin, 3, 1, Duration::days(1)).await;
    tokens::revoke(&admin, &revoked, Utc::now()).await.unwrap();
    let used = token(&admin, 4, 1, Duration::days(1)).await;
    use_once(&admin, &used, 4).await;
    use_once(&admin, &open, 5).await;

    let dist = db.pool.get().await.unwrap();
    dist.batch_execute("SET ROLE \"openvibes-distribution\"")
        .await
        .unwrap();
    let now = Utc::now();
    assert!(
        token_open(&dist, [1; 32], now).await.unwrap(),
        "one of two uses left"
    );
    assert!(!token_open(&dist, [2; 32], now).await.unwrap(), "expired");
    assert!(!token_open(&dist, [3; 32], now).await.unwrap(), "revoked");
    assert!(!token_open(&dist, [4; 32], now).await.unwrap(), "used up");
    assert!(!token_open(&dist, [9; 32], now).await.unwrap(), "unknown");
    // The standing token never runs out.
    admin
        .execute(
            "UPDATE enrollment_tokens SET standing = true WHERE token_id = $1::text::uuid",
            &[&used],
        )
        .await
        .unwrap();
    assert!(token_open(&dist, [4; 32], now).await.unwrap(), "standing");
    drop((admin, dist));
    db.drop().await;
}
