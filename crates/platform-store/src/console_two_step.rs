//! Two-step sign-in (#691): a person's authenticator app (the TOTP secret,
//! confirmed or still being set up), their recovery codes (hashes only),
//! and the half-signed-in step between a right password and the session.
//! Security keys are in [`crate::console_security_keys`]. Recovery codes
//! come with the first method set up and go with the last one removed.
//! Every change is audited in its own transaction.

use chrono::{DateTime, Utc};
use deadpool_postgres::{GenericClient, Transaction};

use crate::{Client, StoreError};

/// A person's authenticator app.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Totp {
    /// The shared secret (20 bytes).
    pub secret: Vec<u8>,
    /// Whether it was confirmed with a code; until then it signs nobody in.
    pub confirmed: bool,
    /// The newest 30-second step accepted.
    pub last_step: Option<i64>,
    /// When it was confirmed.
    pub confirmed_at: Option<DateTime<Utc>>,
}

/// The half-signed-in step: whose password was right.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecondStep {
    /// User UUID.
    pub user_id: String,
    /// The account generation the password was checked against.
    pub auth_generation: i64,
}

/// A new half-signed-in step.
pub struct NewSecondStep<'a> {
    /// SHA-256 of the step cookie.
    pub token_sha256: &'a [u8],
    /// SHA-256 of the browser-binding cookie.
    pub browser_sha256: &'a [u8],
    /// User UUID.
    pub user_id: &'a str,
    /// The account generation the password was checked against.
    pub auth_generation: i64,
    /// Now.
    pub now: DateTime<Utc>,
    /// When it stops working.
    pub expires_at: DateTime<Utc>,
}

/// The person's authenticator app, confirmed or not.
pub async fn totp(client: &impl GenericClient, user_id: &str) -> Result<Option<Totp>, StoreError> {
    Ok(client
        .query_opt(
            "SELECT secret, confirmed_at IS NOT NULL, last_step, confirmed_at FROM console_totp
             WHERE user_id = $1::text::uuid",
            &[&user_id],
        )
        .await?
        .map(|row| Totp {
            secret: row.get(0),
            confirmed: row.get(1),
            last_step: row.get(2),
            confirmed_at: row.get(3),
        }))
}

/// Starts setting up an app with `secret`, replacing one not yet confirmed.
/// False when a confirmed app is already there: remove it first.
pub async fn start_totp(
    client: &Client,
    user_id: &str,
    secret: &[u8],
    now: DateTime<Utc>,
) -> Result<bool, StoreError> {
    let changed = client
        .execute(
            "INSERT INTO console_totp (user_id, secret, created_at)
             VALUES ($1::text::uuid, $2, $3)
             ON CONFLICT (user_id) DO UPDATE SET secret = EXCLUDED.secret,
                 created_at = EXCLUDED.created_at, last_step = NULL
             WHERE console_totp.confirmed_at IS NULL",
            &[&user_id, &secret, &now],
        )
        .await?;
    Ok(changed == 1)
}

/// Confirms the app being set up with the code of `step`; when it is the
/// person's first method, `codes` (their hashes) become their recovery
/// codes. `None` when there is nothing to confirm, else whether the codes
/// were kept.
pub async fn confirm_totp(
    client: &mut Client,
    user_id: &str,
    step: i64,
    codes: &[[u8; 32]],
    actor: &str,
    now: DateTime<Utc>,
) -> Result<Option<bool>, StoreError> {
    let tx = client.transaction().await?;
    let first = !has_method(&tx, user_id).await?;
    let confirmed = tx
        .execute(
            "UPDATE console_totp SET confirmed_at = $2, last_step = $3
             WHERE user_id = $1::text::uuid AND confirmed_at IS NULL",
            &[&user_id, &now, &step],
        )
        .await?;
    if confirmed == 0 {
        tx.rollback().await?;
        return Ok(None);
    }
    if first {
        put_codes(&tx, user_id, codes).await?;
    }
    audit(&tx, "auth.two_step.app_added", actor, user_id, now).await?;
    tx.commit().await?;
    Ok(Some(first))
}

/// Takes the code of `step` from a confirmed app: false when that step or a
/// later one was already taken, so a code never works twice.
pub async fn take_step(client: &Client, user_id: &str, step: i64) -> Result<bool, StoreError> {
    let taken = client
        .execute(
            "UPDATE console_totp SET last_step = $2
             WHERE user_id = $1::text::uuid AND confirmed_at IS NOT NULL
               AND (last_step IS NULL OR last_step < $2)",
            &[&user_id, &step],
        )
        .await?;
    Ok(taken == 1)
}

/// Uses one recovery code (by hash); false when it is not one of theirs or
/// was used already.
pub async fn use_recovery_code(
    client: &mut Client,
    user_id: &str,
    code_sha256: &[u8],
    now: DateTime<Utc>,
) -> Result<bool, StoreError> {
    let tx = client.transaction().await?;
    let used = tx
        .execute(
            "UPDATE console_recovery_codes SET used_at = $3
             WHERE user_id = $1::text::uuid AND code_sha256 = $2 AND used_at IS NULL",
            &[&user_id, &code_sha256, &now],
        )
        .await?;
    if used == 1 {
        audit(
            &tx,
            "auth.two_step.recovery_code_used",
            user_id,
            user_id,
            now,
        )
        .await?;
    }
    tx.commit().await?;
    Ok(used == 1)
}

/// How many unused recovery codes the person has.
pub async fn recovery_codes_left(client: &Client, user_id: &str) -> Result<i64, StoreError> {
    Ok(client
        .query_one(
            "SELECT count(*) FROM console_recovery_codes
             WHERE user_id = $1::text::uuid AND used_at IS NULL",
            &[&user_id],
        )
        .await?
        .get(0))
}

/// Replaces the recovery codes ("Make new codes"); false without a method
/// set up.
pub async fn replace_recovery_codes(
    client: &mut Client,
    user_id: &str,
    codes: &[[u8; 32]],
    now: DateTime<Utc>,
) -> Result<bool, StoreError> {
    let tx = client.transaction().await?;
    if !has_method(&tx, user_id).await? {
        tx.rollback().await?;
        return Ok(false);
    }
    put_codes(&tx, user_id, codes).await?;
    audit(
        &tx,
        "auth.two_step.recovery_codes_made",
        user_id,
        user_id,
        now,
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// Removes your own app; the recovery codes go too when no key is left.
/// Your sessions stay. False when there was no app.
pub async fn remove_app(
    client: &mut Client,
    user_id: &str,
    now: DateTime<Utc>,
) -> Result<bool, StoreError> {
    let tx = client.transaction().await?;
    let removed = tx
        .execute(
            "DELETE FROM console_totp WHERE user_id = $1::text::uuid",
            &[&user_id],
        )
        .await?;
    if removed == 0 {
        tx.rollback().await?;
        return Ok(false);
    }
    drop_codes_if_last(&tx, user_id).await?;
    audit(&tx, "auth.two_step.app_removed", user_id, user_id, now).await?;
    tx.commit().await?;
    Ok(true)
}

/// Resets someone's second step (an administrator, or the admin tool): the
/// app, every key and the recovery codes go, and their sessions end. False
/// when there was nothing to reset.
pub async fn reset(
    client: &mut Client,
    user_id: &str,
    actor: &str,
    now: DateTime<Utc>,
) -> Result<bool, StoreError> {
    let tx = client.transaction().await?;
    let mut removed = 0;
    for table in [
        "console_totp",
        "console_security_keys",
        "console_recovery_codes",
        "console_key_ceremonies",
    ] {
        removed += tx
            .execute(
                &format!("DELETE FROM {table} WHERE user_id = $1::text::uuid"),
                &[&user_id],
            )
            .await?;
    }
    if removed == 0 {
        tx.rollback().await?;
        return Ok(false);
    }
    tx.execute(
        "UPDATE console_users SET auth_generation = auth_generation + 1
         WHERE user_id = $1::text::uuid",
        &[&user_id],
    )
    .await?;
    tx.execute(
        "UPDATE console_sessions SET revoked_at = COALESCE(revoked_at, $2)
         WHERE user_id = $1::text::uuid",
        &[&user_id, &now],
    )
    .await?;
    audit(&tx, "auth.two_step.reset", actor, user_id, now).await?;
    tx.commit().await?;
    Ok(true)
}

/// Starts a half-signed-in step; old expired ones are cleared on the way.
pub async fn create_second_step(
    client: &Client,
    step: &NewSecondStep<'_>,
) -> Result<(), StoreError> {
    client
        .execute(
            "DELETE FROM console_second_step WHERE expires_at < $1",
            &[&step.now],
        )
        .await?;
    client
        .execute(
            "INSERT INTO console_second_step
                 (token_sha256, browser_sha256, user_id, auth_generation, created_at, expires_at)
             VALUES ($1, $2, $3::text::uuid, $4, $5, $6)",
            &[
                &step.token_sha256,
                &step.browser_sha256,
                &step.user_id,
                &step.auth_generation,
                &step.now,
                &step.expires_at,
            ],
        )
        .await?;
    Ok(())
}

/// The live step this browser holds, if the person can still sign in.
pub async fn second_step(
    client: &Client,
    token_sha256: &[u8],
    browser_sha256: &[u8],
    now: DateTime<Utc>,
) -> Result<Option<SecondStep>, StoreError> {
    Ok(client
        .query_opt(
            "SELECT s.user_id::text, s.auth_generation FROM console_second_step s
             JOIN console_users u USING (user_id)
             WHERE s.token_sha256 = $1 AND s.browser_sha256 = $2 AND s.expires_at > $3
               AND s.consumed_at IS NULL AND u.enabled
               AND u.auth_generation = s.auth_generation",
            &[&token_sha256, &browser_sha256, &now],
        )
        .await?
        .map(|row| SecondStep {
            user_id: row.get(0),
            auth_generation: row.get(1),
        }))
}

/// Uses the step up; false when it was used already.
pub async fn consume_second_step(
    client: &Client,
    token_sha256: &[u8],
    now: DateTime<Utc>,
) -> Result<bool, StoreError> {
    let used = client
        .execute(
            "UPDATE console_second_step SET consumed_at = $2
             WHERE token_sha256 = $1 AND consumed_at IS NULL",
            &[&token_sha256, &now],
        )
        .await?;
    Ok(used == 1)
}

/// Whether the person has a confirmed app or a key.
pub(crate) async fn has_method(tx: &Transaction<'_>, user_id: &str) -> Result<bool, StoreError> {
    Ok(tx
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM console_totp
                            WHERE user_id = $1::text::uuid AND confirmed_at IS NOT NULL)
                 OR EXISTS (SELECT 1 FROM console_security_keys WHERE user_id = $1::text::uuid)",
            &[&user_id],
        )
        .await?
        .get(0))
}

/// Drops the recovery codes once no method is left.
pub(crate) async fn drop_codes_if_last(
    tx: &Transaction<'_>,
    user_id: &str,
) -> Result<(), StoreError> {
    if !has_method(tx, user_id).await? {
        tx.execute(
            "DELETE FROM console_recovery_codes WHERE user_id = $1::text::uuid",
            &[&user_id],
        )
        .await?;
    }
    Ok(())
}

pub(crate) async fn put_codes(
    tx: &Transaction<'_>,
    user_id: &str,
    codes: &[[u8; 32]],
) -> Result<(), StoreError> {
    tx.execute(
        "DELETE FROM console_recovery_codes WHERE user_id = $1::text::uuid",
        &[&user_id],
    )
    .await?;
    let codes: Vec<&[u8]> = codes.iter().map(<[u8; 32]>::as_slice).collect();
    tx.execute(
        "INSERT INTO console_recovery_codes (user_id, code_sha256)
         SELECT $1::text::uuid, unnest($2::bytea[])",
        &[&user_id, &codes],
    )
    .await?;
    Ok(())
}

pub(crate) async fn audit(
    tx: &Transaction<'_>,
    action: &str,
    actor: &str,
    user_id: &str,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO audit_log (at, actor, action, target, result, detail, actor_kind, actor_id,
             actor_display, target_kind, target_id)
         VALUES ($1, $2, $3, $4, 'success', '{}', 'user', $2, $2, 'user', $4)",
        &[&now, &actor, &action, &user_id],
    )
    .await?;
    Ok(())
}
