//! Security keys and passkeys (WebAuthn) as a second step (#691): several
//! per person, each named, with when it was added and last used. Only the
//! public credential is kept, as the console's WebAuthn library stores it.
//! A ceremony (a key being added or used) keeps its challenge here for two
//! minutes, one per person, and is taken when the browser answers.

use chrono::{DateTime, Utc};
use deadpool_postgres::GenericClient;
use serde_json::Value;

use crate::console_two_step::{audit, drop_codes_if_last, has_method, put_codes};
use crate::{Client, StoreError};

/// One of a person's keys.
#[derive(Clone, Debug, PartialEq)]
pub struct SecurityKey {
    /// Its id.
    pub key_id: String,
    /// The name its owner gave it.
    pub name: String,
    /// The library's credential record.
    pub credential: Value,
    /// When it was added.
    pub created_at: DateTime<Utc>,
    /// When it last passed a sign-in.
    pub last_used_at: Option<DateTime<Utc>>,
}

/// A key to add.
pub struct NewKey<'a> {
    /// Its owner.
    pub user_id: &'a str,
    /// The name its owner gave it.
    pub name: &'a str,
    /// The credential id the authenticator chose.
    pub credential_id: &'a [u8],
    /// The library's credential record.
    pub credential: &'a Value,
    /// Hashes of new recovery codes, kept when this is the first method.
    pub codes: &'a [[u8; 32]],
    /// Now.
    pub now: DateTime<Utc>,
}

/// How adding a key went.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Added {
    /// Added; the recovery codes were kept (it is the first method).
    WithCodes,
    /// Added; they had a method and codes already.
    Added,
    /// That key is registered already (to anyone).
    Duplicate,
}

/// The person's keys, oldest first.
pub async fn keys(
    client: &impl GenericClient,
    user_id: &str,
) -> Result<Vec<SecurityKey>, StoreError> {
    Ok(client
        .query(
            "SELECT key_id::text, name, credential, created_at, last_used_at
             FROM console_security_keys WHERE user_id = $1::text::uuid
             ORDER BY created_at, key_id",
            &[&user_id],
        )
        .await?
        .iter()
        .map(|row| SecurityKey {
            key_id: row.get(0),
            name: row.get(1),
            credential: row.get(2),
            created_at: row.get(3),
            last_used_at: row.get(4),
        })
        .collect())
}

/// Keeps the challenge of a key being added (`add`) or used (`sign_in`),
/// replacing any other the person had.
pub async fn put_ceremony(
    client: &Client,
    user_id: &str,
    kind: &str,
    state: &Value,
    expires_at: DateTime<Utc>,
) -> Result<(), StoreError> {
    client
        .execute(
            "INSERT INTO console_key_ceremonies (user_id, kind, state, expires_at)
             VALUES ($1::text::uuid, $2, $3, $4)
             ON CONFLICT (user_id) DO UPDATE SET kind = EXCLUDED.kind,
                 state = EXCLUDED.state, expires_at = EXCLUDED.expires_at",
            &[&user_id, &kind, state, &expires_at],
        )
        .await?;
    Ok(())
}

/// Takes the person's live challenge of `kind`; it works once.
pub async fn take_ceremony(
    client: &Client,
    user_id: &str,
    kind: &str,
    now: DateTime<Utc>,
) -> Result<Option<Value>, StoreError> {
    let row = client
        .query_opt(
            "DELETE FROM console_key_ceremonies WHERE user_id = $1::text::uuid
             RETURNING kind, state, expires_at",
            &[&user_id],
        )
        .await?;
    Ok(row
        .filter(|r| r.get::<_, &str>(0) == kind && r.get::<_, DateTime<Utc>>(2) > now)
        .map(|r| r.get(1)))
}

/// Adds a key; with the person's first method its recovery codes too.
pub async fn add_key(client: &mut Client, key: &NewKey<'_>) -> Result<Added, StoreError> {
    let tx = client.transaction().await?;
    let first = !has_method(&tx, key.user_id).await?;
    let inserted = tx
        .execute(
            "INSERT INTO console_security_keys (user_id, name, credential_id, credential, created_at)
             VALUES ($1::text::uuid, $2, $3, $4, $5)
             ON CONFLICT (credential_id) DO NOTHING",
            &[
                &key.user_id,
                &key.name,
                &key.credential_id,
                key.credential,
                &key.now,
            ],
        )
        .await?;
    if inserted == 0 {
        tx.rollback().await?;
        return Ok(Added::Duplicate);
    }
    if first {
        put_codes(&tx, key.user_id, key.codes).await?;
    }
    audit(
        &tx,
        "auth.two_step.key_added",
        key.user_id,
        key.user_id,
        key.now,
    )
    .await?;
    tx.commit().await?;
    Ok(if first {
        Added::WithCodes
    } else {
        Added::Added
    })
}

/// A key passed a sign-in: when, and its updated record (signature
/// counter) when the library changed it.
pub async fn key_used(
    client: &Client,
    user_id: &str,
    key_id: &str,
    credential: Option<&Value>,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    client
        .execute(
            "UPDATE console_security_keys SET last_used_at = $3,
                 credential = COALESCE($4, credential)
             WHERE user_id = $1::text::uuid AND key_id = $2::text::uuid",
            &[&user_id, &key_id, &now, &credential],
        )
        .await?;
    Ok(())
}

/// Removes one of your own keys; the recovery codes go too when no method
/// is left. False when it is not one of yours.
pub async fn remove_key(
    client: &mut Client,
    user_id: &str,
    key_id: &str,
    now: DateTime<Utc>,
) -> Result<bool, StoreError> {
    let tx = client.transaction().await?;
    let removed = tx
        .execute(
            "DELETE FROM console_security_keys
             WHERE user_id = $1::text::uuid AND key_id::text = $2",
            &[&user_id, &key_id],
        )
        .await?;
    if removed == 0 {
        tx.rollback().await?;
        return Ok(false);
    }
    drop_codes_if_last(&tx, user_id).await?;
    audit(&tx, "auth.two_step.key_removed", user_id, user_id, now).await?;
    tx.commit().await?;
    Ok(true)
}
