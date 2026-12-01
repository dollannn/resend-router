//! Noticing a wrong `INTEL_HASH_KEY`. Every stored digest is made with the key, so a different
//! key (a mistaken change of the variable, or an operator's session with another value) makes
//! every lookup miss without an error. The first start with intelligence on stores a check
//! value made with the key (`intel_key_check`); every later start and every operator command
//! compares it. The value is a truncated HMAC of a fixed text: it shows whether two keys are
//! the same and nothing else.

use crate::error::AppResult;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use sqlx::PgPool;
use time::OffsetDateTime;

const CHECK_TEXT: &[u8] = b"resend-router/intel-key-check/v1";

/// The check value for `key`: 16 hex characters.
pub fn check_value(key: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(CHECK_TEXT);
    super::address::to_hex(&mac.finalize().into_bytes()[..8])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyCheck {
    /// No value was stored; this key's value is now.
    Recorded,
    /// The stored value is this key's.
    Matches,
    /// The stored value was made with another key.
    Mismatch,
    /// No value is stored (only [`compare`] says this; it never records one).
    Missing,
}

/// For the service's start: records the value if none is stored yet, otherwise compares.
pub async fn verify_or_record(pool: &PgPool, key: &[u8]) -> AppResult<KeyCheck> {
    let value = check_value(key);
    let inserted = sqlx::query_scalar::<_, i16>(
        r#"
        INSERT INTO intel_key_check (id, check_value, created_at) VALUES (1, $1, $2)
        ON CONFLICT (id) DO NOTHING
        RETURNING id
        "#,
    )
    .bind(&value)
    .bind(OffsetDateTime::now_utc())
    .fetch_optional(pool)
    .await?;
    if inserted.is_some() {
        return Ok(KeyCheck::Recorded);
    }
    compare(pool, key).await
}

/// For operator commands: compares, and never records (a first value from an operator's
/// session with a wrong key would switch the service's intelligence off). Reads only: without
/// the table (the schema step that adds it never ran) the value is `Missing`.
pub async fn compare(pool: &PgPool, key: &[u8]) -> AppResult<KeyCheck> {
    let table = sqlx::query_scalar::<_, bool>("SELECT to_regclass('intel_key_check') IS NOT NULL")
        .fetch_one(pool)
        .await?;
    if !table {
        return Ok(KeyCheck::Missing);
    }
    let stored =
        sqlx::query_scalar::<_, String>("SELECT check_value FROM intel_key_check WHERE id = 1")
            .fetch_optional(pool)
            .await?;
    Ok(match stored {
        None => KeyCheck::Missing,
        Some(stored) if stored == check_value(key) => KeyCheck::Matches,
        Some(_) => KeyCheck::Mismatch,
    })
}

#[cfg(test)]
mod tests {
    use super::check_value;

    #[test]
    fn the_check_value_tells_keys_apart_and_holds_no_key() {
        let key = b"made-up-intel-hash-key-0123456789abcdef";
        let value = check_value(key);
        assert_eq!(value.len(), 16);
        assert!(value.chars().all(|character| character.is_ascii_hexdigit()));
        assert_eq!(value, check_value(key));
        assert_ne!(
            value,
            check_value(b"made-up-intel-hash-key-0123456789abcdeF")
        );
        assert!(!value.contains("made-up"));
    }
}
