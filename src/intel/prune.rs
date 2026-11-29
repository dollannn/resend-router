//! Retention for the intelligence tables, as gentle as event retention (batches of 100, a
//! pause between them, a stop on shutdown). Domain rows, the daily sender numbers and alerts
//! are kept.

use crate::{error::AppResult, retention::delete_in_batches};
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use tokio::sync::watch;

/// Facts older than this (by event time) are deleted. Deduplication of a replayed event lasts
/// as long.
pub const FACT_RETENTION_DAYS: i64 = 35;
/// Addresses with no event for this long are deleted.
pub const ADDRESS_RETENTION_DAYS: i64 = 395;
/// DNS cache rows neither read nor refreshed for this long are deleted.
pub const DNS_CACHE_IDLE_DAYS: i64 = 30;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PruneOutcome {
    pub facts: u64,
    pub forget_marks: u64,
    pub addresses: u64,
    pub dns_rows: u64,
}

pub async fn prune(
    pool: &PgPool,
    now: OffsetDateTime,
    shutdown: &watch::Receiver<bool>,
) -> AppResult<PruneOutcome> {
    let facts = delete_in_batches(
        pool,
        r#"
        DELETE FROM intel_facts
        WHERE id IN (
            SELECT id FROM intel_facts
            WHERE occurred_at < $1
            ORDER BY occurred_at ASC
            LIMIT $2
        )
        "#,
        now - Duration::days(FACT_RETENTION_DAYS),
        shutdown,
    )
    .await?;

    // Forget marks go with their facts (no foreign key: none was added to `intel_facts`).
    let forget_marks = delete_in_batches(
        pool,
        r#"
        DELETE FROM intel_forgotten_facts
        WHERE fact_id IN (
            SELECT fact_id FROM intel_forgotten_facts
            WHERE occurred_at < $1
            ORDER BY occurred_at ASC
            LIMIT $2
        )
        "#,
        now - Duration::days(FACT_RETENTION_DAYS),
        shutdown,
    )
    .await?;

    // Re-lookup tries of domains no longer looked up.
    delete_in_batches(
        pool,
        r#"
        DELETE FROM intel_dns_refresh
        WHERE domain IN (
            SELECT domain FROM intel_dns_refresh WHERE tried_at < $1 LIMIT $2
        )
        "#,
        now - Duration::days(DNS_CACHE_IDLE_DAYS),
        shutdown,
    )
    .await?;

    let addresses = delete_in_batches(
        pool,
        r#"
        DELETE FROM intel_addresses
        WHERE address_hash IN (
            SELECT address_hash FROM intel_addresses
            WHERE last_event_at < $1
            ORDER BY last_event_at ASC
            LIMIT $2
            FOR UPDATE SKIP LOCKED
        )
        "#,
        now - Duration::days(ADDRESS_RETENTION_DAYS),
        shutdown,
    )
    .await?;

    let dns_rows = delete_in_batches(
        pool,
        r#"
        DELETE FROM intel_domain_dns
        WHERE domain IN (
            SELECT domain FROM intel_domain_dns
            WHERE GREATEST(checked_at, last_read_at) < $1
            LIMIT $2
        )
        "#,
        now - Duration::days(DNS_CACHE_IDLE_DAYS),
        shutdown,
    )
    .await?;

    Ok(PruneOutcome {
        facts,
        forget_marks,
        addresses,
        dns_rows,
    })
}
