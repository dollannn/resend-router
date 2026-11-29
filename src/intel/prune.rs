//! Retention for the intelligence tables. Domain rows, the daily sender numbers and alerts
//! are kept.

use crate::error::AppResult;
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};

/// Facts older than this (by event time) are deleted. Deduplication of a replayed event lasts
/// as long.
pub const FACT_RETENTION_DAYS: i64 = 35;
/// Addresses with no event for this long are deleted.
pub const ADDRESS_RETENTION_DAYS: i64 = 395;
/// DNS cache rows neither read nor refreshed for this long are deleted.
pub const DNS_CACHE_IDLE_DAYS: i64 = 30;
const PRUNE_BATCH: i64 = 1_000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PruneOutcome {
    pub facts: u64,
    pub addresses: u64,
    pub dns_rows: u64,
}

pub async fn prune(pool: &PgPool, now: OffsetDateTime) -> AppResult<PruneOutcome> {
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
    )
    .await?;

    let dns_rows =
        sqlx::query("DELETE FROM intel_domain_dns WHERE GREATEST(checked_at, last_read_at) < $1")
            .bind(now - Duration::days(DNS_CACHE_IDLE_DAYS))
            .execute(pool)
            .await?
            .rows_affected();

    Ok(PruneOutcome {
        facts,
        addresses,
        dns_rows,
    })
}

async fn delete_in_batches(pool: &PgPool, sql: &str, cutoff: OffsetDateTime) -> AppResult<u64> {
    let mut deleted = 0;
    loop {
        let batch = sqlx::query(sql)
            .bind(cutoff)
            .bind(PRUNE_BATCH)
            .execute(pool)
            .await?
            .rows_affected();
        deleted += batch;
        if batch < PRUNE_BATCH as u64 {
            return Ok(deleted);
        }
    }
}
