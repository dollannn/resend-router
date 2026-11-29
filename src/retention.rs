//! Deletes routed events (raw bodies included) a while after all their deliveries finished.
//! Their delivery jobs and attempts go with them (`ON DELETE CASCADE`).
//!
//! Retention is gentle: it deletes in small batches with a pause between them and stops
//! between batches when shutdown starts. Deduplication of a replayed Resend event (same
//! `svix-id`) lasts only as long as its event is kept.

use crate::error::AppResult;
use sqlx::PgPool;
use std::time::Duration as StdDuration;
use time::{Duration, OffsetDateTime};
use tokio::sync::watch;

/// Rows deleted per statement.
pub const RETENTION_BATCH: i64 = 100;
/// Pause between two full batches.
pub const RETENTION_PAUSE: StdDuration = StdDuration::from_millis(500);

/// Deletes events whose every delivery job is `succeeded` or `failed` and completed before
/// `now - keep_for`. Returns the number of events deleted.
pub async fn delete_finished_events(
    pool: &PgPool,
    keep_for: Duration,
    now: OffsetDateTime,
    shutdown: &watch::Receiver<bool>,
) -> AppResult<u64> {
    delete_in_batches(
        pool,
        r#"
        DELETE FROM webhook_events
        WHERE id IN (
            SELECT event.id
            FROM webhook_events event
            WHERE event.received_at < $1
              AND NOT EXISTS (
                  SELECT 1
                  FROM delivery_jobs job
                  WHERE job.event_id = event.id
                    AND (
                        job.status NOT IN ('succeeded', 'failed')
                        OR job.completed_at IS NULL
                        OR job.completed_at >= $1
                    )
              )
            ORDER BY event.received_at ASC
            LIMIT $2
            FOR UPDATE SKIP LOCKED
        )
        "#,
        now - keep_for,
        shutdown,
    )
    .await
}

/// Runs `sql` (with `$1` = cutoff, `$2` = batch size) until a batch deletes fewer rows than the
/// batch size, pausing between batches and stopping early when shutdown starts.
pub async fn delete_in_batches(
    pool: &PgPool,
    sql: &str,
    cutoff: OffsetDateTime,
    shutdown: &watch::Receiver<bool>,
) -> AppResult<u64> {
    let mut deleted = 0;
    loop {
        let batch = sqlx::query(sql)
            .bind(cutoff)
            .bind(RETENTION_BATCH)
            .execute(pool)
            .await?
            .rows_affected();
        deleted += batch;
        if batch < RETENTION_BATCH as u64 || *shutdown.borrow() {
            return Ok(deleted);
        }

        let mut shutdown = shutdown.clone();
        tokio::select! {
            _ = tokio::time::sleep(RETENTION_PAUSE) => {}
            _ = shutdown.changed() => return Ok(deleted),
        }
    }
}
