//! Deletes routed events (raw bodies included) a while after all their deliveries finished.
//! Their delivery jobs and attempts go with them (`ON DELETE CASCADE`).

use crate::error::AppResult;
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};

const RETENTION_BATCH: i64 = 500;

/// Deletes events whose every delivery job is `succeeded` or `failed` and completed before
/// `now - keep_for`. Returns the number of events deleted.
pub async fn delete_finished_events(
    pool: &PgPool,
    keep_for: Duration,
    now: OffsetDateTime,
) -> AppResult<u64> {
    let cutoff = now - keep_for;
    let mut deleted = 0;

    loop {
        let batch = sqlx::query(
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
        )
        .bind(cutoff)
        .bind(RETENTION_BATCH)
        .execute(pool)
        .await?
        .rows_affected();

        deleted += batch;
        if batch < RETENTION_BATCH as u64 {
            return Ok(deleted);
        }
    }
}
