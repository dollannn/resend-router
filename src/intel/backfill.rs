//! One-time backfill of facts from the `webhook_events` rows that already exist. Facts are
//! deduplicated on `svix-id`, so running it twice, or next to live recording, is harmless.

use super::{Intel, event::parse_event_with, store};
use crate::error::AppResult;
use sqlx::FromRow;
use time::OffsetDateTime;
use tokio::sync::watch;
use uuid::Uuid;

const BACKFILL_BATCH: i64 = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackfillResult {
    AlreadyDone,
    Completed {
        events_scanned: i64,
        facts_recorded: i64,
        unparsable: i64,
    },
    Interrupted,
}

#[derive(FromRow)] // no Debug: raw_body carries addresses
struct EventRow {
    id: Uuid,
    source_svix_id: String,
    received_at: OffsetDateTime,
    raw_body: Vec<u8>,
}

/// Whether the backfill has finished once, read from its marker. Works without a working
/// intelligence setup (any pool on the database; false while the table does not exist).
pub async fn finished_once(pool: &sqlx::PgPool) -> AppResult<bool> {
    let table_exists =
        sqlx::query_scalar::<_, bool>("SELECT to_regclass('intel_backfill') IS NOT NULL")
            .fetch_one(pool)
            .await?;
    if !table_exists {
        return Ok(false);
    }
    Ok(
        sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM intel_backfill WHERE id = 1)")
            .fetch_one(pool)
            .await?,
    )
}

pub async fn is_done(intel: &Intel) -> AppResult<bool> {
    Ok(
        sqlx::query_scalar::<_, i16>("SELECT id FROM intel_backfill WHERE id = 1")
            .fetch_optional(&intel.pool)
            .await?
            .is_some(),
    )
}

pub async fn backfill_once(
    intel: &Intel,
    shutdown: &watch::Receiver<bool>,
) -> AppResult<BackfillResult> {
    if is_done(intel).await? {
        return Ok(BackfillResult::AlreadyDone);
    }

    let mut cursor = (OffsetDateTime::UNIX_EPOCH, Uuid::nil());
    let mut events_scanned = 0_i64;
    let mut facts_recorded = 0_i64;
    let mut unparsable = 0_i64;

    loop {
        let rows = sqlx::query_as::<_, EventRow>(
            r#"
            SELECT id, source_svix_id, received_at, raw_body
            FROM webhook_events
            WHERE (received_at, id) > ($1, $2)
            ORDER BY received_at ASC, id ASC
            LIMIT $3
            "#,
        )
        .bind(cursor.0)
        .bind(cursor.1)
        .bind(BACKFILL_BATCH)
        .fetch_all(&intel.pool)
        .await?;

        let Some(last) = rows.last() else {
            break;
        };
        cursor = (last.received_at, last.id);

        for row in &rows {
            events_scanned += 1;
            match parse_event_with(&row.raw_body, intel.alert_email.as_ref()) {
                Ok(event) => {
                    let outcome = store::record_event(
                        &intel.pool,
                        &intel.hasher,
                        &row.source_svix_id,
                        row.received_at,
                        store::Origin::Backfill,
                        &event,
                    )
                    .await?;
                    if outcome == store::RecordOutcome::Recorded {
                        facts_recorded += 1;
                    }
                }
                Err(_) => unparsable += 1,
            }
        }

        if *shutdown.borrow() {
            return Ok(BackfillResult::Interrupted);
        }
    }

    sqlx::query(
        r#"
        INSERT INTO intel_backfill (id, completed_at, events_scanned, facts_recorded)
        VALUES (1, now(), $1, $2)
        ON CONFLICT (id) DO NOTHING
        "#,
    )
    .bind(events_scanned)
    .bind(facts_recorded)
    .execute(&intel.pool)
    .await?;

    Ok(BackfillResult::Completed {
        events_scanned,
        facts_recorded,
        unparsable,
    })
}
