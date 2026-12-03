//! Background work that is not delivery: the one-time intelligence backfill, the sending
//! health check, and event retention. Started only when one of them is configured.

use crate::{
    config::Config,
    db::Db,
    intel::{
        Intel,
        backfill::{self, BackfillResult},
        health, prune, refresh,
    },
    retention,
    web::IntelSlot,
};
use sqlx::PgPool;
use std::{sync::Arc, time::Duration};
use time::OffsetDateTime;
use tokio::{sync::watch, time::Instant};

/// How often the sending health check runs.
pub const HEALTH_CHECK_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// How often event retention and intelligence retention run.
pub const RETENTION_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// Neither retention runs before this long after startup (so a restart loop deletes nothing);
/// the first run is at the first maintenance tick after it, about five minutes in.
pub const RETENTION_START_DELAY: Duration = Duration::from_secs(3 * 60);

pub fn is_needed(config: &Config) -> bool {
    config.intel.is_some() || config.event_retention_days.is_some()
}

pub async fn run(
    db: Db,
    config: Arc<Config>,
    intel_slot: IntelSlot,
    client: reqwest::Client,
    mut shutdown: watch::Receiver<bool>,
) {
    tracing::info!(
        intel = intel_slot.get().is_some(),
        event_retention_days = config.event_retention_days,
        "maintenance task started"
    );
    // The intelligence backfill must have read the events before event retention deletes them.
    let intel_configured = config.intel.is_some();
    let mut backfilled = false;
    let mut last_retention: Option<Instant> = None;
    let mut last_intel_prune: Option<Instant> = None;
    let mut alert_mail = health::AlertMailState::default();
    let retention_from = Instant::now() + RETENTION_START_DELAY;

    loop {
        if *shutdown.borrow() {
            break;
        }

        // Intelligence may come on after start (a start step that succeeded on retry).
        if let Some((intel, _)) = intel_slot.get() {
            if !backfilled {
                backfilled = run_backfill(intel, &shutdown).await;
            }

            match health::run_alert_check(
                intel,
                &client,
                &config.router_signing_secret,
                OffsetDateTime::now_utc(),
                &shutdown,
            )
            .await
            {
                Ok(raised) => tracing::debug!(raised, "sending health check finished"),
                Err(error) => tracing::error!(%error, "sending health check failed"),
            }

            if let Err(error) = health::warn_unconfirmed_yesterday(
                intel,
                &mut alert_mail,
                OffsetDateTime::now_utc(),
            )
            .await
            {
                tracing::warn!(%error, "cannot count the previous day's unconfirmed alert emails");
            }

            // ALERT_EMAIL_TEST: one test mail per marker, from the first tick on.
            if let Err(error) = health::run_alert_test(
                intel,
                &client,
                &mut alert_mail,
                Instant::now().into_std(),
                &shutdown,
            )
            .await
            {
                tracing::warn!(%error, "alert test email could not be handled; will retry");
            }

            // Learned states end when their bounces leave the window, or when a blocked
            // domain's shape changes.
            if let Err(error) =
                refresh::refresh_learned_domains(intel, OffsetDateTime::now_utc(), &shutdown).await
            {
                tracing::error!(%error, "refreshing learned domain states failed");
            }

            if backfilled
                && Instant::now() >= retention_from
                && last_intel_prune.is_none_or(|at| at.elapsed() >= RETENTION_INTERVAL)
            {
                last_intel_prune = Some(Instant::now());
                match prune::prune(&intel.pool, OffsetDateTime::now_utc(), &shutdown).await {
                    Ok(outcome) => tracing::info!(
                        deleted_facts = outcome.facts,
                        deleted_forget_marks = outcome.forget_marks,
                        deleted_addresses = outcome.addresses,
                        deleted_dns_rows = outcome.dns_rows,
                        fact_retention_days = prune::FACT_RETENTION_DAYS,
                        address_retention_days = prune::ADDRESS_RETENTION_DAYS,
                        "email intelligence retention finished"
                    ),
                    Err(error) => tracing::error!(%error, "email intelligence retention failed"),
                }
            }
        }

        if let Some(days) = config.event_retention_days
            && Instant::now() >= retention_from
            && event_retention_allowed(db.pool(), intel_configured, backfilled).await
            && last_retention.is_none_or(|at| at.elapsed() >= RETENTION_INTERVAL)
        {
            last_retention = Some(Instant::now());
            match retention::delete_finished_events(
                db.pool(),
                time::Duration::days(i64::from(days)),
                OffsetDateTime::now_utc(),
                &shutdown,
            )
            .await
            {
                Ok(deleted) => tracing::info!(
                    deleted_events = deleted,
                    event_retention_days = days,
                    "event retention finished"
                ),
                Err(error) => tracing::error!(%error, "event retention failed"),
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(HEALTH_CHECK_INTERVAL) => {}
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }

    tracing::info!("maintenance task stopped");
}

/// Event retention runs without intelligence configured; with `INTEL_HASH_KEY` set, only once
/// the backfill has really finished once. That holds even when intelligence could not start
/// (its schema step failed): then the marker row decides, read through the routing pool.
pub async fn event_retention_allowed(
    pool: &PgPool,
    intel_configured: bool,
    backfilled_here: bool,
) -> bool {
    if !intel_configured || backfilled_here {
        return true;
    }
    match backfill::finished_once(pool).await {
        Ok(finished) => {
            if !finished {
                tracing::info!(
                    "event retention waits until the email intelligence backfill has finished once"
                );
            }
            finished
        }
        Err(error) => {
            tracing::warn!(%error, "cannot tell whether the backfill has finished; event retention waits");
            false
        }
    }
}

async fn run_backfill(intel: &Intel, shutdown: &watch::Receiver<bool>) -> bool {
    match backfill::backfill_once(intel, shutdown).await {
        Ok(BackfillResult::AlreadyDone) => true,
        Ok(BackfillResult::Completed {
            events_scanned,
            facts_recorded,
            unparsable,
        }) => {
            tracing::info!(
                events_scanned,
                facts_recorded,
                unparsable,
                "email intelligence backfill finished"
            );
            true
        }
        Ok(BackfillResult::Interrupted) => false,
        Err(error) => {
            tracing::error!(%error, "email intelligence backfill failed; will retry");
            false
        }
    }
}
