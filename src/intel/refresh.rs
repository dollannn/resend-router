//! The periodic refresh of learned domain states (maintenance, every 5 minutes).
//!
//! The learning rule is applied again to every domain with a learned state other than `ok`, so
//! states end when their bounces leave the window. A check refuses a blocked domain without
//! looking it up, so a blocked domain whose cached lookup is no longer fresh is looked up here,
//! at most [`REFRESH_LOOKUPS_PER_RUN`] per run, least recently tried first. A try is remembered
//! (`intel_dns_refresh`) even when the lookup fails, so failing domains cannot keep the others
//! from their turn. Lookups go through the shared [`super::lookup::Lookups`] (the cap, one lookup
//! per domain, a panic contained). One failing domain does not stop the run; shutdown does.

use super::{
    Intel,
    dns::{assess, cache_ttl},
    lookup::{BACKGROUND_LOOKUP_LIMIT, MAINTENANCE_CLIENT, PERMIT_WAIT_LIMIT, Waited},
    store,
};
use crate::error::AppResult;
use std::{collections::HashMap, sync::Arc};
use time::OffsetDateTime;
use tokio::sync::watch;

/// Lookups a run makes, at most.
pub const REFRESH_LOOKUPS_PER_RUN: usize = 25;
/// Domains a run looks at, at most.
const REFRESH_DOMAINS_PER_RUN: i64 = 1000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RefreshOutcome {
    /// Domains whose learned state was refreshed.
    pub domains: usize,
    /// Blocked domains looked up again.
    pub lookups: usize,
    /// Domains whose refresh failed (logged; the run went on).
    pub failures: usize,
}

pub async fn refresh_learned_domains(
    intel: &Intel,
    now: OffsetDateTime,
    shutdown: &watch::Receiver<bool>,
) -> AppResult<RefreshOutcome> {
    let mut outcome = RefreshOutcome::default();
    let shapes = relook_blocked(intel, now, shutdown, &mut outcome).await?;

    let domains = sqlx::query_scalar::<_, String>(
        "SELECT domain FROM intel_domains WHERE learned_state <> 'ok' ORDER BY domain LIMIT $1",
    )
    .bind(REFRESH_DOMAINS_PER_RUN)
    .fetch_all(&intel.pool)
    .await?;
    for domain in &domains {
        if *shutdown.borrow() {
            break;
        }
        let refreshed = async {
            let mut connection = intel.pool.acquire().await?;
            let throwaway = match shapes.get(domain) {
                Some(shape) => *shape,
                None => store::fresh_throwaway_shape(&mut connection, domain, now).await?,
            };
            store::refresh_learned_state(&mut connection, domain, now, throwaway).await
        };
        match refreshed.await {
            Ok(_) => outcome.domains += 1,
            Err(error) => {
                outcome.failures += 1;
                tracing::warn!(%error, domain, "refreshing a learned domain state failed; going on");
            }
        }
    }
    Ok(outcome)
}

/// Looks up the blocked domains whose cached lookup is no longer fresh, least recently tried
/// first. Returns the shapes found.
async fn relook_blocked(
    intel: &Intel,
    now: OffsetDateTime,
    shutdown: &watch::Receiver<bool>,
    outcome: &mut RefreshOutcome,
) -> AppResult<HashMap<String, Option<bool>>> {
    let blocked = sqlx::query_scalar::<_, String>(
        r#"
        SELECT d.domain
        FROM intel_domains d
        LEFT JOIN intel_dns_refresh r ON r.domain = d.domain
        WHERE d.learned_state = 'blocked'
        ORDER BY r.tried_at ASC NULLS FIRST, d.domain
        LIMIT $1
        "#,
    )
    .bind(REFRESH_DOMAINS_PER_RUN)
    .fetch_all(&intel.pool)
    .await?;

    let mut shapes = HashMap::new();
    for domain in blocked {
        if *shutdown.borrow() || outcome.lookups >= REFRESH_LOOKUPS_PER_RUN {
            break;
        }
        let stale = async {
            let mut connection = intel.pool.acquire().await?;
            let cached = store::load_dns(&mut connection, &domain).await?;
            let fresh = cached.is_some_and(|cached| {
                now - cached.checked_at < cache_ttl(&domain, &cached.records)
            });
            if !fresh {
                // Remembered before the lookup, so a failure counts as a try.
                sqlx::query(
                    r#"
                    INSERT INTO intel_dns_refresh (domain, tried_at) VALUES ($1, $2)
                    ON CONFLICT (domain) DO UPDATE SET tried_at = EXCLUDED.tried_at
                    "#,
                )
                .bind(&domain)
                .bind(now)
                .execute(&mut *connection)
                .await?;
            }
            AppResult::Ok(!fresh)
        };
        match stale.await {
            Ok(false) => continue,
            Ok(true) => {}
            Err(error) => {
                outcome.failures += 1;
                tracing::warn!(%error, domain, "preparing the re-lookup of a blocked domain failed; going on");
                continue;
            }
        }

        outcome.lookups += 1;
        let waited = intel
            .lookups
            .lookup(
                MAINTENANCE_CLIENT,
                Arc::clone(&intel.dns),
                intel.pool.clone(),
                &domain,
                PERMIT_WAIT_LIMIT + BACKGROUND_LOOKUP_LIMIT,
            )
            .await;
        let shape = match waited {
            Waited::Done(Ok(records)) => assess(&domain, &records).throwaway,
            Waited::Done(Err(error)) => {
                tracing::info!(%error, domain, "mail record lookup for a blocked domain failed");
                None
            }
            Waited::StillWaiting | Waited::StillRunning | Waited::Full => None,
        };
        shapes.insert(domain, shape);
    }
    Ok(shapes)
}
