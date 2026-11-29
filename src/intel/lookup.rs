//! Mail-record lookups started by `/v1/check`. A check waits for a lookup at most
//! `dns::DNS_TIME_LIMIT`; a lookup still running then goes on in the background, and its result
//! is cached for the next check of the domain. Each lookup runs in a task of its own and holds a
//! permit for its whole life, so at most [`MAX_LOOKUPS_IN_FLIGHT`] run at once, whether a check
//! still waits for them or not, and a check that is cancelled cannot leave one uncounted.

use super::{
    dns::{DnsLookupError, MailDns, MailRecords},
    store,
};
use sqlx::PgPool;
use std::{sync::Arc, time::Duration};
use time::OffsetDateTime;
use tokio::sync::{Semaphore, oneshot};

/// At most this many lookups run at once. A check that finds none free answers at once with
/// `domain_unknown` (logged as `dns: busy`).
pub const MAX_LOOKUPS_IN_FLIGHT: usize = 32;
/// A lookup is abandoned after this long. The real resolver bounds itself much sooner
/// (`dns::LOOKUP_TIME_LIMIT`, at most `dns::MAX_MX_HOSTS_RESOLVED` MX hosts); this bounds any
/// resolver.
pub const BACKGROUND_LOOKUP_LIMIT: Duration = Duration::from_secs(10);

pub type LookupResult = Result<MailRecords, DnsLookupError>;

pub struct Lookups {
    permits: Arc<Semaphore>,
    max_in_flight: usize,
}

impl Default for Lookups {
    fn default() -> Self {
        Self::new(MAX_LOOKUPS_IN_FLIGHT)
    }
}

impl Lookups {
    pub fn new(max_in_flight: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(max_in_flight)),
            max_in_flight,
        }
    }

    /// Lookups running now.
    pub fn in_flight(&self) -> usize {
        self.max_in_flight
            .saturating_sub(self.permits.available_permits())
    }

    /// Starts a lookup of `domain` that caches its result (see [`lookup_and_cache`]) and sends
    /// it to the returned receiver. `None` when [`MAX_LOOKUPS_IN_FLIGHT`] are running.
    pub fn start(
        &self,
        dns: Arc<dyn MailDns>,
        pool: PgPool,
        domain: &str,
    ) -> Option<oneshot::Receiver<LookupResult>> {
        let permit = Arc::clone(&self.permits).try_acquire_owned().ok()?;
        let (sender, receiver) = oneshot::channel();
        let domain = domain.to_string();
        tokio::spawn(async move {
            let _permit = permit;
            let result =
                lookup_and_cache(dns.as_ref(), &pool, &domain, BACKGROUND_LOOKUP_LIMIT).await;
            // Nobody waits any more: the check answered without it.
            if let Err(result) = sender.send(result) {
                match result {
                    Ok(records) if !records.is_entirely_unknown() => tracing::info!(
                        domain,
                        "mail record lookup finished after the check answered; cached for the next check"
                    ),
                    Ok(_) => tracing::info!(
                        domain,
                        "mail record lookup finished after the check answered; nothing known, not cached"
                    ),
                    Err(error) => tracing::info!(
                        %error,
                        domain,
                        "mail record lookup failed after the check answered; not cached"
                    ),
                }
            }
        });
        Some(receiver)
    }
}

/// Looks `domain` up within `limit` and caches the result, unless nothing at all is known (a
/// lookup that failed entirely leaves no cache row).
pub async fn lookup_and_cache(
    dns: &dyn MailDns,
    pool: &PgPool,
    domain: &str,
    limit: Duration,
) -> LookupResult {
    let started_at = OffsetDateTime::now_utc();
    let records = match tokio::time::timeout(limit, dns.lookup(domain)).await {
        Ok(result) => result?,
        Err(_) => {
            return Err(DnsLookupError::Failed(format!(
                "no answer within {} s",
                limit.as_secs()
            )));
        }
    };
    if !records.is_entirely_unknown()
        && let Err(error) = store::save_dns(pool, domain, started_at, &records).await
    {
        tracing::warn!(%error, domain, "failed to cache mail records");
    }
    Ok(records)
}
