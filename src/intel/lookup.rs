//! Mail-record lookups started by `/v1/check` (and by the maintenance task). A check waits for
//! a lookup at most `dns::DNS_TIME_LIMIT`; a lookup still running then goes on in the
//! background, and its result is cached for the next check of the domain.
//!
//! - **One lookup per domain.** A check for a domain whose lookup is under way waits for that
//!   one instead of starting another (a bulk invite of 100 addresses at one domain makes one
//!   lookup), and a check that arrives after the result but before it is cached gets it too.
//! - **A cap on running lookups.** At most [`MAX_LOOKUPS_IN_FLIGHT`] run at once. A lookup that
//!   finds none free waits for one (a check waits only within its own DNS limit); at most
//!   [`MAX_LOOKUPS_PENDING`] domains are running or waiting, beyond that a check answers at once.
//! - **The answer first.** The result is handed to whoever waits before it is cached; the cache
//!   write is best effort and never delays or changes an answer.
//!
//! Each lookup runs in a task of its own; its permit and its entry are released when the task
//! ends, whether the lookup succeeded, failed, panicked or was abandoned.

use super::{
    dns::{DnsLookupError, MailDns, MailRecords},
    store,
};
use sqlx::PgPool;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use time::OffsetDateTime;
use tokio::{
    sync::{Semaphore, watch},
    time::Instant,
};

/// At most this many lookups run at once.
pub const MAX_LOOKUPS_IN_FLIGHT: usize = 32;
/// At most this many domains have a lookup running or waiting for a permit. A check for
/// another domain then answers at once with `domain_unknown` (logged as `dns: busy`).
pub const MAX_LOOKUPS_PENDING: usize = 256;
/// A running lookup is abandoned after this long. The real resolver bounds itself sooner
/// (`dns::LOOKUP_TIME_LIMIT`); this bounds any resolver.
pub const BACKGROUND_LOOKUP_LIMIT: Duration = Duration::from_secs(10);
/// A lookup waiting for a permit gives up after this long.
pub const PERMIT_WAIT_LIMIT: Duration = Duration::from_secs(10);
/// Limit for caching a result (best effort, after the answer).
pub const CACHE_WRITE_LIMIT: Duration = Duration::from_secs(3);

pub type LookupResult = Result<MailRecords, DnsLookupError>;

/// Where a domain's lookup is.
#[derive(Debug, Clone)]
pub enum Progress {
    /// Waiting for a permit.
    Waiting,
    Running,
    Done(LookupResult),
}

/// What a caller got within its wait.
#[derive(Debug, Clone)]
pub enum Waited {
    Done(LookupResult),
    /// The lookup was still waiting for a permit; it goes on.
    StillWaiting,
    /// The lookup was still running; it goes on.
    StillRunning,
    /// Too many lookups pending; none was started.
    Full,
}

type Pending = Arc<Mutex<HashMap<String, watch::Receiver<Progress>>>>;

pub struct Lookups {
    permits: Arc<Semaphore>,
    max_in_flight: usize,
    pending: Pending,
    abandon_after: Duration,
}

impl Default for Lookups {
    fn default() -> Self {
        Self::new(MAX_LOOKUPS_IN_FLIGHT, BACKGROUND_LOOKUP_LIMIT)
    }
}

fn lock(pending: &Pending) -> MutexGuard<'_, HashMap<String, watch::Receiver<Progress>>> {
    match pending.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Removes a domain's entry when its task ends, however it ends.
struct PendingEntry {
    pending: Pending,
    domain: String,
}

impl Drop for PendingEntry {
    fn drop(&mut self) {
        lock(&self.pending).remove(&self.domain);
    }
}

impl Lookups {
    pub fn new(max_in_flight: usize, abandon_after: Duration) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(max_in_flight)),
            max_in_flight,
            pending: Arc::default(),
            abandon_after,
        }
    }

    /// Lookups running now (holding a permit).
    pub fn in_flight(&self) -> usize {
        self.max_in_flight
            .saturating_sub(self.permits.available_permits())
    }

    /// Domains with a lookup running, waiting for a permit, or being cached.
    pub fn pending(&self) -> usize {
        lock(&self.pending).len()
    }

    /// Lookups whose result was handed out and is being cached now.
    pub fn caching(&self) -> usize {
        lock(&self.pending)
            .values()
            .filter(|progress| matches!(&*progress.borrow(), Progress::Done(_)))
            .count()
    }

    /// Joins the lookup of `domain` already under way, or starts one, and waits for its result
    /// at most `wait`. A lookup still under way then goes on and caches its result.
    pub async fn lookup(
        &self,
        dns: Arc<dyn MailDns>,
        pool: PgPool,
        domain: &str,
        wait: Duration,
    ) -> Waited {
        let deadline = Instant::now() + wait;
        let mut progress = {
            let mut pending = lock(&self.pending);
            match pending.get(domain) {
                Some(progress) => progress.clone(),
                None if pending.len() >= MAX_LOOKUPS_PENDING => return Waited::Full,
                None => {
                    let (sender, progress) = watch::channel(Progress::Waiting);
                    pending.insert(domain.to_string(), progress.clone());
                    self.spawn(sender, dns, pool, domain.to_string());
                    progress
                }
            }
        };

        let finished = tokio::time::timeout_at(deadline, async {
            progress
                .wait_for(|progress| matches!(progress, Progress::Done(_)))
                .await
                .map(|done| match &*done {
                    Progress::Done(result) => result.clone(),
                    Progress::Waiting | Progress::Running => {
                        unreachable!("wait_for returns a Done value")
                    }
                })
        })
        .await;
        match finished {
            Ok(Ok(result)) => Waited::Done(result),
            // The task ended without a result (it panicked).
            Ok(Err(_)) => Waited::Done(Err(DnsLookupError::Failed(
                "the lookup ended without an answer".to_string(),
            ))),
            Err(_) => match &*progress.borrow() {
                Progress::Waiting => Waited::StillWaiting,
                Progress::Running => Waited::StillRunning,
                Progress::Done(result) => Waited::Done(result.clone()),
            },
        }
    }

    fn spawn(
        &self,
        sender: watch::Sender<Progress>,
        dns: Arc<dyn MailDns>,
        pool: PgPool,
        domain: String,
    ) {
        let permits = Arc::clone(&self.permits);
        let entry = PendingEntry {
            pending: Arc::clone(&self.pending),
            domain: domain.clone(),
        };
        let abandon_after = self.abandon_after;
        tokio::spawn(async move {
            let _entry = entry;
            let permit =
                match tokio::time::timeout(PERMIT_WAIT_LIMIT, permits.acquire_owned()).await {
                    Ok(Ok(permit)) => permit,
                    _ => {
                        tracing::warn!(
                            domain,
                            max_in_flight = MAX_LOOKUPS_IN_FLIGHT,
                            "no mail record lookup slot came free; not looked up"
                        );
                        sender.send_replace(Progress::Done(Err(DnsLookupError::Failed(
                            "no lookup slot came free".to_string(),
                        ))));
                        return;
                    }
                };
            sender.send_replace(Progress::Running);
            let started_at = OffsetDateTime::now_utc();
            let result = look_up(dns.as_ref(), &domain, abandon_after).await;
            drop(permit);

            // The answer first; nobody waits for the cache.
            let waiting = sender.receiver_count() > 1;
            sender.send_replace(Progress::Done(result.clone()));
            match &result {
                Ok(records) if !records.is_entirely_unknown() => {
                    cache(&pool, &domain, started_at, records).await;
                    if !waiting {
                        tracing::info!(
                            domain,
                            "mail record lookup finished after the check answered; cached for the next check"
                        );
                    }
                }
                Ok(_) => tracing::info!(
                    domain,
                    "every mail record query failed; domain_unknown, not cached"
                ),
                Err(error) => {
                    tracing::info!(%error, domain, "mail record lookup failed; not cached")
                }
            }
        });
    }
}

/// Runs a lookup within `limit`.
async fn look_up(dns: &dyn MailDns, domain: &str, limit: Duration) -> LookupResult {
    match tokio::time::timeout(limit, dns.lookup(domain)).await {
        Ok(result) => result,
        Err(_) => Err(DnsLookupError::Failed(format!(
            "no answer within {} s",
            limit.as_secs()
        ))),
    }
}

/// Caches `records`, bounded; a failure is logged and changes nothing else.
async fn cache(pool: &PgPool, domain: &str, checked_at: OffsetDateTime, records: &MailRecords) {
    match tokio::time::timeout(
        CACHE_WRITE_LIMIT,
        store::save_dns(pool, domain, checked_at, records),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::warn!(%error, domain, "failed to cache mail records"),
        Err(_) => tracing::warn!(domain, "caching mail records took too long; not cached"),
    }
}
