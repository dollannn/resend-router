//! Mail-record lookups started by `/v1/check` (and by the maintenance task). A check waits for
//! a lookup at most `dns::DNS_TIME_LIMIT`; a lookup still running then goes on in the
//! background, and its result is cached for the next check of the domain.
//!
//! - **One lookup per domain.** A check for a domain whose lookup is under way waits for that
//!   one instead of starting another (a bulk invite of 100 addresses at one domain makes one
//!   lookup), and a check that arrives after the result but before it is cached gets it too.
//! - **A cap on running lookups.** At most [`MAX_LOOKUPS_IN_FLIGHT`] run at once. A lookup that
//!   finds none free waits for one (a check waits only within its own DNS limit); at most
//!   [`MAX_LOOKUPS_PENDING`] domains are running or waiting for the products' checks, beyond
//!   that a check answers at once.
//! - **A share per client.** Every lookup belongs to the client that started it (the check's
//!   client; the maintenance task is a client of its own, [`MAINTENANCE_CLIENT`]). A client may
//!   hold at most half of the pending entries, always, so that half of the queue is there for
//!   whoever comes next; and at most half of the slots while another client is waiting for one.
//!   A client alone gets all the slots. So one client's burst of new domains cannot make every
//!   other product's new domain `domain_unknown`.
//! - **Maintenance apart.** The maintenance task's pending lookups do not count toward
//!   [`MAX_LOOKUPS_PENDING`] and have a ceiling of their own,
//!   [`MAX_MAINTENANCE_LOOKUPS_PENDING`]: products filling the queue cannot refuse it, and it
//!   takes none of their entries.
//! - **The answer first.** The result is handed to whoever waits before it is cached; the cache
//!   write is best effort and never delays or changes an answer.
//!
//! Each lookup runs in a task of its own; its slot and its entry are released when the task
//! ends, whether the lookup succeeded, failed, panicked, was abandoned, or never got a slot.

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
    sync::{Notify, watch},
    time::Instant,
};

/// At most this many lookups run at once.
pub const MAX_LOOKUPS_IN_FLIGHT: usize = 32;
/// At most this many domains have a lookup started by a product's check running, waiting for
/// a slot, or being cached. A check for another domain then answers at once with
/// `domain_unknown` (logged as `dns: busy`). The maintenance task's lookups are not counted.
pub const MAX_LOOKUPS_PENDING: usize = 256;
/// The client name of the maintenance task's lookups. Configured client names cannot contain
/// parentheses, so it is never a product's.
pub const MAINTENANCE_CLIENT: &str = "(maintenance)";
/// The maintenance task's own ceiling of pending lookups, apart from [`MAX_LOOKUPS_PENDING`]:
/// a whole refresh run's lookups, so a run is never refused even if every lookup it started
/// were still under way (it makes them one at a time).
pub const MAX_MAINTENANCE_LOOKUPS_PENDING: usize = super::refresh::REFRESH_LOOKUPS_PER_RUN;
/// A running lookup is abandoned after this long. The real resolver bounds itself sooner
/// (`dns::LOOKUP_TIME_LIMIT`); this bounds any resolver.
pub const BACKGROUND_LOOKUP_LIMIT: Duration = Duration::from_secs(10);
/// A lookup waiting for a slot gives up after this long.
pub const PERMIT_WAIT_LIMIT: Duration = Duration::from_secs(10);
/// Limit for caching a result (best effort, after the answer).
pub const CACHE_WRITE_LIMIT: Duration = Duration::from_secs(3);

pub type LookupResult = Result<MailRecords, DnsLookupError>;

/// Where a domain's lookup is.
#[derive(Debug, Clone)]
pub enum Progress {
    /// Waiting for a slot.
    Waiting,
    Running,
    Done(LookupResult),
}

/// What a caller got within its wait.
#[derive(Debug, Clone)]
pub enum Waited {
    Done(LookupResult),
    /// The lookup was still waiting for a slot; it goes on.
    StillWaiting,
    /// The lookup was still running; it goes on.
    StillRunning,
    /// Too many lookups pending, in all or for this client; none was started.
    Full,
}

struct PendingLookup {
    progress: watch::Receiver<Progress>,
    client: String,
}

type Pending = Arc<Mutex<HashMap<String, PendingLookup>>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// The running slots, shared fairly between clients.
struct Slots {
    max: usize,
    state: Mutex<SlotState>,
    changed: Notify,
}

#[derive(Default)]
struct SlotState {
    running: HashMap<String, usize>,
    waiting: HashMap<String, usize>,
}

impl SlotState {
    fn total_running(&self) -> usize {
        self.running.values().sum()
    }
}

impl Slots {
    fn new(max: usize) -> Self {
        Self {
            max,
            state: Mutex::default(),
            changed: Notify::new(),
        }
    }

    /// Half of the slots, at least one.
    fn share(&self) -> usize {
        (self.max / 2).max(1)
    }

    /// A free slot may go to `client` if it holds less than its share, or if no other client
    /// is waiting for one.
    fn may_take(&self, state: &SlotState, client: &str) -> bool {
        if state.total_running() >= self.max {
            return false;
        }
        let running = state.running.get(client).copied().unwrap_or(0);
        running < self.share()
            || state
                .waiting
                .iter()
                .all(|(other, count)| other == client || *count == 0)
    }

    /// Waits until `client` may take a slot, then takes it.
    async fn acquire(self: &Arc<Self>, client: &str) -> SlotGuard {
        let _waiting = WaitingGuard::new(Arc::clone(self), client);
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            {
                let mut state = lock(&self.state);
                if self.may_take(&state, client) {
                    *state.running.entry(client.to_string()).or_default() += 1;
                    return SlotGuard {
                        slots: Arc::clone(self),
                        client: client.to_string(),
                    };
                }
            }
            changed.await;
        }
    }
}

/// Counts a waiting lookup while it waits (also when its wait is cancelled).
struct WaitingGuard {
    slots: Arc<Slots>,
    client: String,
}

impl WaitingGuard {
    fn new(slots: Arc<Slots>, client: &str) -> Self {
        *lock(&slots.state)
            .waiting
            .entry(client.to_string())
            .or_default() += 1;
        Self {
            slots,
            client: client.to_string(),
        }
    }
}

impl Drop for WaitingGuard {
    fn drop(&mut self) {
        {
            let mut state = lock(&self.slots.state);
            if let Some(count) = state.waiting.get_mut(&self.client) {
                *count -= 1;
                if *count == 0 {
                    state.waiting.remove(&self.client);
                }
            }
        }
        // Someone else may now take a slot it could not before.
        self.slots.changed.notify_waiters();
    }
}

/// A running lookup's slot.
struct SlotGuard {
    slots: Arc<Slots>,
    client: String,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        {
            let mut state = lock(&self.slots.state);
            if let Some(count) = state.running.get_mut(&self.client) {
                *count -= 1;
                if *count == 0 {
                    state.running.remove(&self.client);
                }
            }
        }
        self.slots.changed.notify_waiters();
    }
}

pub struct Lookups {
    slots: Arc<Slots>,
    pending: Pending,
    abandon_after: Duration,
}

impl Default for Lookups {
    fn default() -> Self {
        Self::new(MAX_LOOKUPS_IN_FLIGHT, BACKGROUND_LOOKUP_LIMIT)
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
            slots: Arc::new(Slots::new(max_in_flight)),
            pending: Arc::default(),
            abandon_after,
        }
    }

    /// Lookups running now (holding a slot).
    pub fn in_flight(&self) -> usize {
        lock(&self.slots.state).total_running()
    }

    /// Lookups `client` is running now.
    pub fn in_flight_for(&self, client: &str) -> usize {
        lock(&self.slots.state)
            .running
            .get(client)
            .copied()
            .unwrap_or(0)
    }

    /// Domains with a lookup running, waiting for a slot, or being cached.
    pub fn pending(&self) -> usize {
        lock(&self.pending).len()
    }

    /// Of those, the ones `client` started.
    pub fn pending_for(&self, client: &str) -> usize {
        lock(&self.pending)
            .values()
            .filter(|lookup| lookup.client == client)
            .count()
    }

    /// Lookups whose result was handed out and is being cached now.
    pub fn caching(&self) -> usize {
        lock(&self.pending)
            .values()
            .filter(|lookup| matches!(&*lookup.progress.borrow(), Progress::Done(_)))
            .count()
    }

    /// Joins the lookup of `domain` already under way, or starts one for `client`, and waits
    /// for its result at most `wait`. A lookup still under way then goes on and caches its
    /// result. A new lookup is refused (`Full`) when the products' checks have
    /// [`MAX_LOOKUPS_PENDING`] pending, or `client` already started half of them; for the
    /// maintenance task, when it has [`MAX_MAINTENANCE_LOOKUPS_PENDING`] pending.
    pub async fn lookup(
        &self,
        client: &str,
        dns: Arc<dyn MailDns>,
        pool: PgPool,
        domain: &str,
        wait: Duration,
    ) -> Waited {
        let deadline = Instant::now() + wait;
        let mut progress = {
            let mut pending = lock(&self.pending);
            if let Some(lookup) = pending.get(domain) {
                lookup.progress.clone()
            } else {
                if refuses(&pending, client) {
                    return Waited::Full;
                }
                let (sender, progress) = watch::channel(Progress::Waiting);
                pending.insert(
                    domain.to_string(),
                    PendingLookup {
                        progress: progress.clone(),
                        client: client.to_string(),
                    },
                );
                self.spawn(sender, client, dns, pool, domain.to_string());
                progress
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
        client: &str,
        dns: Arc<dyn MailDns>,
        pool: PgPool,
        domain: String,
    ) {
        let slots = Arc::clone(&self.slots);
        let client = client.to_string();
        let entry = PendingEntry {
            pending: Arc::clone(&self.pending),
            domain: domain.clone(),
        };
        let abandon_after = self.abandon_after;
        tokio::spawn(async move {
            let _entry = entry;
            let slot = match tokio::time::timeout(PERMIT_WAIT_LIMIT, slots.acquire(&client)).await {
                Ok(slot) => slot,
                Err(_) => {
                    tracing::warn!(
                        domain,
                        client,
                        max_in_flight = slots.max,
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
            drop(slot);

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

/// Whether a new lookup for `client` would go over its ceiling. The products' checks share
/// [`MAX_LOOKUPS_PENDING`], half of it at most each; the maintenance task has its own.
fn refuses(pending: &HashMap<String, PendingLookup>, client: &str) -> bool {
    if client == MAINTENANCE_CLIENT {
        let mine = pending
            .values()
            .filter(|lookup| lookup.client == MAINTENANCE_CLIENT)
            .count();
        return mine >= MAX_MAINTENANCE_LOOKUPS_PENDING;
    }
    let (mut products, mut mine) = (0, 0);
    for lookup in pending.values() {
        if lookup.client == MAINTENANCE_CLIENT {
            continue;
        }
        products += 1;
        if lookup.client == client {
            mine += 1;
        }
    }
    products >= MAX_LOOKUPS_PENDING || mine >= MAX_LOOKUPS_PENDING / 2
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
