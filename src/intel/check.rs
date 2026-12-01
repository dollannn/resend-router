//! `/v1/check`: judge an address before a product mails it.

use super::{
    Intel,
    address::{parse_address, valid_domain_part},
    dns::{DNS_TIME_LIMIT, MailRecords, assess, cache_ttl},
    learning::{AddressState, DomainState, Learned, ManualAction, effective_domain_state},
    lists::lists,
    lookup::{MAX_LOOKUPS_IN_FLIGHT, MAX_LOOKUPS_PENDING, Waited},
    store::{self, CachedDns, LearningFacts, StoredEvidence},
    verdict::{DnsOutcome, Evidence, Purpose, Reason, Verdict, decide, reasons},
};
use crate::error::AppResult;
use serde::Serialize;
use std::{sync::Arc, time::Duration};
use time::OffsetDateTime;
use tokio::time::Instant;

/// Longer input is `address_invalid` without further work. (Valid addresses are at most 254.)
pub const MAX_INPUT_ADDRESS_LEN: usize = 320;
/// What the README promises: a check answers within this long. Callers should allow 1.5 s.
pub const ANSWER_TIME_PROMISE: Duration = Duration::from_millis(1_200);
/// Limit for everything after authentication; the rest of `ANSWER_TIME_PROMISE` is for HTTP,
/// authentication and the rate limit, which are all in memory.
pub const CHECK_TIME_LIMIT: Duration = Duration::from_millis(1_100);
/// Kept free after waiting for DNS, for the queries that follow.
pub const AFTER_DNS_RESERVE: Duration = Duration::from_millis(150);
/// Limit for a check's follow-up writes, which run after its answer.
pub const AFTER_ANSWER_WRITE_LIMIT: Duration = Duration::from_secs(5);
/// A cache row's `last_read_at` is refreshed at most this often (pruning works in days).
pub const DNS_READ_TOUCH_INTERVAL: time::Duration = time::Duration::days(1);

#[derive(Debug, Clone, Serialize)]
pub struct CheckResponse {
    pub verdict: Verdict,
    pub reasons: Vec<Reason>,
    pub address: AddressSummary,
    pub domain: DomainSummary,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct AddressSummary {
    pub known: bool,
    pub delivered: i64,
    pub hard_bounces: i64,
    pub complaints: i64,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_hard_bounce_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DomainSummary {
    pub name: String,
    pub state: DomainState,
    pub listed: bool,
    pub delivered: i64,
    pub hard_bounces: i64,
}

/// The answer plus what the log line needs.
#[derive(Debug, Clone)]
pub struct CheckOutcome {
    pub response: CheckResponse,
    /// `skipped` (`system`, or allowed by hand), `not_needed` (refused without DNS), `cache`,
    /// `lookup`, `failed`, `timeout` (the lookup goes on in the background), `queued` (it was
    /// still waiting for a slot; it goes on), `busy` (too many lookups pending; none started) or
    /// `not_reached`.
    pub dns: &'static str,
    /// Set when the answer is the fail-open fallback.
    pub degraded: Option<&'static str>,
}

/// Judges `address` for `purpose`. `client` is the authenticated client's name: its lookups
/// count against its share (see `intel::lookup`).
pub async fn check(intel: &Intel, client: &str, address: &str, purpose: Purpose) -> CheckOutcome {
    let deadline = Instant::now() + CHECK_TIME_LIMIT;
    if address.len() > MAX_INPUT_ADDRESS_LEN {
        return invalid(purpose, String::new(), false);
    }

    let Some(normalized) = parse_address(address) else {
        let name = valid_domain_part(address);
        let listed = !name.is_empty() && lists().is_disposable(&name);
        return invalid(purpose, name, listed);
    };

    let domain = normalized.domain().to_string();
    let hash = intel.hasher.hash(&normalized);

    match tokio::time::timeout_at(
        deadline,
        evaluate(intel, client, &hash, &domain, purpose, deadline),
    )
    .await
    {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(error)) => {
            tracing::error!(%error, domain, "intel check failed; answering from the bundled lists only");
            fallback(domain, purpose, "error")
        }
        Err(_) => {
            tracing::warn!(
                domain,
                limit_ms = CHECK_TIME_LIMIT.as_millis() as u64,
                "intel check timed out; answering from the bundled lists only"
            );
            fallback(domain, purpose, "timeout")
        }
    }
}

fn throwaway_shape(dns: DnsOutcome) -> Option<bool> {
    match dns {
        DnsOutcome::Known(assessment) => assessment.throwaway,
        DnsOutcome::Skipped | DnsOutcome::Unknown => None,
    }
}

fn learned_from(stored: &StoredEvidence, domain: &str, dns: DnsOutcome) -> Option<Learned> {
    stored
        .learning
        .map(|facts| facts.learn(domain, throwaway_shape(dns)))
}

async fn evaluate(
    intel: &Intel,
    client: &str,
    hash: &str,
    domain: &str,
    purpose: Purpose,
    deadline: Instant,
) -> AppResult<CheckOutcome> {
    let now = OffsetDateTime::now_utc();
    let stored = store::load_evidence(&intel.pool, hash, domain, now).await?;
    let listed = lists().is_disposable(domain);
    let allowed_by_hand = stored.manual == Some(ManualAction::Allow);

    // First what is known without a lookup: the tables, the lists and a fresh cached lookup.
    let cached = match &stored.dns {
        Some(cached) if !allowed_by_hand => fresh_cached(domain, cached, now),
        _ => None,
    };
    let touch_cache = cached.as_ref().is_some_and(|(_, touch)| *touch);
    let cached = cached.map(|(records, _)| records);
    let (mut dns, mut dns_source) = match &cached {
        Some(records) => (DnsOutcome::Known(assess(domain, records)), "cache"),
        None => (DnsOutcome::Skipped, "skipped"),
    };
    let mut learned = learned_from(&stored, domain, dns);
    let mut evidence = Evidence {
        address_bounced: stored
            .address
            .as_ref()
            .is_some_and(|address| address.state == AddressState::Bounced),
        address_complained: stored
            .address
            .as_ref()
            .is_some_and(|address| address.state == AddressState::Complained),
        manual: stored.manual,
        listed,
        learned_state: learned.map_or(DomainState::Ok, |learned| learned.state),
        dns,
    };

    // A lookup only when it can change the verdict. DNS only adds reasons, so a refusal stands
    // without it; nothing DNS shows changes a `system` verdict; a domain allowed by hand
    // ignores DNS.
    if cached.is_none() && !allowed_by_hand && purpose != Purpose::System {
        if decide(purpose, &reasons(&evidence)) == Verdict::Refuse {
            dns_source = "not_needed";
        } else {
            let wait = DNS_TIME_LIMIT.min(
                deadline
                    .saturating_duration_since(Instant::now())
                    .saturating_sub(AFTER_DNS_RESERVE),
            );
            (dns, dns_source) = look_up(intel, client, domain, wait).await;
            learned = learned_from(&stored, domain, dns);
            evidence.dns = dns;
            evidence.learned_state = learned.map_or(DomainState::Ok, |learned| learned.state);
        }
    }

    // Best-effort writes happen after the answer (see `write_after_answer`).
    let learned_write = match (stored.learning, learned) {
        (Some(facts), Some(learned))
            if learned
                .settled
                .is_some_and(|settled| settled != facts.stored) =>
        {
            Some((facts, learned, throwaway_shape(dns)))
        }
        _ => None,
    };
    write_after_answer(intel, domain, now, touch_cache, learned_write);
    let (state, _) = effective_domain_state(stored.manual, listed, evidence.learned_state);
    let reasons = reasons(&evidence);

    let address = stored
        .address
        .map(|address| AddressSummary {
            known: true,
            delivered: address.delivered,
            hard_bounces: address.hard_bounces,
            complaints: address.complaints,
            last_hard_bounce_at: address.last_hard_bounce_at.map(truncate_to_seconds),
        })
        .unwrap_or_default();
    let (domain_delivered, domain_hard_bounces) = stored
        .domain
        .map(|record| (record.delivered, record.hard_bounces))
        .unwrap_or((0, 0));

    Ok(CheckOutcome {
        response: CheckResponse {
            verdict: decide(purpose, &reasons),
            reasons,
            address,
            domain: DomainSummary {
                name: domain.to_string(),
                state,
                listed,
                delivered: domain_delivered,
                hard_bounces: domain_hard_bounces,
            },
        },
        dns: dns_source,
        degraded: None,
    })
}

/// The cached records if they are still fresh, and whether the row should be marked read (at
/// most once a day).
fn fresh_cached(
    domain: &str,
    cached: &CachedDns,
    now: OffsetDateTime,
) -> Option<(MailRecords, bool)> {
    if now - cached.checked_at >= cache_ttl(domain, &cached.records) {
        return None;
    }
    Some((
        cached.records.clone(),
        now - cached.last_read_at >= DNS_READ_TOUCH_INTERVAL,
    ))
}

/// The writes a check makes that its answer does not depend on: marking a cached row read,
/// and storing a learned state that changed. They run in a task of their own after the answer,
/// bounded by `AFTER_ANSWER_WRITE_LIMIT`; a failure is logged and changes no answer. (Before,
/// they were awaited first: under pool contention, or a row lock held by a forget, a computed
/// refusal became the fail-open fallback.)
///
/// At most one such task runs per domain (a second would write the same thing) and at most
/// [`MAX_FOLLOW_UP_WRITES`] across domains, so a burst of checks of one domain whose row is
/// locked cannot take the pool's connections. A write that is skipped for that is not an
/// error: the task in flight, the next check or the periodic refresh does it.
fn write_after_answer(
    intel: &Intel,
    domain: &str,
    now: OffsetDateTime,
    touch_cache: bool,
    learned_write: Option<(LearningFacts, Learned, Option<bool>)>,
) {
    if !touch_cache && learned_write.is_none() {
        return;
    }
    let Some(guard) = intel.follow_ups.try_start(domain) else {
        tracing::debug!(
            domain,
            "follow-up write skipped: one is running for this domain, or the limit is reached"
        );
        return;
    };
    let pool = intel.pool.clone();
    let domain = domain.to_string();
    tokio::spawn(async move {
        let _guard = guard;
        let writes = async {
            if touch_cache && let Err(error) = store::touch_dns(&pool, &domain, now).await {
                tracing::warn!(%error, domain, "failed to mark cached mail records as read");
            }
            if let Some((facts, learned, throwaway)) = learned_write {
                let stored = async {
                    let mut connection = pool.acquire().await?;
                    store::store_learned_state(
                        &mut connection,
                        &domain,
                        now,
                        &facts,
                        learned,
                        throwaway,
                    )
                    .await
                };
                if let Err(error) = stored.await {
                    tracing::warn!(%error, domain, "failed to store a changed learned state; the next check or the periodic refresh tries again");
                }
            }
        };
        if tokio::time::timeout(AFTER_ANSWER_WRITE_LIMIT, writes)
            .await
            .is_err()
        {
            tracing::warn!(
                domain,
                "a check's follow-up writes took too long; abandoned"
            );
        }
    });
}

/// Follow-up writes running across domains, at most.
pub const MAX_FOLLOW_UP_WRITES: usize = 2;

/// Which domains have a follow-up write running; see [`write_after_answer`].
pub struct FollowUps {
    domains: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    permits: Arc<tokio::sync::Semaphore>,
    running: Arc<std::sync::atomic::AtomicUsize>,
}

impl Default for FollowUps {
    fn default() -> Self {
        Self {
            domains: Arc::default(),
            permits: Arc::new(tokio::sync::Semaphore::new(MAX_FOLLOW_UP_WRITES)),
            running: Arc::default(),
        }
    }
}

/// Releases a follow-up write's domain and permit when its task ends, however it ends.
pub struct FollowUpGuard {
    domains: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    domain: String,
    running: Arc<std::sync::atomic::AtomicUsize>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for FollowUpGuard {
    fn drop(&mut self) {
        match self.domains.lock() {
            Ok(mut domains) => domains.remove(&self.domain),
            Err(poisoned) => poisoned.into_inner().remove(&self.domain),
        };
        self.running
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl FollowUps {
    /// A guard for a new follow-up write for `domain`, or `None` when one is running for it or
    /// [`MAX_FOLLOW_UP_WRITES`] are running.
    pub fn try_start(&self, domain: &str) -> Option<FollowUpGuard> {
        let mut domains = match self.domains.lock() {
            Ok(domains) => domains,
            Err(poisoned) => poisoned.into_inner(),
        };
        if domains.contains(domain) {
            return None;
        }
        let permit = Arc::clone(&self.permits).try_acquire_owned().ok()?;
        domains.insert(domain.to_string());
        self.running
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Some(FollowUpGuard {
            domains: Arc::clone(&self.domains),
            domain: domain.to_string(),
            running: Arc::clone(&self.running),
            _permit: permit,
        })
    }

    /// Follow-up writes running now.
    pub fn running(&self) -> usize {
        self.running.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Joins or starts the domain's lookup and waits for it at most `wait`. A lookup still under
/// way then goes on in the background and caches its result for the next check.
async fn look_up(
    intel: &Intel,
    client: &str,
    domain: &str,
    wait: Duration,
) -> (DnsOutcome, &'static str) {
    let waited = intel
        .lookups
        .lookup(
            client,
            Arc::clone(&intel.dns),
            intel.pool.clone(),
            domain,
            wait,
        )
        .await;
    match waited {
        Waited::Done(Ok(records)) if records.is_entirely_unknown() => {
            (DnsOutcome::Unknown, "failed")
        }
        Waited::Done(Ok(records)) => (DnsOutcome::Known(assess(domain, &records)), "lookup"),
        Waited::Done(Err(error)) => {
            tracing::info!(%error, domain, "mail record lookup failed; domain_unknown");
            (DnsOutcome::Unknown, "failed")
        }
        Waited::StillRunning => {
            tracing::info!(
                domain,
                waited_ms = wait.as_millis() as u64,
                "mail record lookup still running; domain_unknown now, it goes on in the background for the next check"
            );
            (DnsOutcome::Unknown, "timeout")
        }
        Waited::StillWaiting => {
            tracing::info!(
                domain,
                waited_ms = wait.as_millis() as u64,
                max_in_flight = MAX_LOOKUPS_IN_FLIGHT,
                "mail record lookup still waiting for a slot; domain_unknown now, it goes on in the background"
            );
            (DnsOutcome::Unknown, "queued")
        }
        Waited::Full => {
            tracing::warn!(
                domain,
                max_pending = MAX_LOOKUPS_PENDING,
                "too many mail record lookups pending; domain_unknown"
            );
            (DnsOutcome::Unknown, "busy")
        }
    }
}

fn invalid(purpose: Purpose, domain: String, listed: bool) -> CheckOutcome {
    let reasons = vec![Reason::AddressInvalid];
    CheckOutcome {
        response: CheckResponse {
            verdict: decide(purpose, &reasons),
            reasons,
            address: AddressSummary::default(),
            domain: unknown_domain(domain, listed),
        },
        dns: "skipped",
        degraded: None,
    }
}

/// The answer when the database or the time budget fails: everything that needs the
/// database or DNS fails open (`domain_unknown`), but the in-memory throwaway list still
/// applies, so a listed domain is refused for `signup` and `user_sent`. Manual entries cannot
/// be read here, so a listed domain that was allowed by hand is refused too.
fn fallback(domain: String, purpose: Purpose, why: &'static str) -> CheckOutcome {
    let listed = lists().is_disposable(&domain);
    let mut reasons = vec![Reason::DomainUnknown];
    if listed {
        reasons.insert(0, Reason::DomainDisposable);
    }
    CheckOutcome {
        response: CheckResponse {
            verdict: decide(purpose, &reasons),
            reasons,
            address: AddressSummary::default(),
            domain: unknown_domain(domain, listed),
        },
        dns: "not_reached",
        degraded: Some(why),
    }
}

fn unknown_domain(name: String, listed: bool) -> DomainSummary {
    let (state, _) = effective_domain_state(None, listed, DomainState::Ok);
    DomainSummary {
        name,
        state,
        listed,
        delivered: 0,
        hard_bounces: 0,
    }
}

fn truncate_to_seconds(at: OffsetDateTime) -> OffsetDateTime {
    at.replace_nanosecond(0).unwrap_or(at)
}

#[cfg(test)]
mod tests {
    use super::{AFTER_DNS_RESERVE, ANSWER_TIME_PROMISE, CHECK_TIME_LIMIT, fallback};
    use crate::intel::{
        dns::DNS_TIME_LIMIT,
        learning::DomainState,
        verdict::{Purpose, Reason, Verdict},
    };
    use std::time::Duration;

    #[test]
    fn the_check_answers_inside_the_promise() {
        assert!(ANSWER_TIME_PROMISE <= Duration::from_millis(1_200));
        // At least 100 ms of the promise for HTTP and authentication.
        assert!(
            CHECK_TIME_LIMIT + Duration::from_millis(100) <= ANSWER_TIME_PROMISE,
            "check limit {CHECK_TIME_LIMIT:?} must leave room inside {ANSWER_TIME_PROMISE:?}"
        );
        assert!(DNS_TIME_LIMIT <= Duration::from_millis(900));
        assert!(
            DNS_TIME_LIMIT + AFTER_DNS_RESERVE <= CHECK_TIME_LIMIT,
            "DNS {DNS_TIME_LIMIT:?} and what follows must fit in {CHECK_TIME_LIMIT:?}"
        );
    }

    #[test]
    fn fallback_fails_open_except_for_listed_domains() {
        let ordinary = fallback("customer.example".to_string(), Purpose::Signup, "error");
        assert_eq!(ordinary.response.verdict, Verdict::Allow);
        assert_eq!(ordinary.response.reasons, vec![Reason::DomainUnknown]);
        assert_eq!(ordinary.degraded, Some("error"));

        for purpose in [Purpose::Signup, Purpose::UserSent] {
            let listed = fallback("mailinator.com".to_string(), purpose, "timeout");
            assert_eq!(listed.response.verdict, Verdict::Refuse, "{purpose:?}");
            assert_eq!(
                listed.response.reasons,
                vec![Reason::DomainDisposable, Reason::DomainUnknown]
            );
            assert!(listed.response.domain.listed);
            assert_eq!(listed.response.domain.state, DomainState::Blocked);
        }

        let system = fallback("mailinator.com".to_string(), Purpose::System, "timeout");
        assert_eq!(system.response.verdict, Verdict::Allow);
    }
}
