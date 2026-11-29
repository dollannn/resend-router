//! `/v1/check`: judge an address before a product mails it.

use super::{
    Intel,
    address::{parse_address, valid_domain_part},
    dns::{DNS_TIME_LIMIT, MailRecords, assess, cache_ttl},
    learning::{AddressState, DomainState, Learned, ManualAction, effective_domain_state},
    lists::lists,
    lookup::MAX_LOOKUPS_IN_FLIGHT,
    store::{self, CachedDns, StoredEvidence},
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
    /// `lookup`, `failed`, `timeout` (the lookup goes on in the background), `busy` (too many
    /// lookups running) or `not_reached`.
    pub dns: &'static str,
    /// Set when the answer is the fail-open fallback.
    pub degraded: Option<&'static str>,
}

pub async fn check(intel: &Intel, address: &str, purpose: Purpose) -> CheckOutcome {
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

    match tokio::time::timeout_at(deadline, evaluate(intel, &hash, &domain, purpose, deadline))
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
        Some(cached) if !allowed_by_hand => fresh_cached(intel, domain, cached, now).await,
        _ => None,
    };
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
            (dns, dns_source) = look_up(intel, domain, wait).await;
            learned = learned_from(&stored, domain, dns);
            evidence.dns = dns;
            evidence.learned_state = learned.map_or(DomainState::Ok, |learned| learned.state);
        }
    }

    if let (Some(facts), Some(learned)) = (&stored.learning, learned)
        && learned
            .settled
            .is_some_and(|settled| settled != facts.stored)
    {
        let mut connection = intel.pool.acquire().await?;
        store::store_learned_state(
            &mut connection,
            domain,
            now,
            facts,
            learned,
            throwaway_shape(dns),
        )
        .await?;
    }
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

/// The cached records if they are still fresh; marks the row read (at most once a day).
async fn fresh_cached(
    intel: &Intel,
    domain: &str,
    cached: &CachedDns,
    now: OffsetDateTime,
) -> Option<MailRecords> {
    if now - cached.checked_at >= cache_ttl(domain, &cached.records) {
        return None;
    }
    if now - cached.last_read_at >= DNS_READ_TOUCH_INTERVAL
        && let Err(error) = store::touch_dns(&intel.pool, domain, now).await
    {
        tracing::warn!(%error, domain, "failed to mark cached mail records as read");
    }
    Some(cached.records.clone())
}

/// Starts a lookup and waits for it at most `wait`. A lookup still running then goes on in the
/// background and caches its result for the next check.
async fn look_up(intel: &Intel, domain: &str, wait: Duration) -> (DnsOutcome, &'static str) {
    let Some(result) = intel
        .lookups
        .start(Arc::clone(&intel.dns), intel.pool.clone(), domain)
    else {
        tracing::warn!(
            domain,
            max_in_flight = MAX_LOOKUPS_IN_FLIGHT,
            "too many mail record lookups running; domain_unknown"
        );
        return (DnsOutcome::Unknown, "busy");
    };

    match tokio::time::timeout(wait, result).await {
        Ok(Ok(Ok(records))) if records.is_entirely_unknown() => {
            tracing::info!(
                domain,
                "every mail record query failed; domain_unknown, not cached"
            );
            (DnsOutcome::Unknown, "failed")
        }
        Ok(Ok(Ok(records))) => (DnsOutcome::Known(assess(domain, &records)), "lookup"),
        Ok(Ok(Err(error))) => {
            tracing::info!(%error, domain, "mail record lookup failed; domain_unknown");
            (DnsOutcome::Unknown, "failed")
        }
        Ok(Err(_)) => {
            tracing::warn!(
                domain,
                "mail record lookup ended without an answer; domain_unknown"
            );
            (DnsOutcome::Unknown, "failed")
        }
        Err(_) => {
            tracing::info!(
                domain,
                waited_ms = wait.as_millis() as u64,
                "mail record lookup still running; domain_unknown now, it goes on in the background for the next check"
            );
            (DnsOutcome::Unknown, "timeout")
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
