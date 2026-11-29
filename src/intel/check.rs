//! `/v1/check`: judge an address before a product mails it.

use super::{
    Intel,
    address::{parse_address, valid_domain_part},
    dns::{DNS_TIME_LIMIT, assess, cache_ttl},
    learning::{AddressState, DomainState, ManualAction, effective_domain_state},
    lists::lists,
    store::{self, CachedDns},
    verdict::{DnsOutcome, Evidence, Purpose, Reason, Verdict, decide, reasons},
};
use crate::error::AppResult;
use serde::Serialize;
use std::time::Duration;
use time::OffsetDateTime;

/// Longer input is `address_invalid` without further work. (Valid addresses are at most 254.)
pub const MAX_INPUT_ADDRESS_LEN: usize = 320;
/// Limit for everything after authentication, so the call answers within 3 seconds.
pub const CHECK_TIME_LIMIT: Duration = Duration::from_millis(2_700);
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
    /// `skipped`, `cache`, `lookup`, `failed`, `timeout` or `not_reached`.
    pub dns: &'static str,
    /// Set when the answer is the fail-open fallback.
    pub degraded: Option<&'static str>,
}

pub async fn check(intel: &Intel, address: &str, purpose: Purpose) -> CheckOutcome {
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

    match tokio::time::timeout(CHECK_TIME_LIMIT, evaluate(intel, &hash, &domain, purpose)).await {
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

async fn evaluate(
    intel: &Intel,
    hash: &str,
    domain: &str,
    purpose: Purpose,
) -> AppResult<CheckOutcome> {
    let stored = store::load_evidence(&intel.pool, hash, domain).await?;
    let listed = lists().is_disposable(domain);

    // Nothing DNS shows can change a `system` verdict, so `system` never looks up; a fresh
    // cached lookup is still used for the reasons.
    let (dns, dns_source) = if stored.manual == Some(ManualAction::Allow) {
        (DnsOutcome::Skipped, "skipped")
    } else {
        resolve_dns(intel, domain, stored.dns, purpose != Purpose::System).await
    };
    let throwaway = match dns {
        DnsOutcome::Known(assessment) => assessment.throwaway,
        DnsOutcome::Skipped | DnsOutcome::Unknown => None,
    };
    let mut connection = intel.pool.acquire().await?;
    let learned = store::refresh_learned_state(
        &mut connection,
        domain,
        OffsetDateTime::now_utc(),
        throwaway,
    )
    .await?;
    drop(connection);
    let (state, _) = effective_domain_state(stored.manual, listed, learned);

    let evidence = Evidence {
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
        learned_state: learned,
        dns,
    };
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

async fn resolve_dns(
    intel: &Intel,
    domain: &str,
    cached: Option<CachedDns>,
    may_look_up: bool,
) -> (DnsOutcome, &'static str) {
    let now = OffsetDateTime::now_utc();
    if let Some(cached) = cached
        && now - cached.checked_at < cache_ttl(domain, &cached.records)
    {
        if now - cached.last_read_at >= DNS_READ_TOUCH_INTERVAL
            && let Err(error) = store::touch_dns(&intel.pool, domain, now).await
        {
            tracing::warn!(%error, domain, "failed to mark cached mail records as read");
        }
        return (DnsOutcome::Known(assess(domain, &cached.records)), "cache");
    }
    if !may_look_up {
        return (DnsOutcome::Skipped, "skipped");
    }

    match tokio::time::timeout(DNS_TIME_LIMIT, intel.dns.lookup(domain)).await {
        Ok(Ok(records)) if records.is_entirely_unknown() => {
            tracing::info!(
                domain,
                "every mail record query failed; domain_unknown, not cached"
            );
            (DnsOutcome::Unknown, "failed")
        }
        Ok(Ok(records)) => {
            if let Err(error) = store::save_dns(&intel.pool, domain, now, &records).await {
                tracing::warn!(%error, domain, "failed to cache mail records");
            }
            (DnsOutcome::Known(assess(domain, &records)), "lookup")
        }
        Ok(Err(error)) => {
            tracing::info!(%error, domain, "mail record lookup failed; domain_unknown");
            (DnsOutcome::Unknown, "failed")
        }
        Err(_) => {
            tracing::info!(
                domain,
                limit_ms = DNS_TIME_LIMIT.as_millis() as u64,
                "mail record lookup timed out; domain_unknown"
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
    use super::fallback;
    use crate::intel::{
        learning::DomainState,
        verdict::{Purpose, Reason, Verdict},
    };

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
