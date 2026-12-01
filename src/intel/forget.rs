//! Undoing what the router learned: an operator forgets one address, or the hard bounces and
//! suppressions of a time range (a provider that rejected our mail for a few hours). Each runs
//! in one transaction, writes one audit row (`intel_audit`) with the counts and the operator's
//! reason, and logs one line; neither ever holds an address or a digest. Run through the
//! binary's subcommands (`src/operator.rs`).
//!
//! Domain-level learning that rested on the forgotten events is **recomputed**, not cleared:
//! the learning rule reads only per-address facts (each address's last hard bounce, the
//! domain's deliveries), so once those are corrected, applying the rule again gives exactly the
//! state the remaining events justify. Clearing would also throw away what other, real bounces
//! taught.

use super::{
    address::AddressHasher,
    learning::{AddressRecord, AddressState, Learned},
    store,
};
use crate::error::{AppError, AppResult};
use sqlx::{FromRow, PgConnection, PgPool, Postgres, Transaction};
use std::{collections::BTreeMap, ops::Range};
use time::OffsetDateTime;
use uuid::Uuid;

/// Longest reason text kept.
pub const MAX_REASON_LEN: usize = 500;
/// Limits inside the transaction, so a forget never hangs behind the running service.
const LOCK_TIMEOUT_MS: u64 = 5_000;
const STATEMENT_TIMEOUT_MS: u64 = 60_000;

/// The operator's reason, checked: not blank, at most [`MAX_REASON_LEN`] characters, nothing
/// that looks like an address (`@`) or a digest (32 or more hex digits in a row), so the audit
/// row cannot end up holding one, and nothing that looks like an option (`--` and a letter): a
/// closing quote placed late, as in `--reason "ticket 123 --dry-run"`, must not make the
/// option part of the reason and the run a real one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reason(String);

/// `--` followed by an ASCII letter anywhere.
fn contains_option(text: &str) -> bool {
    text.as_bytes()
        .windows(3)
        .any(|window| window[0] == b'-' && window[1] == b'-' && window[2].is_ascii_alphabetic())
}

impl Reason {
    /// The error never quotes the text.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        if text.is_empty() {
            return Err("--reason must not be blank".to_string());
        }
        if text.chars().count() > MAX_REASON_LEN {
            return Err(format!(
                "--reason must be at most {MAX_REASON_LEN} characters"
            ));
        }
        if contains_option(text) {
            return Err(
                "--reason must not contain an option (`--` followed by a letter): check where the reason's closing quote is; nothing was run"
                    .to_string(),
            );
        }
        if text.contains('@') {
            return Err(
                "--reason must not contain an address (it contains `@`); describe the case instead"
                    .to_string(),
            );
        }
        let mut hex_run = 0;
        for character in text.chars() {
            hex_run = if character.is_ascii_hexdigit() {
                hex_run + 1
            } else {
                0
            };
            if hex_run >= 32 {
                return Err(
                    "--reason must not contain a digest (32 or more hex digits)".to_string()
                );
            }
        }
        Ok(Self(text.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What a forget changed (or, for a dry run, would change).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ForgetCounts {
    /// Facts unlinked from the address (`forget-address`) or marked forgotten
    /// (`forget-bounces`).
    pub facts: u64,
    /// Address rows deleted (`forget-address`) or corrected (`forget-bounces`).
    pub addresses: u64,
    /// Addresses that were refused (`bounced`) and no longer are.
    pub addresses_cleared: u64,
    /// Domains whose learning was recomputed.
    pub domains: u64,
    /// Of those, domains whose learned state changed.
    pub domains_changed: u64,
}

async fn begin(pool: &PgPool) -> AppResult<Transaction<'static, Postgres>> {
    let mut transaction = pool.begin().await?;
    sqlx::raw_sql(&format!(
        "SET LOCAL lock_timeout = '{LOCK_TIMEOUT_MS}ms'; SET LOCAL statement_timeout = '{STATEMENT_TIMEOUT_MS}ms'"
    ))
    .execute(&mut *transaction)
    .await?;
    Ok(transaction)
}

#[derive(Debug, FromRow)]
struct ForgottenAddress {
    domain: String,
    hard_bounces: i64,
    soft_bounces: i64,
    complaints: i64,
    last_hard_bounce_at: Option<OffsetDateTime>,
    state: String,
}

/// Forgets one address: its row goes, its facts keep no link to it (neither the digest nor the
/// Resend email id), and its bounces and
/// complaints leave its domain's counters. The domain keeps the address's deliveries: that mail
/// was once delivered at the domain is not personal once the address row is gone, and taking
/// it away could make the domain `suspect` or `blocked` for everyone else there. The domain's
/// learning is recomputed.
pub async fn forget_address(
    pool: &PgPool,
    hasher: &AddressHasher,
    address: &super::address::NormalizedAddress,
    reason: &Reason,
    now: OffsetDateTime,
) -> AppResult<ForgetCounts> {
    let hash = hasher.hash(address);
    let mut transaction = begin(pool).await?;

    let row = sqlx::query_as::<_, ForgottenAddress>(
        r#"
        DELETE FROM intel_addresses WHERE address_hash = $1
        RETURNING domain, hard_bounces, soft_bounces, complaints, last_hard_bounce_at, state
        "#,
    )
    .bind(&hash)
    .fetch_optional(&mut *transaction)
    .await?;

    // The Resend email id goes too: it joins to `webhook_events`, whose raw body holds the
    // address in clear. The svix id stays, for deduplication.
    let facts = sqlx::query(
        "UPDATE intel_facts SET recipient_hash = NULL, resend_email_id = NULL WHERE recipient_hash = $1",
    )
            .bind(&hash)
            .execute(&mut *transaction)
            .await?
            .rows_affected();

    let mut counts = ForgetCounts {
        facts,
        ..ForgetCounts::default()
    };
    if let Some(row) = row {
        counts.addresses = 1;
        counts.addresses_cleared =
            u64::from(AddressState::parse(&row.state) == AddressState::Bounced);
        sqlx::query(
            r#"
            UPDATE intel_domains
            SET addresses = GREATEST(addresses - 1, 0),
                hard_bounces = GREATEST(hard_bounces - $2, 0),
                soft_bounces = GREATEST(soft_bounces - $3, 0),
                complaints = GREATEST(complaints - $4, 0),
                last_hard_bounce_at = CASE
                    WHEN $5::timestamptz IS NOT NULL AND last_hard_bounce_at <= $5
                    THEN (SELECT max(a.last_hard_bounce_at) FROM intel_addresses a WHERE a.domain = $1)
                    ELSE last_hard_bounce_at
                END,
                updated_at = now()
            WHERE domain = $1
            "#,
        )
        .bind(&row.domain)
        .bind(row.hard_bounces)
        .bind(row.soft_bounces)
        .bind(row.complaints)
        .bind(row.last_hard_bounce_at)
        .execute(&mut *transaction)
        .await?;

        counts.domains = 1;
        counts.domains_changed =
            u64::from(relearn(&mut transaction, &row.domain, now, false).await?);
    }

    audit(
        &mut transaction,
        "forget_address",
        reason,
        None,
        &counts,
        now,
    )
    .await?;
    transaction.commit().await?;
    Ok(counts)
}

#[derive(Debug, FromRow)]
struct CandidateAddress {
    address_hash: String,
    domain: String,
    delivered: i64,
    hard_bounces: i64,
    soft_bounces: i64,
    complaints: i64,
    first_seen_at: OffsetDateTime,
    last_event_at: OffsetDateTime,
    last_delivered_at: Option<OffsetDateTime>,
    last_hard_bounce_at: Option<OffsetDateTime>,
    last_complaint_at: Option<OffsetDateTime>,
    suppressions: i64,
    last_suppressed_at: Option<OffsetDateTime>,
    state: String,
    /// Not yet forgotten hard-bounce / suppression facts of the address in the range.
    hard_bounce_facts: i64,
    suppressed_facts: i64,
    /// The latest not yet forgotten such facts outside the range.
    remaining_hard_bounce_at: Option<OffsetDateTime>,
    remaining_suppressed_at: Option<OffsetDateTime>,
}

impl CandidateAddress {
    fn record(&self) -> AddressRecord {
        AddressRecord {
            delivered: self.delivered,
            hard_bounces: self.hard_bounces,
            soft_bounces: self.soft_bounces,
            complaints: self.complaints,
            first_seen_at: self.first_seen_at,
            last_event_at: self.last_event_at,
            last_delivered_at: self.last_delivered_at,
            last_hard_bounce_at: self.last_hard_bounce_at,
            last_complaint_at: self.last_complaint_at,
            suppressions: self.suppressions,
            last_suppressed_at: self.last_suppressed_at,
            state: AddressState::parse(&self.state),
        }
    }
}

/// Forgets the hard bounces and suppressions that happened in `range` (by event time):
/// - facts with a recipient in the range are marked forgotten (the rows stay, for
///   deduplication), so running it again changes nothing;
/// - every address with such a fact, or whose last hard bounce or suppression is in the range
///   (facts are kept 35 days, addresses 395), is corrected by
///   [`AddressRecord::forget_bounces`];
/// - its domain's hard-bounce counter loses the forgotten bounces, and the domain's learning
///   is recomputed.
///
/// With `dry_run` everything is computed in the transaction and rolled back: nothing changes,
/// no audit row is written, and the counts are what would change.
pub async fn forget_bounces(
    pool: &PgPool,
    range: Range<OffsetDateTime>,
    reason: &Reason,
    dry_run: bool,
    now: OffsetDateTime,
) -> AppResult<ForgetCounts> {
    if range.start >= range.end {
        return Err(AppError::bad_request("--from must be before --to"));
    }
    let mut transaction = begin(pool).await?;

    // Addresses first, locked in a fixed order (a recorder transaction locks an address, then
    // its domain; this one all its addresses, then their domains).
    let candidates = sqlx::query_as::<_, CandidateAddress>(
        r#"
        WITH chosen AS (
            SELECT f.recipient_hash AS address_hash
            FROM intel_facts f
            WHERE f.signal IN ('hard_bounce', 'suppressed')
              AND f.recipient_hash IS NOT NULL
              AND f.occurred_at >= $1 AND f.occurred_at < $2
            UNION
            SELECT address_hash FROM intel_addresses
            WHERE (last_hard_bounce_at >= $1 AND last_hard_bounce_at < $2)
               OR (last_suppressed_at >= $1 AND last_suppressed_at < $2)
        ),
        locked AS (
            SELECT a.* FROM intel_addresses a
            WHERE a.address_hash IN (SELECT address_hash FROM chosen)
            ORDER BY a.address_hash
            FOR UPDATE
        ),
        -- One pass over the chosen addresses' facts (there is no index on recipient_hash).
        fact_stats AS (
            SELECT
                f.recipient_hash AS address_hash,
                count(*) FILTER (WHERE f.signal = 'hard_bounce' AND f.in_range) AS hard_bounce_facts,
                count(*) FILTER (WHERE f.signal = 'suppressed' AND f.in_range) AS suppressed_facts,
                max(f.occurred_at) FILTER (WHERE f.signal = 'hard_bounce' AND NOT f.in_range)
                    AS remaining_hard_bounce_at,
                max(f.occurred_at) FILTER (WHERE f.signal = 'suppressed' AND NOT f.in_range)
                    AS remaining_suppressed_at
            FROM (
                SELECT facts.recipient_hash, facts.signal, facts.occurred_at,
                       (facts.occurred_at >= $1 AND facts.occurred_at < $2) AS in_range
                FROM intel_facts facts
                LEFT JOIN intel_forgotten_facts forgotten ON forgotten.fact_id = facts.id
                WHERE forgotten.fact_id IS NULL
                  AND facts.signal IN ('hard_bounce', 'suppressed')
                  AND facts.recipient_hash IN (SELECT address_hash FROM chosen)
            ) f
            GROUP BY f.recipient_hash
        )
        SELECT
            a.address_hash, a.domain, a.delivered, a.hard_bounces, a.soft_bounces, a.complaints,
            a.first_seen_at, a.last_event_at, a.last_delivered_at, a.last_hard_bounce_at,
            a.last_complaint_at, a.suppressions, a.last_suppressed_at, a.state,
            COALESCE(s.hard_bounce_facts, 0) AS hard_bounce_facts,
            COALESCE(s.suppressed_facts, 0) AS suppressed_facts,
            s.remaining_hard_bounce_at,
            s.remaining_suppressed_at
        FROM locked a
        LEFT JOIN fact_stats s ON s.address_hash = a.address_hash
        ORDER BY a.address_hash
        "#,
    )
    .bind(range.start)
    .bind(range.end)
    .fetch_all(&mut *transaction)
    .await?;

    let mut counts = ForgetCounts::default();
    // Per domain: hard bounces forgotten, and whether its last one may have been among them.
    let mut domains: BTreeMap<String, i64> = BTreeMap::new();
    for candidate in &candidates {
        let before = candidate.record();
        let mut after = before.clone();
        after.forget_bounces(
            &range,
            candidate.hard_bounce_facts,
            candidate.suppressed_facts,
            candidate.remaining_hard_bounce_at,
            candidate.remaining_suppressed_at,
        );
        if after == before {
            continue;
        }
        counts.addresses += 1;
        if before.state == AddressState::Bounced && after.state == AddressState::Ok {
            counts.addresses_cleared += 1;
        }
        *domains.entry(candidate.domain.clone()).or_default() +=
            before.hard_bounces - after.hard_bounces;

        sqlx::query(
            r#"
            UPDATE intel_addresses
            SET hard_bounces = $2, last_hard_bounce_at = $3, suppressions = $4,
                last_suppressed_at = $5, state = $6, updated_at = now()
            WHERE address_hash = $1
            "#,
        )
        .bind(&candidate.address_hash)
        .bind(after.hard_bounces)
        .bind(after.last_hard_bounce_at)
        .bind(after.suppressions)
        .bind(after.last_suppressed_at)
        .bind(after.state.as_str())
        .execute(&mut *transaction)
        .await?;
    }

    counts.facts = sqlx::query(
        r#"
        INSERT INTO intel_forgotten_facts (fact_id, occurred_at, forgotten_at)
        SELECT f.id, f.occurred_at, $3
        FROM intel_facts f
        WHERE f.signal IN ('hard_bounce', 'suppressed')
          AND f.recipient_hash IS NOT NULL
          AND f.occurred_at >= $1 AND f.occurred_at < $2
        ON CONFLICT (fact_id) DO NOTHING
        "#,
    )
    .bind(range.start)
    .bind(range.end)
    .bind(now)
    .execute(&mut *transaction)
    .await?
    .rows_affected();

    for (domain, forgotten) in &domains {
        sqlx::query(
            r#"
            UPDATE intel_domains
            SET hard_bounces = GREATEST(hard_bounces - $2, 0),
                last_hard_bounce_at = CASE
                    WHEN last_hard_bounce_at >= $3 AND last_hard_bounce_at < $4
                    THEN (SELECT max(a.last_hard_bounce_at) FROM intel_addresses a WHERE a.domain = $1)
                    ELSE last_hard_bounce_at
                END,
                updated_at = now()
            WHERE domain = $1
            "#,
        )
        .bind(domain)
        .bind(forgotten)
        .bind(range.start)
        .bind(range.end)
        .execute(&mut *transaction)
        .await?;
        counts.domains += 1;
        if relearn(&mut transaction, domain, now, dry_run).await? {
            counts.domains_changed += 1;
        }
    }

    if dry_run {
        transaction.rollback().await?;
        return Ok(counts);
    }
    audit(
        &mut transaction,
        "forget_bounces",
        reason,
        Some(&range),
        &counts,
        now,
    )
    .await?;
    transaction.commit().await?;
    Ok(counts)
}

/// Applies the learning rule again (shape from a fresh cached lookup, if any) and, unless
/// `dry_run`, stores the result. Returns whether the learned state changes.
async fn relearn(
    connection: &mut PgConnection,
    domain: &str,
    now: OffsetDateTime,
    dry_run: bool,
) -> AppResult<bool> {
    let Some(facts) = store::load_learning_facts(&mut *connection, domain, now).await? else {
        return Ok(false);
    };
    let throwaway = store::fresh_throwaway_shape(&mut *connection, domain, now).await?;
    let learned: Learned = facts.learn(domain, throwaway);
    let changes = learned
        .settled
        .is_some_and(|settled| settled != facts.stored);
    if changes && !dry_run {
        store::store_learned_state(connection, domain, now, &facts, learned, throwaway).await?;
    }
    Ok(changes)
}

async fn audit(
    connection: &mut PgConnection,
    action: &str,
    reason: &Reason,
    range: Option<&Range<OffsetDateTime>>,
    counts: &ForgetCounts,
    now: OffsetDateTime,
) -> AppResult<()> {
    let count = |value: u64| i64::try_from(value).unwrap_or(i64::MAX);
    sqlx::query(
        r#"
        INSERT INTO intel_audit (
            id, action, reason, range_from, range_to, facts, addresses, addresses_cleared,
            domains, domains_changed, created_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(action)
    .bind(reason.as_str())
    .bind(range.map(|range| range.start))
    .bind(range.map(|range| range.end))
    .bind(count(counts.facts))
    .bind(count(counts.addresses))
    .bind(count(counts.addresses_cleared))
    .bind(count(counts.domains))
    .bind(count(counts.domains_changed))
    .bind(now)
    .execute(connection)
    .await?;
    Ok(())
}
