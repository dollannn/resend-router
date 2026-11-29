//! Intelligence tables. Every write for one event (the fact row, the address, the domain and
//! the sender's day) happens in one transaction, and only when the fact row is new, so a
//! redelivered webhook (same `svix-id`, within the facts' retention) changes nothing.

use super::{
    address::{AddressHasher, parse_recipient},
    dns::{MAX_MX_HOSTS_STORED, MAX_SPF_STORED, MailDns, MailRecords, assess, cache_ttl},
    event::{IntelEvent, Signal, warn_unknown_bounce_type},
    learning::{
        AddressRecord, AddressState, DomainRecord, DomainState, LEARNING_WINDOW_DAYS, Learned,
        LearningInput, ManualAction, learn,
    },
    lists::lists,
    lookup::{BACKGROUND_LOOKUP_LIMIT, lookup_and_cache},
};
use crate::error::AppResult;
use sqlx::{FromRow, PgConnection, PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Webhook,
    Backfill,
}

impl Origin {
    fn as_str(self) -> &'static str {
        match self {
            Origin::Webhook => "webhook",
            Origin::Backfill => "backfill",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordOutcome {
    Recorded,
    /// The same `svix-id` was recorded before.
    Duplicate,
    /// Opens, clicks, inbound mail and the like leave no fact.
    NoSignal,
}

/// Longest stored values of the free-text fields Resend sends.
const MAX_EVENT_TYPE_LEN: usize = 64;
const MAX_BOUNCE_FIELD_LEN: usize = 64;
const MAX_EMAIL_ID_LEN: usize = 128;

fn cap(value: Option<&str>, max: usize) -> Option<String> {
    value.map(|value| value.chars().take(max).collect())
}

/// Records one event: one fact row, and in the same transaction the sender's day and, when
/// the event has exactly one recipient, that address and its domain. With several recipients
/// Resend does not say which one bounced or complained, so nothing is learned about any of
/// them. Nothing is written for an event without a signal or a `svix-id` seen before.
pub async fn record_event(
    pool: &PgPool,
    hasher: &AddressHasher,
    svix_id: &str,
    received_at: OffsetDateTime,
    origin: Origin,
    event: &IntelEvent,
) -> AppResult<RecordOutcome> {
    let Some(signal) = event.signal() else {
        return Ok(RecordOutcome::NoSignal);
    };
    if event.has_unknown_bounce_type() {
        warn_unknown_bounce_type(event);
    }
    let at = event.event_at.unwrap_or(received_at);

    let (recipient_domain, recipient_hash) = match event.recipients.as_slice() {
        [raw] => match parse_recipient(raw) {
            Some(address) => (
                Some(address.domain().to_string()),
                Some(hasher.hash(&address)),
            ),
            None => (None, None),
        },
        _ => (None, None),
    };

    let mut transaction = pool.begin().await?;
    let inserted = sqlx::query_scalar::<_, Uuid>(
        r#"
        INSERT INTO intel_facts (
            id,
            source_svix_id,
            event_type,
            signal,
            sender_domain,
            recipient_count,
            recipient_domain,
            recipient_hash,
            resend_email_id,
            bounce_type,
            bounce_subtype,
            event_at,
            received_at,
            origin
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
        ON CONFLICT (source_svix_id) DO NOTHING
        RETURNING id
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(svix_id)
    .bind(cap(event.event_type.as_deref(), MAX_EVENT_TYPE_LEN))
    .bind(signal.as_str())
    .bind(event.sender_domain.as_deref())
    .bind(i32::try_from(event.recipients.len()).unwrap_or(i32::MAX))
    .bind(recipient_domain.as_deref())
    .bind(recipient_hash.as_deref())
    .bind(cap(event.email_id.as_deref(), MAX_EMAIL_ID_LEN))
    .bind(cap(event.bounce_type.as_deref(), MAX_BOUNCE_FIELD_LEN))
    .bind(cap(event.bounce_subtype.as_deref(), MAX_BOUNCE_FIELD_LEN))
    .bind(event.event_at)
    .bind(received_at)
    .bind(origin.as_str())
    .fetch_optional(&mut *transaction)
    .await?;

    if inserted.is_none() {
        transaction.rollback().await?;
        return Ok(RecordOutcome::Duplicate);
    }

    if let (Some(hash), Some(domain)) = (&recipient_hash, &recipient_domain) {
        let new_address = update_address(&mut transaction, hash, domain, signal, at).await?;
        let (delivered, stored) =
            update_domain(&mut transaction, domain, signal, at, new_address).await?;
        // Only a hard bounce, or a delivery to a domain with a learned state, can change the
        // learned state; other events skip the learning queries. No DNS lookup here: the shape
        // comes from the cache, if it is fresh.
        let may_change = signal == Signal::HardBounce
            || (signal == Signal::Delivered && stored != DomainState::Ok);
        if may_change {
            let now = OffsetDateTime::now_utc();
            let throwaway = fresh_throwaway_shape(&mut transaction, domain, now).await?;
            settle_learned_state(&mut transaction, domain, now, throwaway, delivered, stored)
                .await?;
        }
    }

    if let Some(sender_domain) = &event.sender_domain {
        update_sender_day(&mut transaction, sender_domain, signal, at).await?;
    }

    transaction.commit().await?;
    Ok(RecordOutcome::Recorded)
}

#[derive(Debug, FromRow)]
struct AddressRow {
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
}

#[derive(Debug, FromRow)]
struct UpsertedAddress {
    #[sqlx(flatten)]
    row: AddressRow,
    inserted: bool,
}

impl From<AddressRow> for AddressRecord {
    fn from(row: AddressRow) -> Self {
        AddressRecord {
            delivered: row.delivered,
            hard_bounces: row.hard_bounces,
            soft_bounces: row.soft_bounces,
            complaints: row.complaints,
            first_seen_at: row.first_seen_at,
            last_event_at: row.last_event_at,
            last_delivered_at: row.last_delivered_at,
            last_hard_bounce_at: row.last_hard_bounce_at,
            last_complaint_at: row.last_complaint_at,
            suppressions: row.suppressions,
            last_suppressed_at: row.last_suppressed_at,
            state: AddressState::parse(&row.state),
        }
    }
}

const ADDRESS_COLUMNS: &str = "delivered, hard_bounces, soft_bounces, complaints, first_seen_at, \
     last_event_at, last_delivered_at, last_hard_bounce_at, last_complaint_at, suppressions, \
     last_suppressed_at, state";

/// Returns whether the address row was created.
async fn update_address(
    transaction: &mut Transaction<'_, Postgres>,
    hash: &str,
    domain: &str,
    signal: Signal,
    at: OffsetDateTime,
) -> AppResult<bool> {
    // One round trip: insert the row if it is new, lock it either way (the no-op DO UPDATE),
    // and return its current values; xmax = 0 only for a row this statement inserted.
    let upserted = sqlx::query_as::<_, UpsertedAddress>(&format!(
        r#"
        INSERT INTO intel_addresses (address_hash, domain, first_seen_at, last_event_at, updated_at)
        VALUES ($1, $2, $3, $3, now())
        ON CONFLICT (address_hash) DO UPDATE SET address_hash = EXCLUDED.address_hash
        RETURNING {ADDRESS_COLUMNS}, (xmax = 0) AS inserted
        "#
    ))
    .bind(hash)
    .bind(domain)
    .bind(at)
    .fetch_one(&mut **transaction)
    .await?;
    let created = upserted.inserted;

    let mut record = AddressRecord::from(upserted.row);
    record.apply(signal, at);

    sqlx::query(
        r#"
        UPDATE intel_addresses
        SET
            delivered = $2,
            hard_bounces = $3,
            soft_bounces = $4,
            complaints = $5,
            first_seen_at = $6,
            last_event_at = $7,
            last_delivered_at = $8,
            last_hard_bounce_at = $9,
            last_complaint_at = $10,
            suppressions = $11,
            last_suppressed_at = $12,
            state = $13,
            updated_at = now()
        WHERE address_hash = $1
        "#,
    )
    .bind(hash)
    .bind(record.delivered)
    .bind(record.hard_bounces)
    .bind(record.soft_bounces)
    .bind(record.complaints)
    .bind(record.first_seen_at)
    .bind(record.last_event_at)
    .bind(record.last_delivered_at)
    .bind(record.last_hard_bounce_at)
    .bind(record.last_complaint_at)
    .bind(record.suppressions)
    .bind(record.last_suppressed_at)
    .bind(record.state.as_str())
    .execute(&mut **transaction)
    .await?;

    Ok(created)
}

#[derive(Debug, FromRow)]
struct DomainRow {
    addresses: i64,
    delivered: i64,
    hard_bounces: i64,
    soft_bounces: i64,
    complaints: i64,
    first_seen_at: OffsetDateTime,
    last_event_at: OffsetDateTime,
    last_hard_bounce_at: Option<OffsetDateTime>,
}

impl From<DomainRow> for DomainRecord {
    fn from(row: DomainRow) -> Self {
        DomainRecord {
            addresses: row.addresses,
            delivered: row.delivered,
            hard_bounces: row.hard_bounces,
            soft_bounces: row.soft_bounces,
            complaints: row.complaints,
            first_seen_at: row.first_seen_at,
            last_event_at: row.last_event_at,
            last_hard_bounce_at: row.last_hard_bounce_at,
        }
    }
}

const DOMAIN_COLUMNS: &str = "addresses, delivered, hard_bounces, soft_bounces, complaints, \
     first_seen_at, last_event_at, last_hard_bounce_at";

/// Adds the event to the domain's counters in one statement. Returns the domain's deliveries
/// and stored learned state afterwards.
async fn update_domain(
    transaction: &mut Transaction<'_, Postgres>,
    domain: &str,
    signal: Signal,
    at: OffsetDateTime,
    new_address: bool,
) -> AppResult<(i64, DomainState)> {
    let mut delta = DomainRecord::new(at);
    delta.apply(signal, at, new_address);

    let (delivered, learned_state) = sqlx::query_as::<_, (i64, String)>(
        r#"
        INSERT INTO intel_domains (
            domain, addresses, delivered, hard_bounces, soft_bounces, complaints,
            first_seen_at, last_event_at, last_hard_bounce_at, updated_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now())
        ON CONFLICT (domain) DO UPDATE SET
            addresses = intel_domains.addresses + EXCLUDED.addresses,
            delivered = intel_domains.delivered + EXCLUDED.delivered,
            hard_bounces = intel_domains.hard_bounces + EXCLUDED.hard_bounces,
            soft_bounces = intel_domains.soft_bounces + EXCLUDED.soft_bounces,
            complaints = intel_domains.complaints + EXCLUDED.complaints,
            first_seen_at = LEAST(intel_domains.first_seen_at, EXCLUDED.first_seen_at),
            last_event_at = GREATEST(intel_domains.last_event_at, EXCLUDED.last_event_at),
            last_hard_bounce_at = GREATEST(intel_domains.last_hard_bounce_at, EXCLUDED.last_hard_bounce_at),
            updated_at = now()
        RETURNING delivered, learned_state
        "#,
    )
    .bind(domain)
    .bind(delta.addresses)
    .bind(delta.delivered)
    .bind(delta.hard_bounces)
    .bind(delta.soft_bounces)
    .bind(delta.complaints)
    .bind(delta.first_seen_at)
    .bind(delta.last_event_at)
    .bind(delta.last_hard_bounce_at)
    .fetch_one(&mut **transaction)
    .await?;

    Ok((delivered, DomainState::parse(&learned_state)))
}

/// What the learning rule reads about a domain, apart from its mail-record shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LearningFacts {
    pub delivered: i64,
    /// The state last settled.
    pub stored: DomainState,
    /// Distinct addresses of the domain whose last hard bounce is within the learning window.
    pub recent_hard_bounced_addresses: i64,
}

impl LearningFacts {
    pub fn learn(&self, domain: &str, throwaway: Option<bool>) -> Learned {
        learn(LearningInput {
            recent_hard_bounced_addresses: self.recent_hard_bounced_addresses,
            delivered_ever: self.delivered > 0,
            provider: lists().is_provider(domain),
            throwaway,
            stored: self.stored,
        })
    }
}

/// The learning rule's inputs for `domain`, in one query; `None` for a domain never seen.
pub async fn load_learning_facts(
    connection: &mut PgConnection,
    domain: &str,
    now: OffsetDateTime,
) -> AppResult<Option<LearningFacts>> {
    let row = sqlx::query_as::<_, (i64, String, i64)>(
        r#"
        SELECT
            d.delivered,
            d.learned_state,
            (
                SELECT count(*) FROM intel_addresses a
                WHERE a.domain = d.domain AND a.last_hard_bounce_at > $2
            )
        FROM intel_domains d
        WHERE d.domain = $1
        "#,
    )
    .bind(domain)
    .bind(now - time::Duration::days(LEARNING_WINDOW_DAYS))
    .fetch_optional(&mut *connection)
    .await?;

    Ok(row.map(|(delivered, stored, recent)| LearningFacts {
        delivered,
        stored: DomainState::parse(&stored),
        recent_hard_bounced_addresses: recent,
    }))
}

/// Whether a fresh cached lookup shows the throwaway shape; `None` without a fresh lookup.
pub async fn fresh_throwaway_shape(
    connection: &mut PgConnection,
    domain: &str,
    now: OffsetDateTime,
) -> AppResult<Option<bool>> {
    let cached = load_dns(&mut *connection, domain).await?;
    Ok(cached
        .filter(|cached| now - cached.checked_at < cache_ttl(domain, &cached.records))
        .and_then(|cached| assess(domain, &cached.records).throwaway))
}

/// Applies the learning rule to `domain` and stores the settled state when it changed.
/// Returns the state the verdict uses (`ok` for a domain never seen).
pub async fn refresh_learned_state(
    connection: &mut PgConnection,
    domain: &str,
    now: OffsetDateTime,
    throwaway: Option<bool>,
) -> AppResult<DomainState> {
    let Some(facts) = load_learning_facts(&mut *connection, domain, now).await? else {
        return Ok(DomainState::Ok);
    };
    let learned = facts.learn(domain, throwaway);
    store_learned_state(connection, domain, now, &facts, learned, throwaway).await?;
    Ok(learned.state)
}

/// [`refresh_learned_state`] with the domain's deliveries and stored state already known.
async fn settle_learned_state(
    connection: &mut PgConnection,
    domain: &str,
    now: OffsetDateTime,
    throwaway: Option<bool>,
    delivered: i64,
    stored: DomainState,
) -> AppResult<DomainState> {
    let recent = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM intel_addresses WHERE domain = $1 AND last_hard_bounce_at > $2",
    )
    .bind(domain)
    .bind(now - time::Duration::days(LEARNING_WINDOW_DAYS))
    .fetch_one(&mut *connection)
    .await?;
    let facts = LearningFacts {
        delivered,
        stored,
        recent_hard_bounced_addresses: recent,
    };
    let learned = facts.learn(domain, throwaway);
    store_learned_state(connection, domain, now, &facts, learned, throwaway).await?;
    Ok(learned.state)
}

/// Writes `learned.settled` if it differs from the state the facts were read with
/// (compare-and-set, so a concurrent change wins), and logs the change.
pub async fn store_learned_state(
    connection: &mut PgConnection,
    domain: &str,
    now: OffsetDateTime,
    facts: &LearningFacts,
    learned: Learned,
    throwaway: Option<bool>,
) -> AppResult<()> {
    let Some(settled) = learned.settled.filter(|settled| *settled != facts.stored) else {
        return Ok(());
    };

    let changed = sqlx::query(
        r#"
        UPDATE intel_domains
        SET learned_state = $2, learned_changed_at = $3, updated_at = now()
        WHERE domain = $1 AND learned_state = $4
        "#,
    )
    .bind(domain)
    .bind(settled.as_str())
    .bind(now)
    .bind(facts.stored.as_str())
    .execute(&mut *connection)
    .await?
    .rows_affected();

    if changed > 0 {
        tracing::warn!(
            domain,
            from = facts.stored.as_str(),
            to = settled.as_str(),
            recent_hard_bounced_addresses = facts.recent_hard_bounced_addresses,
            delivered = facts.delivered,
            throwaway_shape = ?throwaway,
            window_days = LEARNING_WINDOW_DAYS,
            "learned domain state changed"
        );
    }
    Ok(())
}

/// Lookups [`refresh_learned_domains`] makes per run, at most.
pub const REFRESH_LOOKUPS_PER_RUN: usize = 25;

/// Re-applies the learning rule to every domain with a learned state other than `ok`, so
/// states end when their bounces leave the window. A check refuses a blocked domain without
/// looking it up, so a blocked domain whose cached lookup is no longer fresh is looked up here
/// (one at a time, at most [`REFRESH_LOOKUPS_PER_RUN`] per run): a changed shape still moves
/// it. Returns how many domains were looked at.
pub async fn refresh_learned_domains(
    pool: &PgPool,
    dns: &dyn MailDns,
    now: OffsetDateTime,
) -> AppResult<usize> {
    let domains = sqlx::query_as::<_, (String, String)>(
        "SELECT domain, learned_state FROM intel_domains WHERE learned_state <> 'ok' ORDER BY domain LIMIT 1000",
    )
    .fetch_all(pool)
    .await?;

    let mut lookups = 0;
    for (domain, state) in &domains {
        let mut connection = pool.acquire().await?;
        let mut throwaway = fresh_throwaway_shape(&mut connection, domain, now).await?;
        if throwaway.is_none()
            && DomainState::parse(state) == DomainState::Blocked
            && lookups < REFRESH_LOOKUPS_PER_RUN
        {
            drop(connection);
            lookups += 1;
            throwaway = match lookup_and_cache(dns, pool, domain, BACKGROUND_LOOKUP_LIMIT).await {
                Ok(records) => assess(domain, &records).throwaway,
                Err(error) => {
                    tracing::info!(%error, domain, "mail record lookup for a blocked domain failed");
                    None
                }
            };
            connection = pool.acquire().await?;
        }
        refresh_learned_state(&mut connection, domain, now, throwaway).await?;
    }
    Ok(domains.len())
}

async fn update_sender_day(
    transaction: &mut Transaction<'_, Postgres>,
    sender_domain: &str,
    signal: Signal,
    at: OffsetDateTime,
) -> AppResult<()> {
    let mut counts = [0_i64; 5];
    match signal {
        Signal::Sent => counts[0] = 1,
        Signal::Delivered => counts[1] = 1,
        Signal::HardBounce => counts[2] = 1,
        Signal::SoftBounce => counts[3] = 1,
        Signal::Complaint => counts[4] = 1,
        // Suppressed sends are not sends and do not count toward the bounce rate.
        Signal::Suppressed => return Ok(()),
    }

    sqlx::query(
        r#"
        INSERT INTO intel_sender_daily (
            sender_domain, day, sent, delivered, hard_bounces, soft_bounces, complaints
        ) VALUES ($1, $2, $3, $4, $5, $6, $7)
        ON CONFLICT (sender_domain, day) DO UPDATE SET
            sent = intel_sender_daily.sent + EXCLUDED.sent,
            delivered = intel_sender_daily.delivered + EXCLUDED.delivered,
            hard_bounces = intel_sender_daily.hard_bounces + EXCLUDED.hard_bounces,
            soft_bounces = intel_sender_daily.soft_bounces + EXCLUDED.soft_bounces,
            complaints = intel_sender_daily.complaints + EXCLUDED.complaints
        "#,
    )
    .bind(sender_domain)
    .bind(at.to_offset(time::UtcOffset::UTC).date())
    .bind(counts[0])
    .bind(counts[1])
    .bind(counts[2])
    .bind(counts[3])
    .bind(counts[4])
    .execute(&mut **transaction)
    .await?;

    Ok(())
}

async fn manual_action<'e, E>(executor: E, domain: &str) -> AppResult<Option<ManualAction>>
where
    E: sqlx::Executor<'e, Database = Postgres>,
{
    let action = sqlx::query_scalar::<_, String>(
        "SELECT action FROM intel_manual_domains WHERE domain = $1",
    )
    .bind(domain)
    .fetch_optional(executor)
    .await?;

    Ok(action.as_deref().and_then(ManualAction::parse))
}

/// What the tables know about one address and its domain, for `/v1/check`.
#[derive(Debug, Clone)]
pub struct StoredEvidence {
    pub address: Option<AddressRecord>,
    pub domain: Option<DomainRecord>,
    /// `None` for a domain never seen.
    pub learning: Option<LearningFacts>,
    pub manual: Option<ManualAction>,
    pub dns: Option<CachedDns>,
}

#[derive(Debug, Clone)]
pub struct CachedDns {
    pub checked_at: OffsetDateTime,
    pub last_read_at: OffsetDateTime,
    pub records: MailRecords,
}

/// `mx_known` / `spf_known` false means the query failed; NULL booleans are unknown facts.
#[derive(Debug, FromRow)]
struct DnsRow {
    checked_at: OffsetDateTime,
    last_read_at: OffsetDateTime,
    domain_exists: Option<bool>,
    mx_known: bool,
    mx_hosts: Vec<String>,
    mx_count: i32,
    null_mx: bool,
    mx_resolves: Option<bool>,
    has_address: Option<bool>,
    spf_known: bool,
    spf: Option<String>,
}

pub async fn load_evidence(
    pool: &PgPool,
    address_hash: &str,
    domain: &str,
    now: OffsetDateTime,
) -> AppResult<StoredEvidence> {
    let mut connection = pool.acquire().await?;

    let address = sqlx::query_as::<_, AddressRow>(&format!(
        "SELECT {ADDRESS_COLUMNS} FROM intel_addresses WHERE address_hash = $1"
    ))
    .bind(address_hash)
    .fetch_optional(&mut *connection)
    .await?
    .map(AddressRecord::from);

    let domain_record = sqlx::query_as::<_, DomainRow>(&format!(
        "SELECT {DOMAIN_COLUMNS} FROM intel_domains WHERE domain = $1"
    ))
    .bind(domain)
    .fetch_optional(&mut *connection)
    .await?
    .map(DomainRecord::from);

    let learning = match domain_record {
        Some(_) => load_learning_facts(&mut connection, domain, now).await?,
        None => None,
    };

    let manual = manual_action(&mut *connection, domain).await?;

    let dns = load_dns(&mut connection, domain).await?;

    Ok(StoredEvidence {
        address,
        domain: domain_record,
        learning,
        manual,
        dns,
    })
}

async fn load_dns(connection: &mut PgConnection, domain: &str) -> AppResult<Option<CachedDns>> {
    Ok(sqlx::query_as::<_, DnsRow>(
        r#"
        SELECT checked_at, last_read_at, domain_exists, mx_known, mx_hosts, mx_count, null_mx,
               mx_resolves, has_address, spf_known, spf
        FROM intel_domain_dns
        WHERE domain = $1
        "#,
    )
    .bind(domain)
    .fetch_optional(&mut *connection)
    .await?
    .map(|row| CachedDns {
        checked_at: row.checked_at,
        last_read_at: row.last_read_at,
        records: MailRecords {
            domain_exists: row.domain_exists,
            mx_hosts: row.mx_known.then_some(row.mx_hosts),
            mx_count: usize::try_from(row.mx_count).unwrap_or(0),
            null_mx: row.null_mx,
            mx_resolves: row.mx_resolves,
            has_address: row.has_address,
            spf: row.spf_known.then_some(row.spf),
        },
    }))
}

pub async fn save_dns(
    pool: &PgPool,
    domain: &str,
    checked_at: OffsetDateTime,
    records: &MailRecords,
) -> AppResult<()> {
    sqlx::query(
        r#"
        INSERT INTO intel_domain_dns (
            domain, checked_at, last_read_at, domain_exists, mx_known, mx_hosts, mx_count,
            null_mx, mx_resolves, has_address, spf_known, spf
        ) VALUES ($1, $2, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
        ON CONFLICT (domain) DO UPDATE SET
            checked_at = EXCLUDED.checked_at,
            last_read_at = EXCLUDED.last_read_at,
            domain_exists = EXCLUDED.domain_exists,
            mx_known = EXCLUDED.mx_known,
            mx_hosts = EXCLUDED.mx_hosts,
            mx_count = EXCLUDED.mx_count,
            null_mx = EXCLUDED.null_mx,
            mx_resolves = EXCLUDED.mx_resolves,
            has_address = EXCLUDED.has_address,
            spf_known = EXCLUDED.spf_known,
            spf = EXCLUDED.spf
        "#,
    )
    .bind(domain)
    .bind(checked_at)
    .bind(records.domain_exists)
    .bind(records.mx_hosts.is_some())
    .bind(
        records
            .mx_hosts
            .iter()
            .flatten()
            .take(MAX_MX_HOSTS_STORED)
            .cloned()
            .collect::<Vec<_>>(),
    )
    .bind(i32::try_from(records.mx_count).unwrap_or(i32::MAX))
    .bind(records.null_mx)
    .bind(records.mx_resolves)
    .bind(records.has_address)
    .bind(records.spf.is_some())
    .bind(
        records
            .spf
            .clone()
            .flatten()
            .map(|spf| spf.chars().take(MAX_SPF_STORED).collect::<String>()),
    )
    .execute(pool)
    .await?;

    Ok(())
}

/// Records that a cached row was used, so idle-row pruning keeps it.
pub async fn touch_dns(pool: &PgPool, domain: &str, read_at: OffsetDateTime) -> AppResult<()> {
    sqlx::query("UPDATE intel_domain_dns SET last_read_at = $2 WHERE domain = $1")
        .bind(domain)
        .bind(read_at)
        .execute(pool)
        .await?;
    Ok(())
}
