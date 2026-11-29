//! Intelligence tables. Every write for one fact (the fact row, the address, the domain and
//! the sender's day) happens in one transaction, and only when the fact row is new, so a
//! redelivered webhook (same `svix-id`) changes nothing.

use super::{
    address::{AddressHasher, parse_recipient},
    dns::{MAX_MX_HOSTS_STORED, MAX_SPF_STORED, MailRecords},
    event::{IntelEvent, Signal},
    learning::{AddressRecord, AddressState, DomainRecord, ManualAction, effective_domain_state},
    lists::lists,
};
use crate::{error::AppResult, resend::extract_email_domain};
use sqlx::{FromRow, PgPool, Postgres, Transaction};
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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecordOutcome {
    pub inserted: usize,
    pub duplicates: usize,
}

struct Recipient {
    domain: Option<String>,
    hash: Option<String>,
}

pub async fn record_event(
    pool: &PgPool,
    hasher: &AddressHasher,
    svix_id: &str,
    received_at: OffsetDateTime,
    origin: Origin,
    event: &IntelEvent,
) -> AppResult<RecordOutcome> {
    let recipients = if event.recipients.is_empty() {
        vec![Recipient {
            domain: None,
            hash: None,
        }]
    } else {
        event
            .recipients
            .iter()
            .map(|raw| match parse_recipient(raw) {
                Some(address) => Recipient {
                    domain: Some(address.domain().to_string()),
                    hash: Some(hasher.hash(&address)),
                },
                None => Recipient {
                    domain: extract_email_domain(raw),
                    hash: None,
                },
            })
            .collect()
    };

    let mut outcome = RecordOutcome::default();
    for (index, recipient) in recipients.iter().enumerate() {
        if record_fact(
            pool,
            svix_id,
            index as i32,
            recipient,
            received_at,
            origin,
            event,
        )
        .await?
        {
            outcome.inserted += 1;
        } else {
            outcome.duplicates += 1;
        }
    }

    Ok(outcome)
}

async fn record_fact(
    pool: &PgPool,
    svix_id: &str,
    recipient_index: i32,
    recipient: &Recipient,
    received_at: OffsetDateTime,
    origin: Origin,
    event: &IntelEvent,
) -> AppResult<bool> {
    let signal = event.signal();
    let at = event.event_at.unwrap_or(received_at);
    let mut transaction = pool.begin().await?;

    let inserted = sqlx::query_scalar::<_, Uuid>(
        r#"
        INSERT INTO intel_facts (
            id,
            source_svix_id,
            recipient_index,
            event_type,
            signal,
            sender_domain,
            recipient_domain,
            recipient_hash,
            resend_email_id,
            bounce_type,
            bounce_subtype,
            event_at,
            received_at,
            origin
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
        ON CONFLICT (source_svix_id, recipient_index) DO NOTHING
        RETURNING id
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(svix_id)
    .bind(recipient_index)
    .bind(event.event_type.as_deref())
    .bind(signal.map(Signal::as_str))
    .bind(event.sender_domain.as_deref())
    .bind(recipient.domain.as_deref())
    .bind(recipient.hash.as_deref())
    .bind(event.email_id.as_deref())
    .bind(event.bounce_type.as_deref())
    .bind(event.bounce_subtype.as_deref())
    .bind(event.event_at)
    .bind(received_at)
    .bind(origin.as_str())
    .fetch_optional(&mut *transaction)
    .await?;

    if inserted.is_none() {
        transaction.rollback().await?;
        return Ok(false);
    }

    if let Some(signal) = signal {
        if let (Some(hash), Some(domain)) = (&recipient.hash, &recipient.domain) {
            let (new_address, first_hard_bounce) =
                update_address(&mut transaction, hash, domain, signal, at).await?;
            update_domain(
                &mut transaction,
                domain,
                signal,
                at,
                new_address,
                first_hard_bounce,
            )
            .await?;
        }

        if let Some(sender_domain) = &event.sender_domain {
            update_sender_day(&mut transaction, sender_domain, signal, at).await?;
        }
    }

    transaction.commit().await?;
    Ok(true)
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

/// Returns (address row was created, this was the address's first hard bounce).
async fn update_address(
    transaction: &mut Transaction<'_, Postgres>,
    hash: &str,
    domain: &str,
    signal: Signal,
    at: OffsetDateTime,
) -> AppResult<(bool, bool)> {
    let created = sqlx::query(
        r#"
        INSERT INTO intel_addresses (address_hash, domain, first_seen_at, last_event_at, updated_at)
        VALUES ($1, $2, $3, $3, now())
        ON CONFLICT (address_hash) DO NOTHING
        "#,
    )
    .bind(hash)
    .bind(domain)
    .bind(at)
    .execute(&mut **transaction)
    .await?
    .rows_affected()
        > 0;

    let row = sqlx::query_as::<_, AddressRow>(&format!(
        "SELECT {ADDRESS_COLUMNS} FROM intel_addresses WHERE address_hash = $1 FOR UPDATE"
    ))
    .bind(hash)
    .fetch_one(&mut **transaction)
    .await?;

    let mut record = AddressRecord::from(row);
    let first_hard_bounce = record.apply(signal, at);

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

    Ok((created, first_hard_bounce))
}

#[derive(Debug, FromRow)]
struct DomainRow {
    addresses: i64,
    hard_bounced_addresses: i64,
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
            hard_bounced_addresses: row.hard_bounced_addresses,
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

const DOMAIN_COLUMNS: &str = "addresses, hard_bounced_addresses, delivered, hard_bounces, \
     soft_bounces, complaints, first_seen_at, last_event_at, last_hard_bounce_at";

async fn update_domain(
    transaction: &mut Transaction<'_, Postgres>,
    domain: &str,
    signal: Signal,
    at: OffsetDateTime,
    new_address: bool,
    first_hard_bounce: bool,
) -> AppResult<()> {
    sqlx::query(
        r#"
        INSERT INTO intel_domains (domain, first_seen_at, last_event_at, updated_at)
        VALUES ($1, $2, $2, now())
        ON CONFLICT (domain) DO NOTHING
        "#,
    )
    .bind(domain)
    .bind(at)
    .execute(&mut **transaction)
    .await?;

    let row = sqlx::query_as::<_, DomainRow>(&format!(
        "SELECT {DOMAIN_COLUMNS} FROM intel_domains WHERE domain = $1 FOR UPDATE"
    ))
    .bind(domain)
    .fetch_one(&mut **transaction)
    .await?;

    let manual = manual_action(&mut **transaction, domain).await?;
    let mut record = DomainRecord::from(row);
    record.apply(signal, at, new_address, first_hard_bounce);
    let learned = record.learned_state(lists().is_provider(domain));
    let (state, source) = effective_domain_state(manual, lists().is_disposable(domain), learned);

    sqlx::query(
        r#"
        UPDATE intel_domains
        SET
            addresses = $2,
            hard_bounced_addresses = $3,
            delivered = $4,
            hard_bounces = $5,
            soft_bounces = $6,
            complaints = $7,
            first_seen_at = $8,
            last_event_at = $9,
            last_hard_bounce_at = $10,
            state = $11,
            state_source = $12,
            updated_at = now()
        WHERE domain = $1
        "#,
    )
    .bind(domain)
    .bind(record.addresses)
    .bind(record.hard_bounced_addresses)
    .bind(record.delivered)
    .bind(record.hard_bounces)
    .bind(record.soft_bounces)
    .bind(record.complaints)
    .bind(record.first_seen_at)
    .bind(record.last_event_at)
    .bind(record.last_hard_bounce_at)
    .bind(state.as_str())
    .bind(source.as_str())
    .execute(&mut **transaction)
    .await?;

    Ok(())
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
        Signal::Seen | Signal::Suppressed => return Ok(()),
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

    let manual = manual_action(&mut *connection, domain).await?;

    let dns = sqlx::query_as::<_, DnsRow>(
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
    });

    Ok(StoredEvidence {
        address,
        domain: domain_record,
        manual,
        dns,
    })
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
