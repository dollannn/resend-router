//! Email intelligence: facts from every verified webhook, what is learned from them, address
//! checks for products, and sending health. Off unless `INTEL_HASH_KEY` is set. Nothing here
//! can fail or delay routing beyond its own time limit: the webhook handler routes first and
//! only then records facts, and errors are logged, not returned.

pub mod address;
pub mod backfill;
pub mod check;
pub mod clients;
pub mod dns;
pub mod event;
pub mod forget;
pub mod health;
pub mod http;
pub mod keycheck;
pub mod learning;
pub mod lists;
pub mod lookup;
pub mod prune;
pub mod recorder;
pub mod refresh;
pub mod schema;
pub mod store;
pub mod verdict;

use crate::config::{AlertEmailConfig, IntelConfig};
use address::AddressHasher;
use clients::ClientRegistry;
use dns::MailDns;
use sqlx::{PgPool, postgres::PgConnectOptions};
use std::{sync::Arc, time::Duration};
use time::OffsetDateTime;

/// Limit for recording the facts of one webhook.
pub const RECORD_TIME_LIMIT: Duration = Duration::from_secs(3);
/// Every statement on an intelligence connection is cancelled by the server after this long,
/// so a check or a recording that gave up cannot leave its statement holding a connection.
pub const STATEMENT_TIMEOUT: Duration = Duration::from_secs(5);
/// And no statement waits longer than this for a lock (a row locked by a forget, say).
pub const LOCK_TIMEOUT: Duration = Duration::from_secs(2);

/// The intelligence pool's connection options: `options` with [`STATEMENT_TIMEOUT`] and
/// [`LOCK_TIMEOUT`] for every session. (The schema step and the forgets set their own, locally.)
pub fn with_session_limits(options: PgConnectOptions) -> PgConnectOptions {
    options.options([
        (
            "statement_timeout",
            format!("{}ms", STATEMENT_TIMEOUT.as_millis()),
        ),
        ("lock_timeout", format!("{}ms", LOCK_TIMEOUT.as_millis())),
    ])
}

pub struct Intel {
    /// A pool of its own, so intelligence traffic cannot take routing's connections.
    pub pool: PgPool,
    pub hasher: AddressHasher,
    pub clients: ClientRegistry,
    pub dns: Arc<dyn MailDns>,
    /// Lookups started by checks, some of which outlive their check.
    pub lookups: lookup::Lookups,
    /// Checks' follow-up writes running now.
    pub follow_ups: check::FollowUps,
    pub alert_webhook_url: Option<String>,
    pub alert_email: Option<AlertEmailConfig>,
}

impl Intel {
    pub fn new(config: &IntelConfig, pool: PgPool, dns: Arc<dyn MailDns>) -> Self {
        Self {
            pool,
            hasher: AddressHasher::new(&config.hash_key),
            clients: ClientRegistry::new(
                config.clients.clone(),
                config.check_rate_limit_per_minute,
            ),
            dns,
            lookups: lookup::Lookups::default(),
            follow_ups: check::FollowUps::default(),
            alert_webhook_url: config.alert_webhook_url.clone(),
            alert_email: config.alert_email.clone(),
        }
    }

    /// Records the fact of a verified webhook. Never fails: problems are logged. Called by the
    /// [`recorder::Recorder`] task, never by the webhook handler. Returns false when a fact was
    /// lost (a database error, a lock or statement timeout, or the time limit), so the recorder
    /// counts it; true when it was recorded or there was nothing to record.
    pub async fn record(&self, svix_id: &str, body: &[u8], received_at: OffsetDateTime) -> bool {
        let event = match event::parse_event_with(body, self.alert_email.as_ref()) {
            Ok(event) => event,
            Err(error) => {
                tracing::warn!(%error, "cannot record email intelligence facts");
                return true;
            }
        };

        let recorded = tokio::time::timeout(
            RECORD_TIME_LIMIT,
            store::record_event(
                &self.pool,
                &self.hasher,
                svix_id,
                received_at,
                store::Origin::Webhook,
                &event,
            ),
        )
        .await;

        match recorded {
            Ok(Ok(outcome)) => {
                tracing::debug!(
                    resend_event_type = event.event_type.as_deref(),
                    outcome = ?outcome,
                    "recorded email intelligence fact"
                );
                true
            }
            Ok(Err(error)) => {
                tracing::error!(
                    %error,
                    resend_event_type = event.event_type.as_deref(),
                    "failed to record email intelligence facts; routing is unaffected"
                );
                false
            }
            Err(_) => {
                tracing::error!(
                    resend_event_type = event.event_type.as_deref(),
                    limit_ms = RECORD_TIME_LIMIT.as_millis() as u64,
                    "timed out recording email intelligence facts; routing is unaffected"
                );
                false
            }
        }
    }
}
