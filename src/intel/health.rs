//! Sending health per sender domain, and the alert check that watches it.
//!
//! Rates use `sends = max(sent, delivered + hard_bounces)` as denominator, so they stay
//! meaningful if the Resend webhook is not subscribed to `email.sent`.

use super::{Intel, learning::LEARNING_WINDOW_DAYS};
use crate::{
    config::AlertEmailConfig, delivery::USER_AGENT, error::AppResult, signing::sign_delivery,
};
use serde::Serialize;
use sqlx::{FromRow, PgPool};
use std::collections::BTreeMap;
use time::{Date, OffsetDateTime, UtcOffset};
use tokio::sync::watch;
use uuid::Uuid;

/// Alerts need at least this many sends in the window.
pub const MIN_SENDS_FOR_ALERT: i64 = 20;
/// Alert when the hard-bounce rate is above this.
pub const HARD_BOUNCE_RATE_ALERT: f64 = 0.02;
/// Alert when the complaint rate is above this.
pub const COMPLAINT_RATE_ALERT: f64 = 0.0005;
/// The alert window, in UTC days including today.
pub const ALERT_WINDOW_DAYS: i64 = 7;
/// `x-resend-router-destination` of an alert POST.
pub const ALERT_DESTINATION: &str = "sending-health-alert";
/// An unconfirmed alert POST, alert mail or test mail is tried again after this long.
const ALERT_RETRY_AFTER_MINUTES: i64 = 4;
/// A failed test mail is retried at most this many times, then given up until a restart.
pub const TEST_MAIL_RETRIES: u32 = 5;
/// Subject of the `ALERT_EMAIL_TEST` mail.
pub const TEST_MAIL_SUBJECT: &str = "Sending health alerts are set up (test)";
/// The tag on the router's own alert mails; see [`crate::alert_mail`] for how their events are
/// told apart (the tag alone is not enough).
pub use crate::alert_mail::ALERT_EMAIL_TAG;

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct WindowStats {
    pub sent: i64,
    pub delivered: i64,
    pub hard_bounces: i64,
    pub complaints: i64,
    pub sends: i64,
    pub hard_bounce_rate: Option<f64>,
    pub complaint_rate: Option<f64>,
}

impl WindowStats {
    pub fn new(sent: i64, delivered: i64, hard_bounces: i64, complaints: i64) -> Self {
        let sends = sent.max(delivered + hard_bounces);
        let rate = |count: i64| (sends > 0).then(|| count as f64 / sends as f64);
        Self {
            sent,
            delivered,
            hard_bounces,
            complaints,
            sends,
            hard_bounce_rate: rate(hard_bounces),
            complaint_rate: rate(complaints),
        }
    }

    pub fn exceeds_thresholds(&self) -> bool {
        self.sends >= MIN_SENDS_FOR_ALERT
            && (self.hard_bounce_rate.unwrap_or(0.0) > HARD_BOUNCE_RATE_ALERT
                || self.complaint_rate.unwrap_or(0.0) > COMPLAINT_RATE_ALERT)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SenderHealth {
    pub sender_domain: String,
    pub last_24h: WindowStats,
    pub last_7d: WindowStats,
}

#[derive(Debug, Clone, Serialize)]
pub struct Thresholds {
    pub min_sends: i64,
    pub hard_bounce_rate: f64,
    pub complaint_rate: f64,
    pub window_days: i64,
}

pub const THRESHOLDS: Thresholds = Thresholds {
    min_sends: MIN_SENDS_FOR_ALERT,
    hard_bounce_rate: HARD_BOUNCE_RATE_ALERT,
    complaint_rate: COMPLAINT_RATE_ALERT,
    window_days: ALERT_WINDOW_DAYS,
};

#[derive(Debug, Clone, Serialize)]
pub struct SendingHealth {
    #[serde(with = "time::serde::rfc3339")]
    pub generated_at: OffsetDateTime,
    pub thresholds: Thresholds,
    pub sender_domains: Vec<SenderHealth>,
    /// Recipient domains whose learned state is `suspect` or `blocked`.
    pub learned_domains: Vec<LearnedDomain>,
    /// This process's recording queue.
    pub recording: RecordingStats,
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct RecordingStats {
    /// Events whose fact was dropped since this process started: the queue was full, or
    /// recording failed (a database error, a lock or statement timeout, the time limit).
    pub dropped_since_start: u64,
    /// Events queued or being recorded right now.
    pub pending: usize,
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct LearnedDomain {
    pub domain: String,
    pub state: String,
    /// Distinct addresses hard-bounced within the learning window.
    pub hard_bounced_addresses: i64,
    pub delivered: i64,
    #[serde(with = "time::serde::rfc3339::option")]
    pub changed_at: Option<OffsetDateTime>,
}

async fn learned_domains(pool: &PgPool, now: OffsetDateTime) -> AppResult<Vec<LearnedDomain>> {
    Ok(sqlx::query_as::<_, LearnedDomain>(
        r#"
        SELECT
            d.domain,
            d.learned_state AS state,
            (
                SELECT count(*) FROM intel_addresses a
                WHERE a.domain = d.domain AND a.last_hard_bounce_at > $1
            ) AS hard_bounced_addresses,
            d.delivered,
            d.learned_changed_at AS changed_at
        FROM intel_domains d
        WHERE d.learned_state <> 'ok'
        ORDER BY d.domain
        LIMIT 1000
        "#,
    )
    .bind(now - time::Duration::days(LEARNING_WINDOW_DAYS))
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, FromRow)]
struct CountsRow {
    sender_domain: String,
    sent: i64,
    delivered: i64,
    hard_bounces: i64,
    complaints: i64,
}

impl CountsRow {
    fn stats(&self) -> WindowStats {
        WindowStats::new(
            self.sent,
            self.delivered,
            self.hard_bounces,
            self.complaints,
        )
    }
}

fn utc_date(at: OffsetDateTime) -> Date {
    at.to_offset(UtcOffset::UTC).date()
}

/// Per sender domain over the last `ALERT_WINDOW_DAYS` UTC days (today included).
async fn seven_day_counts(pool: &PgPool, now: OffsetDateTime) -> AppResult<Vec<CountsRow>> {
    let first_day = utc_date(now) - time::Duration::days(ALERT_WINDOW_DAYS - 1);
    Ok(sqlx::query_as::<_, CountsRow>(
        r#"
        SELECT
            sender_domain,
            sum(sent)::bigint AS sent,
            sum(delivered)::bigint AS delivered,
            sum(hard_bounces)::bigint AS hard_bounces,
            sum(complaints)::bigint AS complaints
        FROM intel_sender_daily
        WHERE day >= $1
        GROUP BY sender_domain
        ORDER BY sender_domain
        "#,
    )
    .bind(first_day)
    .fetch_all(pool)
    .await?)
}

/// Exact last 24 hours, from the facts by the events' own time.
async fn last_day_counts(pool: &PgPool, now: OffsetDateTime) -> AppResult<Vec<CountsRow>> {
    Ok(sqlx::query_as::<_, CountsRow>(
        r#"
        SELECT
            sender_domain,
            count(*) FILTER (WHERE signal = 'sent') AS sent,
            count(*) FILTER (WHERE signal = 'delivered') AS delivered,
            count(*) FILTER (WHERE signal = 'hard_bounce') AS hard_bounces,
            count(*) FILTER (WHERE signal = 'complaint') AS complaints
        FROM intel_facts
        WHERE occurred_at > $1
          AND occurred_at <= $2
          AND sender_domain IS NOT NULL
          AND signal IN ('sent', 'delivered', 'hard_bounce', 'complaint')
        GROUP BY sender_domain
        ORDER BY sender_domain
        "#,
    )
    .bind(now - time::Duration::hours(24))
    .bind(now)
    .fetch_all(pool)
    .await?)
}

pub async fn sending_health(
    pool: &PgPool,
    now: OffsetDateTime,
    recording: RecordingStats,
) -> AppResult<SendingHealth> {
    let mut domains: BTreeMap<String, SenderHealth> = BTreeMap::new();
    let blank = |domain: &str| SenderHealth {
        sender_domain: domain.to_string(),
        last_24h: WindowStats::new(0, 0, 0, 0),
        last_7d: WindowStats::new(0, 0, 0, 0),
    };

    for row in seven_day_counts(pool, now).await? {
        domains
            .entry(row.sender_domain.clone())
            .or_insert_with(|| blank(&row.sender_domain))
            .last_7d = row.stats();
    }
    for row in last_day_counts(pool, now).await? {
        domains
            .entry(row.sender_domain.clone())
            .or_insert_with(|| blank(&row.sender_domain))
            .last_24h = row.stats();
    }

    Ok(SendingHealth {
        generated_at: now.replace_nanosecond(0).unwrap_or(now),
        thresholds: THRESHOLDS,
        sender_domains: domains.into_values().collect(),
        learned_domains: learned_domains(pool, now).await?,
        recording,
    })
}

#[derive(Debug, Clone, FromRow)]
struct AlertRow {
    id: Uuid,
    sender_domain: String,
    day: Date,
    sends: i64,
    delivered: i64,
    hard_bounces: i64,
    complaints: i64,
    hard_bounce_rate: f64,
    complaint_rate: f64,
}

#[derive(Debug, Serialize)]
struct AlertPayload<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    id: String,
    day: String,
    sender_domain: &'a str,
    window_days: i64,
    sends: i64,
    delivered: i64,
    hard_bounces: i64,
    complaints: i64,
    hard_bounce_rate: f64,
    complaint_rate: f64,
    thresholds: Thresholds,
}

/// Records at most one alert per sender domain and UTC day (logged once, at `error`), POSTs
/// unconfirmed alerts to `ALERT_WEBHOOK_URL` when it is set, and mails them when alert email
/// is configured. The mail loop stops between sends once `shutdown` is set.
pub async fn run_alert_check(
    intel: &Intel,
    client: &reqwest::Client,
    signing_secret: &str,
    now: OffsetDateTime,
    shutdown: &watch::Receiver<bool>,
) -> AppResult<usize> {
    let today = utc_date(now);
    let mut raised = 0;

    for row in seven_day_counts(&intel.pool, now).await? {
        let stats = row.stats();
        if !stats.exceeds_thresholds() {
            continue;
        }

        let inserted = sqlx::query_scalar::<_, Uuid>(
            r#"
            INSERT INTO intel_health_alerts (
                id, sender_domain, day, sends, delivered, hard_bounces, complaints,
                hard_bounce_rate, complaint_rate, created_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            ON CONFLICT (sender_domain, day) DO NOTHING
            RETURNING id
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(&row.sender_domain)
        .bind(today)
        .bind(stats.sends)
        .bind(stats.delivered)
        .bind(stats.hard_bounces)
        .bind(stats.complaints)
        .bind(stats.hard_bounce_rate.unwrap_or(0.0))
        .bind(stats.complaint_rate.unwrap_or(0.0))
        .bind(now)
        .fetch_optional(&intel.pool)
        .await?;

        if inserted.is_some() {
            raised += 1;
            tracing::error!(
                sender_domain = %row.sender_domain,
                window_days = ALERT_WINDOW_DAYS,
                sends = stats.sends,
                sent = stats.sent,
                delivered = stats.delivered,
                hard_bounces = stats.hard_bounces,
                complaints = stats.complaints,
                hard_bounce_rate = stats.hard_bounce_rate.unwrap_or(0.0),
                complaint_rate = stats.complaint_rate.unwrap_or(0.0),
                hard_bounce_rate_limit = HARD_BOUNCE_RATE_ALERT,
                complaint_rate_limit = COMPLAINT_RATE_ALERT,
                "sending health threshold exceeded"
            );
        }
    }

    // The webhook and the mail are independent: either may fail without holding back the other.
    let webhook = match &intel.alert_webhook_url {
        Some(url) => notify_pending(intel, client, url, signing_secret, today).await,
        None => Ok(()),
    };
    let email = match &intel.alert_email {
        Some(email) => email_pending(intel, client, email, today, shutdown).await,
        None => Ok(()),
    };
    if let (Err(_), Err(error)) = (&webhook, &email) {
        // The caller logs the webhook's error; this one would be lost.
        tracing::error!(%error, "sending the sending health alert mails failed");
    }
    webhook.and(email)?;

    Ok(raised)
}

async fn notify_pending(
    intel: &Intel,
    client: &reqwest::Client,
    url: &str,
    signing_secret: &str,
    today: Date,
) -> AppResult<()> {
    let pending = sqlx::query_as::<_, AlertRow>(
        r#"
        UPDATE intel_health_alerts
        SET notify_attempted_at = now()
        WHERE id IN (
            SELECT id
            FROM intel_health_alerts
            WHERE notified_at IS NULL
              AND day >= $1
              AND (
                  notify_attempted_at IS NULL
                  OR notify_attempted_at < now() - ($2::double precision * interval '1 minute')
              )
            FOR UPDATE SKIP LOCKED
        )
        RETURNING id, sender_domain, day, sends, delivered, hard_bounces, complaints,
                  hard_bounce_rate, complaint_rate
        "#,
    )
    .bind(today - time::Duration::days(1))
    .bind(ALERT_RETRY_AFTER_MINUTES as f64)
    .fetch_all(&intel.pool)
    .await?;

    for alert in pending {
        match post_alert(client, url, signing_secret, &alert).await {
            Ok(status) if status.is_success() => {
                sqlx::query("UPDATE intel_health_alerts SET notified_at = now() WHERE id = $1")
                    .bind(alert.id)
                    .execute(&intel.pool)
                    .await?;
                tracing::info!(
                    alert_id = %alert.id,
                    sender_domain = %alert.sender_domain,
                    status = status.as_u16(),
                    "sending health alert delivered"
                );
            }
            Ok(status) => tracing::warn!(
                alert_id = %alert.id,
                sender_domain = %alert.sender_domain,
                status = status.as_u16(),
                "sending health alert webhook refused; will retry"
            ),
            Err(error) => tracing::warn!(
                alert_id = %alert.id,
                sender_domain = %alert.sender_domain,
                %error,
                "sending health alert webhook failed; will retry"
            ),
        }
    }

    Ok(())
}

/// Mails each of today's alerts that Resend has not confirmed yet, at most once every
/// `ALERT_RETRY_AFTER_MINUTES` per alert, for the rest of the alert's UTC day. Every attempt
/// carries the alert id as Resend's `Idempotency-Key`, so an attempt whose answer was lost (a
/// time-out, a restart) and its retry make one mail; once confirmed, never again.
async fn email_pending(
    intel: &Intel,
    client: &reqwest::Client,
    email: &AlertEmailConfig,
    today: Date,
    shutdown: &watch::Receiver<bool>,
) -> AppResult<()> {
    let pending = sqlx::query_as::<_, AlertRow>(
        r#"
        UPDATE intel_health_alerts
        SET email_attempted_at = now()
        WHERE id IN (
            SELECT id
            FROM intel_health_alerts
            WHERE emailed_at IS NULL
              AND day = $1
              AND (
                  email_attempted_at IS NULL
                  OR email_attempted_at < now() - ($2::double precision * interval '1 minute')
              )
            FOR UPDATE SKIP LOCKED
        )
        RETURNING id, sender_domain, day, sends, delivered, hard_bounces, complaints,
                  hard_bounce_rate, complaint_rate
        "#,
    )
    .bind(today)
    .bind(ALERT_RETRY_AFTER_MINUTES as f64)
    .fetch_all(&intel.pool)
    .await?;

    for alert in pending {
        // Each send may take up to the client's time-out. The alerts left are claimed, so they
        // are tried again ALERT_RETRY_AFTER_MINUTES later, by this process or the next.
        if *shutdown.borrow() {
            tracing::info!("shutting down; the remaining alert emails are tried again later");
            break;
        }
        // Never the API key, the recipients or Resend's answer: the status only.
        let mail = AlertMail::new(&alert);
        match send_mail(client, email, &alert.id.to_string(), &mail).await {
            Ok(status) if status.is_success() => {
                sqlx::query("UPDATE intel_health_alerts SET emailed_at = now() WHERE id = $1")
                    .bind(alert.id)
                    .execute(&intel.pool)
                    .await?;
                tracing::info!(
                    alert_id = %alert.id,
                    sender_domain = %alert.sender_domain,
                    "alert email sent"
                );
            }
            Ok(status) => tracing::warn!(
                alert_id = %alert.id,
                sender_domain = %alert.sender_domain,
                status = status.as_u16(),
                "alert email refused by Resend; will retry"
            ),
            Err(error) => tracing::warn!(
                alert_id = %alert.id,
                sender_domain = %alert.sender_domain,
                timeout = error.is_timeout(),
                %error,
                "alert email failed; will retry"
            ),
        }
    }

    Ok(())
}

/// What the maintenance task keeps between its ticks for alert mail.
#[derive(Debug, Default)]
pub struct AlertMailState {
    test: TestMailState,
    /// The UTC day of the last tick, to notice the first tick after midnight.
    last_tick_day: Option<Date>,
}

/// At the first tick after midnight (in a process that ran before it), one `warn` with the
/// number of the previous UTC day's alerts whose mail was attempted and never confirmed:
/// they are not retried after their day.
pub async fn warn_unconfirmed_yesterday(
    intel: &Intel,
    state: &mut AlertMailState,
    now: OffsetDateTime,
) -> AppResult<()> {
    let today = utc_date(now);
    let previous = state.last_tick_day.replace(today);
    if intel.alert_email.is_none() || previous.is_none_or(|day| day >= today) {
        return Ok(());
    }
    let yesterday = today - time::Duration::days(1);
    let unconfirmed = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM intel_health_alerts WHERE day = $1 AND email_attempted_at IS NOT NULL AND emailed_at IS NULL",
    )
    .bind(yesterday)
    .fetch_one(&intel.pool)
    .await?;
    if unconfirmed > 0 {
        tracing::warn!(
            unconfirmed,
            day = %yesterday,
            "alert emails of the previous UTC day were never confirmed by Resend; they are not retried"
        );
    }
    Ok(())
}

#[derive(Debug, Default)]
struct TestMailState {
    /// Sent, found recorded, or given up: nothing more until a restart.
    finished: bool,
    failures: u32,
    last_attempt: Option<std::time::Instant>,
}

/// The `ALERT_EMAIL_TEST` mail, from the maintenance task (never at start-up): when alert email
/// and a marker are configured and the marker is not recorded, sends one test mail through the
/// alerts' own path (client, time-out, tag), with `Idempotency-Key` = `alert-test-<marker>`.
/// A 2xx records the marker, so it is never sent again, across restarts. A failure is one
/// `warn` and is retried every `ALERT_RETRY_AFTER_MINUTES`, at most `TEST_MAIL_RETRIES`
/// times; then it is given up (until a restart) with one more `warn`. Nothing is sent once
/// `shutdown` is set (the next start sends it). `now` is the caller's clock, so tests can
/// move it.
pub async fn run_alert_test(
    intel: &Intel,
    client: &reqwest::Client,
    state: &mut AlertMailState,
    now: std::time::Instant,
    shutdown: &watch::Receiver<bool>,
) -> AppResult<()> {
    let test = &mut state.test;
    let (Some(email), false) = (&intel.alert_email, test.finished) else {
        return Ok(());
    };
    let Some(marker) = &email.test_marker else {
        return Ok(());
    };
    let retry_after = std::time::Duration::from_secs(ALERT_RETRY_AFTER_MINUTES as u64 * 60);
    if test
        .last_attempt
        .is_some_and(|at| now.saturating_duration_since(at) < retry_after)
    {
        return Ok(());
    }

    let recorded = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM intel_alert_email_tests WHERE marker = $1)",
    )
    .bind(marker)
    .fetch_one(&intel.pool)
    .await?;
    if recorded {
        tracing::debug!(marker, "alert test email already sent for this marker");
        test.finished = true;
        return Ok(());
    }

    // A send may take the client's whole time-out; not while shutting down.
    if *shutdown.borrow() {
        return Ok(());
    }
    test.last_attempt = Some(now);
    let mail = AlertMail::test(marker);
    let key = format!("alert-test-{marker}");
    let failure = match send_mail(client, email, &key, &mail).await {
        Ok(status) if status.is_success() => {
            sqlx::query(
                "INSERT INTO intel_alert_email_tests (marker, sent_at) VALUES ($1, now()) ON CONFLICT (marker) DO NOTHING",
            )
            .bind(marker)
            .execute(&intel.pool)
            .await?;
            test.finished = true;
            tracing::info!(marker, "alert test email sent");
            return Ok(());
        }
        Ok(status) => (Some(status.as_u16()), status_category(status)),
        Err(error) => (None, error_category(&error)),
    };

    test.failures += 1;
    let (status, category) = failure;
    tracing::warn!(
        marker,
        status,
        category,
        attempt = test.failures,
        "alert test email failed; will retry"
    );
    if test.failures > TEST_MAIL_RETRIES {
        test.finished = true;
        tracing::warn!(
            marker,
            attempts = test.failures,
            "alert test email given up; check ALERT_RESEND_API_KEY and that ALERT_EMAIL_FROM's domain is verified at Resend, then restart"
        );
    }
    Ok(())
}

fn status_category(status: reqwest::StatusCode) -> &'static str {
    match status.as_u16() {
        401 | 403 => "refused: key or sender",
        429 => "rate limited",
        400..=499 => "refused",
        500..=599 => "Resend error",
        _ => "unexpected status",
    }
}

fn error_category(error: &reqwest::Error) -> &'static str {
    if error.is_timeout() {
        "time-out"
    } else if error.is_connect() {
        "connection failed"
    } else {
        "request failed"
    }
}

/// Sends one mail through Resend's API: the alerts and the test mail share this path.
async fn send_mail(
    client: &reqwest::Client,
    email: &AlertEmailConfig,
    idempotency_key: &str,
    mail: &AlertMail,
) -> Result<reqwest::StatusCode, reqwest::Error> {
    let (tag_name, tag_value) = ALERT_EMAIL_TAG;
    let body = serde_json::to_vec(&serde_json::json!({
        "from": email.from,
        "to": email.to,
        "subject": mail.subject,
        "text": mail.text,
        "tags": [{ "name": tag_name, "value": tag_value }],
    }))
    .expect("alert mail serialises");

    // `bearer_auth` marks the header sensitive. The body of the answer is never read.
    let response = client
        .post(&email.api_url)
        .bearer_auth(&email.api_key)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::USER_AGENT, USER_AGENT)
        .header("Idempotency-Key", idempotency_key)
        .body(body)
        .send()
        .await?;

    Ok(response.status())
}

/// The plain-text alert mail: built from the alert's own numbers and the thresholds only, so
/// it holds no address, no message content and no link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertMail {
    pub subject: String,
    pub text: String,
}

impl AlertMail {
    fn new(alert: &AlertRow) -> Self {
        let mut exceeded = Vec::new();
        if alert.hard_bounce_rate > HARD_BOUNCE_RATE_ALERT {
            exceeded.push(format!("hard bounces {}", percent(alert.hard_bounce_rate)));
        }
        if alert.complaint_rate > COMPLAINT_RATE_ALERT {
            exceeded.push(format!("complaints {}", percent(alert.complaint_rate)));
        }
        if exceeded.is_empty() {
            // Only if the thresholds were raised since the alert.
            exceeded.push(format!("hard bounces {}", percent(alert.hard_bounce_rate)));
        }
        let subject = format!(
            "Sending health: {} {} ({ALERT_WINDOW_DAYS} days)",
            alert.sender_domain,
            exceeded.join(", ")
        );

        let first_day = alert.day - time::Duration::days(ALERT_WINDOW_DAYS - 1);
        let text = format!(
            "Mail sent from {domain} is bouncing or drawing complaints above the alert thresholds.\n\
             \n\
             Domain:        {domain}\n\
             Window:        {ALERT_WINDOW_DAYS} UTC days, {first_day} to {day}\n\
             Sends:         {sends}\n\
             Hard bounces:  {hard_bounces} ({hard_bounce_rate}; alert above {hard_bounce_limit})\n\
             Complaints:    {complaints} ({complaint_rate}; alert above {complaint_limit})\n\
             \n\
             What it means: Resend may pause sending for the whole account when these rates stay high, so find and stop what produces the bounces or complaints.\n\
             \n\
             Alerts need at least {MIN_SENDS_FOR_ALERT} sends in the window; there is one per sender domain and UTC day.\n\
             Alert {id}, from resend-router.\n",
            domain = alert.sender_domain,
            day = alert.day,
            sends = alert.sends,
            hard_bounces = alert.hard_bounces,
            hard_bounce_rate = percent(alert.hard_bounce_rate),
            hard_bounce_limit = percent(HARD_BOUNCE_RATE_ALERT),
            complaints = alert.complaints,
            complaint_rate = percent(alert.complaint_rate),
            complaint_limit = percent(COMPLAINT_RATE_ALERT),
            id = alert.id,
        );

        Self { subject, text }
    }

    /// The `ALERT_EMAIL_TEST` mail: three lines, no address.
    fn test(marker: &str) -> Self {
        let text = format!(
            "This is a test mail from resend-router: sending-health alerts by email are set up (marker {marker}).\n\
             A real alert names a sender domain whose {ALERT_WINDOW_DAYS}-day hard-bounce rate is above {hard} or complaint rate above {complaint}, with its sends, hard bounces, complaints and rates.\n\
             There is at most one alert per sender domain and UTC day; this test is sent once per marker.\n",
            hard = percent(HARD_BOUNCE_RATE_ALERT),
            complaint = percent(COMPLAINT_RATE_ALERT),
        );
        Self {
            subject: TEST_MAIL_SUBJECT.to_string(),
            text,
        }
    }
}

/// A rate as a percentage with at most two decimals: 0.031 is `3.1%`, 0.0005 is `0.05%`.
fn percent(rate: f64) -> String {
    let fixed = format!("{:.2}", rate * 100.0);
    format!("{}%", fixed.trim_end_matches('0').trim_end_matches('.'))
}

async fn post_alert(
    client: &reqwest::Client,
    url: &str,
    signing_secret: &str,
    alert: &AlertRow,
) -> Result<reqwest::StatusCode, reqwest::Error> {
    let id = alert.id.to_string();
    let payload = AlertPayload {
        kind: "sending_health.threshold_exceeded",
        id: id.clone(),
        day: alert.day.to_string(),
        sender_domain: &alert.sender_domain,
        window_days: ALERT_WINDOW_DAYS,
        sends: alert.sends,
        delivered: alert.delivered,
        hard_bounces: alert.hard_bounces,
        complaints: alert.complaints,
        hard_bounce_rate: alert.hard_bounce_rate,
        complaint_rate: alert.complaint_rate,
        thresholds: THRESHOLDS,
    };
    let body = serde_json::to_vec(&payload).expect("alert payload serialises");
    let timestamp = OffsetDateTime::now_utc().unix_timestamp().to_string();
    let attempt = 1;
    let signature = sign_delivery(
        signing_secret,
        &timestamp,
        &id,
        &id,
        ALERT_DESTINATION,
        attempt,
        &body,
    );

    let response = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::USER_AGENT, USER_AGENT)
        .header("x-resend-router-delivery-id", &id)
        .header("x-resend-router-event-id", &id)
        .header("x-resend-router-attempt", attempt.to_string())
        .header("x-resend-router-destination", ALERT_DESTINATION)
        .header("x-resend-router-timestamp", timestamp)
        .header("x-resend-router-signature", signature)
        .body(body)
        .send()
        .await?;

    Ok(response.status())
}

#[cfg(test)]
mod tests {
    use super::{AlertMail, AlertRow, WindowStats, percent};
    use time::macros::date;
    use uuid::Uuid;

    fn alert(hard_bounces: i64, complaints: i64, sends: i64) -> AlertRow {
        AlertRow {
            id: Uuid::nil(),
            sender_domain: "compact.se".to_string(),
            day: date!(2026 - 12 - 03),
            sends,
            delivered: sends - hard_bounces,
            hard_bounces,
            complaints,
            hard_bounce_rate: hard_bounces as f64 / sends as f64,
            complaint_rate: complaints as f64 / sends as f64,
        }
    }

    #[test]
    fn percentages_keep_at_most_two_decimals() {
        assert_eq!(percent(0.031), "3.1%");
        assert_eq!(percent(5.0 / 120.0), "4.17%");
        assert_eq!(percent(0.02), "2%");
        assert_eq!(percent(0.0005), "0.05%");
        assert_eq!(percent(0.001), "0.1%");
        assert_eq!(percent(0.0), "0%");
        assert_eq!(percent(0.1), "10%");
    }

    #[test]
    fn the_alert_mail_names_what_was_exceeded_and_holds_the_numbers() {
        let mail = AlertMail::new(&alert(31, 0, 1000));
        assert_eq!(
            mail.subject,
            "Sending health: compact.se hard bounces 3.1% (7 days)"
        );
        for expected in [
            "Domain:        compact.se",
            "Window:        7 UTC days, 2026-11-27 to 2026-12-03",
            "Sends:         1000",
            "Hard bounces:  31 (3.1%; alert above 2%)",
            "Complaints:    0 (0%; alert above 0.05%)",
            "Resend may pause sending for the whole account",
            "at least 20 sends",
            "Alert 00000000-0000-0000-0000-000000000000",
        ] {
            assert!(mail.text.contains(expected), "{expected}\n{}", mail.text);
        }
        assert!(!mail.text.contains('@') && !mail.text.contains("http"));

        let both = AlertMail::new(&alert(30, 2, 1000));
        assert_eq!(
            both.subject,
            "Sending health: compact.se hard bounces 3%, complaints 0.2% (7 days)"
        );
        let complaints = AlertMail::new(&alert(0, 1, 1000));
        assert_eq!(
            complaints.subject,
            "Sending health: compact.se complaints 0.1% (7 days)"
        );
    }

    #[test]
    fn rates_and_thresholds() {
        let quiet = WindowStats::new(19, 0, 19, 0);
        assert!(!quiet.exceeds_thresholds(), "under the minimum sends");

        let at_limit = WindowStats::new(100, 98, 2, 0);
        assert_eq!(at_limit.hard_bounce_rate, Some(0.02));
        assert!(!at_limit.exceeds_thresholds(), "2% is not above 2%");

        assert!(WindowStats::new(100, 97, 3, 0).exceeds_thresholds());
        assert!(WindowStats::new(1000, 1000, 0, 1).exceeds_thresholds());
        assert!(!WindowStats::new(2000, 2000, 0, 1).exceeds_thresholds());
    }

    #[test]
    fn sends_fall_back_when_sent_events_are_missing() {
        let stats = WindowStats::new(0, 30, 3, 0);
        assert_eq!(stats.sends, 33);
        assert!(stats.exceeds_thresholds());
        assert_eq!(WindowStats::new(0, 0, 0, 0).hard_bounce_rate, None);
    }
}
