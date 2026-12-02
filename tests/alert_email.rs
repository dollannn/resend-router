//! Sending-health alerts by email, against a local mock of Resend's `POST /emails` that keeps
//! idempotency keys as Resend does (a repeated key with the same body answers the first
//! result and sends nothing). Made-up addresses and keys only.

mod common;

use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use common::{AppOptions, ROUTER_SECRET, TestApp, TestDb, intel_config, spawn_app, spawn_capture};
use resend_router::{
    config::{AlertEmailConfig, Config, IntelConfig},
    intel::{
        Intel,
        dns::MailDns,
        health::{self, AlertMailState},
    },
};
use serde_json::Value;
use std::{
    collections::{HashMap, VecDeque},
    io::Write,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use time::OffsetDateTime;
use tokio::{net::TcpListener, task::JoinHandle};
use tracing_subscriber::fmt::MakeWriter;
use uuid::Uuid;

const OPERATOR: &str = "made-up-operator@made-up-ops.example";
const SECOND_OPERATOR: &str = "made-up-oncall@made-up-ops.example";
const FROM: &str = "Made-up Router <made-up-alerts@alerts.example>";
const API_KEY: &str = "re_made_up_test_key_0123456789";

/// What the mock does with the next new mail (a request whose key it has not seen).
#[derive(Debug, Clone, Copy)]
enum Step {
    /// Answers this status; a 2xx sends the mail.
    Status(u16),
    /// Sends the mail but answers only after this long (past the client's time-out).
    SendThenStall(Duration),
}

#[derive(Debug, Clone)]
struct Request {
    headers: HeaderMap,
    body: Value,
}

impl Request {
    fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .map(|value| value.to_str().unwrap().to_string())
    }
}

#[derive(Default)]
struct MockState {
    requests: Vec<Request>,
    script: VecDeque<Step>,
    /// Idempotency key -> the body of the mail sent under it.
    sent: HashMap<String, Value>,
}

struct MockResend {
    url: String,
    state: Arc<Mutex<MockState>>,
    server: JoinHandle<()>,
}

impl MockResend {
    async fn start(script: &[Step]) -> Self {
        async fn emails(
            State(state): State<Arc<Mutex<MockState>>>,
            headers: HeaderMap,
            body: Bytes,
        ) -> (StatusCode, String) {
            let body = serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null);
            let key = headers
                .get("idempotency-key")
                .and_then(|value| value.to_str().ok())
                .map(ToString::to_string);
            let step = {
                let mut state = state.lock().unwrap();
                state.requests.push(Request {
                    headers: headers.clone(),
                    body: body.clone(),
                });
                if headers
                    .get("authorization")
                    .and_then(|value| value.to_str().ok())
                    != Some(format!("Bearer {API_KEY}").as_str())
                {
                    return (StatusCode::UNAUTHORIZED, "{}".to_string());
                }
                if let Some(key) = &key
                    && let Some(first) = state.sent.get(key)
                {
                    // Resend answers a repeated key with the first result, or 409 when the
                    // body differs.
                    return if *first == body {
                        (StatusCode::OK, format!(r#"{{"id":"{key}"}}"#))
                    } else {
                        (StatusCode::CONFLICT, "{}".to_string())
                    };
                }
                let step = state.script.pop_front().unwrap_or(Step::Status(200));
                let sends = match step {
                    Step::Status(status) => (200..300).contains(&status),
                    Step::SendThenStall(_) => true,
                };
                if sends {
                    let key = key.clone().unwrap_or_else(|| Uuid::new_v4().to_string());
                    state.sent.insert(key, body);
                }
                step
            };
            match step {
                Step::Status(status) => (
                    StatusCode::from_u16(status).unwrap(),
                    r#"{"id":"made-up-email-id"}"#.to_string(),
                ),
                Step::SendThenStall(stall) => {
                    tokio::time::sleep(stall).await;
                    (StatusCode::OK, r#"{"id":"made-up-email-id"}"#.to_string())
                }
            }
        }

        let state = Arc::new(Mutex::new(MockState {
            script: script.iter().copied().collect(),
            ..MockState::default()
        }));
        let router = Router::new()
            .route("/emails", post(emails))
            .with_state(Arc::clone(&state));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/emails", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Self { url, state, server }
    }

    fn requests(&self) -> Vec<Request> {
        self.state.lock().unwrap().requests.clone()
    }

    fn sent(&self) -> HashMap<String, Value> {
        self.state.lock().unwrap().sent.clone()
    }

    fn stop(self) {
        self.server.abort();
    }
}

fn email_config(api_url: &str) -> AlertEmailConfig {
    AlertEmailConfig {
        to: vec![OPERATOR.to_string(), SECOND_OPERATOR.to_string()],
        from: FROM.to_string(),
        api_key: API_KEY.to_string(),
        api_url: api_url.to_string(),
        test_marker: None,
    }
}

fn config_with_email(api_url: &str) -> IntelConfig {
    let mut config = intel_config();
    config.alert_email = Some(email_config(api_url));
    config
}

async fn app_with(config: IntelConfig) -> TestApp {
    spawn_app(AppOptions {
        intel_config: Some(config),
        ..AppOptions::default()
    })
    .await
}

/// The delivery client's settings (time-out, no redirects), with a short time-out for tests.
fn client(timeout: Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// Adds to today's sender numbers (the recorder may have written the row already).
async fn seed_today(
    db: &TestDb,
    domain: &str,
    sent: i64,
    delivered: i64,
    hard: i64,
    complaints: i64,
) {
    sqlx::query(
        r#"
        INSERT INTO intel_sender_daily (sender_domain, day, sent, delivered, hard_bounces, complaints)
        VALUES ($1, (now() AT TIME ZONE 'utc')::date, $2, $3, $4, $5)
        ON CONFLICT (sender_domain, day) DO UPDATE SET
            sent = intel_sender_daily.sent + EXCLUDED.sent,
            delivered = intel_sender_daily.delivered + EXCLUDED.delivered,
            hard_bounces = intel_sender_daily.hard_bounces + EXCLUDED.hard_bounces,
            complaints = intel_sender_daily.complaints + EXCLUDED.complaints
        "#,
    )
    .bind(domain)
    .bind(sent)
    .bind(delivered)
    .bind(hard)
    .bind(complaints)
    .execute(&db.pool)
    .await
    .unwrap();
}

async fn check(intel: &Intel, client: &reqwest::Client) -> usize {
    health::run_alert_check(intel, client, ROUTER_SECRET, OffsetDateTime::now_utc())
        .await
        .unwrap()
}

/// As if `ALERT_RETRY_AFTER_MINUTES` had passed since the last attempt.
async fn retry_is_due(db: &TestDb) {
    sqlx::query(
        "UPDATE intel_health_alerts SET email_attempted_at = email_attempted_at - interval '5 minutes', notify_attempted_at = notify_attempted_at - interval '5 minutes'",
    )
    .execute(&db.pool)
    .await
    .unwrap();
}

async fn alert_id(db: &TestDb, domain: &str) -> Uuid {
    sqlx::query_scalar::<_, Uuid>("SELECT id FROM intel_health_alerts WHERE sender_domain = $1")
        .bind(domain)
        .fetch_one(&db.pool)
        .await
        .unwrap()
}

async fn emailed(db: &TestDb) -> i64 {
    db.count("SELECT count(*) FROM intel_health_alerts WHERE emailed_at IS NOT NULL")
        .await
}

#[tokio::test]
async fn a_confirmed_send_happens_once_and_carries_the_idempotency_key() {
    let resend = MockResend::start(&[]).await;
    let app = app_with(config_with_email(&resend.url)).await;
    let intel = app.intel.clone().unwrap();
    let client = client(Duration::from_secs(5));
    seed_today(&app.db, "bouncy.example", 100, 96, 4, 0).await;
    seed_today(&app.db, "fine.example", 100, 98, 2, 0).await;

    assert_eq!(check(&intel, &client).await, 1);
    let id = alert_id(&app.db, "bouncy.example").await;
    let requests = resend.requests();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.header("idempotency-key"), Some(id.to_string()));
    assert_eq!(
        request.header("authorization"),
        Some(format!("Bearer {API_KEY}"))
    );
    assert_eq!(
        request.header("content-type").as_deref(),
        Some("application/json")
    );
    assert!(
        request
            .header("user-agent")
            .unwrap()
            .starts_with("resend-router/")
    );
    assert_eq!(request.body["from"], FROM);
    assert_eq!(
        request.body["to"],
        serde_json::json!([OPERATOR, SECOND_OPERATOR])
    );
    assert_eq!(
        request.body["subject"],
        "Sending health: bouncy.example hard bounces 4% (7 days)"
    );
    assert_eq!(
        request.body["tags"],
        serde_json::json!([{ "name": "resend_router", "value": "sending_health_alert" }])
    );
    assert_eq!(emailed(&app.db).await, 1);

    // Later ticks, due or not, and another raise the same day: nothing more.
    assert_eq!(check(&intel, &client).await, 0);
    retry_is_due(&app.db).await;
    assert_eq!(check(&intel, &client).await, 0);
    assert_eq!(resend.requests().len(), 1, "no repeat");
    assert_eq!(resend.sent().len(), 1);

    resend.stop();
    app.cleanup().await;
}

#[tokio::test]
async fn a_server_error_is_retried_later_and_then_confirmed() {
    let resend = MockResend::start(&[Step::Status(500)]).await;
    let app = app_with(config_with_email(&resend.url)).await;
    let intel = app.intel.clone().unwrap();
    let client = client(Duration::from_secs(5));
    seed_today(&app.db, "bouncy.example", 100, 96, 4, 0).await;

    assert_eq!(check(&intel, &client).await, 1);
    assert_eq!(resend.requests().len(), 1);
    assert_eq!(emailed(&app.db).await, 0, "a 500 is not a confirmation");
    assert_eq!(
        app.db
            .count("SELECT count(*) FROM intel_health_alerts WHERE email_attempted_at IS NOT NULL")
            .await,
        1
    );

    // Not before the alert retry is due: no tighter loop than the webhook's.
    check(&intel, &client).await;
    assert_eq!(resend.requests().len(), 1, "retried too early");

    retry_is_due(&app.db).await;
    check(&intel, &client).await;
    let requests = resend.requests();
    assert_eq!(requests.len(), 2);
    let id = alert_id(&app.db, "bouncy.example").await.to_string();
    for request in &requests {
        assert_eq!(
            request.header("idempotency-key").as_deref(),
            Some(id.as_str())
        );
    }
    assert_eq!(
        requests[0].body, requests[1].body,
        "the same mail each time"
    );
    assert_eq!(emailed(&app.db).await, 1);

    retry_is_due(&app.db).await;
    check(&intel, &client).await;
    assert_eq!(resend.requests().len(), 2, "confirmed: never again");
    assert_eq!(resend.sent().len(), 1);

    resend.stop();
    app.cleanup().await;
}

#[tokio::test]
async fn a_restart_between_attempts_does_not_duplicate() {
    // Resend sends the mail, but its answer comes after the client's time-out.
    let resend = MockResend::start(&[Step::SendThenStall(Duration::from_secs(3))]).await;
    let config = config_with_email(&resend.url);
    let app = app_with(config.clone()).await;
    let first_process = app.intel.clone().unwrap();
    let client = client(Duration::from_millis(500));
    seed_today(&app.db, "bouncy.example", 100, 96, 4, 0).await;

    assert_eq!(check(&first_process, &client).await, 1);
    assert_eq!(resend.requests().len(), 1);
    assert_eq!(resend.sent().len(), 1, "Resend sent it");
    assert_eq!(emailed(&app.db).await, 0, "but the router never heard back");

    // A new process on the same database: it waits for the retry, then sends with the same
    // key, and Resend answers the first result without a second mail.
    let second_process = Intel::new(
        &config,
        app.db.intel_pool(2).await,
        app.dns.clone() as Arc<dyn MailDns>,
    );
    check(&second_process, &client).await;
    assert_eq!(resend.requests().len(), 1, "retried too early");
    retry_is_due(&app.db).await;
    check(&second_process, &client).await;
    let requests = resend.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[0].header("idempotency-key"),
        requests[1].header("idempotency-key")
    );
    assert_eq!(resend.sent().len(), 1, "one mail");
    assert_eq!(emailed(&app.db).await, 1);

    // And a process started after the confirmation sends nothing.
    let third_process = Intel::new(
        &config,
        app.db.intel_pool(2).await,
        app.dns.clone() as Arc<dyn MailDns>,
    );
    retry_is_due(&app.db).await;
    check(&third_process, &client).await;
    assert_eq!(resend.requests().len(), 2);

    second_process.pool.close().await;
    third_process.pool.close().await;
    resend.stop();
    app.cleanup().await;
}

#[tokio::test]
async fn nothing_is_sent_when_the_feature_is_off_or_half_configured() {
    let resend = MockResend::start(&[]).await;
    let client = client(Duration::from_secs(5));

    // Off: no alert-email variables at all.
    let app = app_with(intel_config()).await;
    let intel = app.intel.clone().unwrap();
    seed_today(&app.db, "bouncy.example", 100, 96, 4, 0).await;
    assert_eq!(check(&intel, &client).await, 1, "the alert is still raised");
    retry_is_due(&app.db).await;
    check(&intel, &client).await;
    assert_eq!(
        app.db
            .count("SELECT count(*) FROM intel_health_alerts WHERE email_attempted_at IS NOT NULL")
            .await,
        0
    );
    app.cleanup().await;

    // Half-configured (no API key): the configuration still loads, intelligence is on, and
    // alert mail is off.
    let variables = HashMap::from([
        (
            "DATABASE_URL",
            "postgres://made-up:made-up@127.0.0.1:1/none",
        ),
        ("RESEND_WEBHOOK_SECRET", "whsec_bWFkZS11cC1rZXk="),
        ("ROUTER_SIGNING_SECRET", ROUTER_SECRET),
        (
            "DESTINATIONS_JSON",
            r#"[{"name":"main","url":"https://made-up.example/hook","from_domains":["made-up.example"]}]"#,
        ),
        ("INTEL_HASH_KEY", "made-up-intel-hash-key-0123456789abcdef"),
        ("ALERT_EMAIL_TO", OPERATOR),
        ("ALERT_EMAIL_FROM", FROM),
    ]);
    let (config, problems) =
        Config::from_lookup(&|key| variables.get(key).map(ToString::to_string))
            .expect("the router still starts");
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert_eq!(problems[0].variable, "ALERT_RESEND_API_KEY");
    let parsed = config.intel.unwrap();
    assert!(parsed.alert_email.is_none());

    let mut half = intel_config();
    half.alert_email = parsed.alert_email;
    let app = app_with(half).await;
    let intel = app.intel.clone().unwrap();
    seed_today(&app.db, "bouncy.example", 100, 96, 4, 0).await;
    assert_eq!(check(&intel, &client).await, 1);
    retry_is_due(&app.db).await;
    check(&intel, &client).await;
    assert_eq!(resend.requests().len(), 0, "nothing sent");

    resend.stop();
    app.cleanup().await;
}

#[tokio::test]
async fn the_body_holds_the_numbers_and_none_of_the_forbidden_things() {
    let resend = MockResend::start(&[]).await;
    let app = app_with(config_with_email(&resend.url)).await;
    let intel = app.intel.clone().unwrap();
    let client = client(Duration::from_secs(5));
    // Real mail of the domain, with an address and a subject that must not leak, plus counts.
    let recipient = "very.distinctive.person@customer.example";
    app.send_event(
        "email.sent",
        "Bouncy <news@bouncy.example>",
        recipient,
        None,
    )
    .await;
    app.send_event(
        "email.bounced",
        "Bouncy <news@bouncy.example>",
        recipient,
        Some("Permanent"),
    )
    .await;
    seed_today(&app.db, "bouncy.example", 119, 115, 4, 0).await;

    assert_eq!(check(&intel, &client).await, 1);
    let requests = resend.requests();
    assert_eq!(requests.len(), 1);
    let body = &requests[0].body;
    let subject = body["subject"].as_str().unwrap();
    let text = body["text"].as_str().unwrap();
    assert_eq!(
        subject,
        "Sending health: bouncy.example hard bounces 4.17% (7 days)"
    );
    let today = OffsetDateTime::now_utc().date();
    let first_day = today - time::Duration::days(6);
    for expected in [
        "Domain:        bouncy.example".to_string(),
        format!("Window:        7 UTC days, {first_day} to {today}"),
        "Sends:         120".to_string(),
        "Hard bounces:  5 (4.17%; alert above 2%)".to_string(),
        "Complaints:    0 (0%; alert above 0.05%)".to_string(),
        "Resend may pause sending for the whole account".to_string(),
        format!("Alert {}", alert_id(&app.db, "bouncy.example").await),
    ] {
        assert!(text.contains(&expected), "missing {expected:?} in:\n{text}");
    }

    // Plain text only, and no address, message content, link or key anywhere in the mail.
    let fields = body.as_object().unwrap();
    let mut keys = fields.keys().map(String::as_str).collect::<Vec<_>>();
    keys.sort_unstable();
    assert_eq!(keys, ["from", "subject", "tags", "text", "to"]);
    for forbidden in [
        "@",
        "very.distinctive",
        "customer.example",
        "Made-up subject",
        "made-up bounce message",
        "http",
        "www.",
        "<",
        "re_made_up",
        "made-up-ops",
    ] {
        assert!(!subject.contains(forbidden), "subject has {forbidden:?}");
        assert!(!text.contains(forbidden), "text has {forbidden:?}");
    }

    resend.stop();
    app.cleanup().await;
}

#[tokio::test]
async fn webhook_and_email_together_both_fire() {
    let resend = MockResend::start(&[]).await;
    let capture = spawn_capture().await;
    let mut config = config_with_email(&resend.url);
    config.alert_webhook_url = Some(capture.url.clone());
    let app = app_with(config).await;
    let intel = app.intel.clone().unwrap();
    let client = client(Duration::from_secs(5));
    seed_today(&app.db, "bouncy.example", 100, 96, 4, 0).await;

    assert_eq!(check(&intel, &client).await, 1);
    let posted = capture.wait_for(1).await;
    let id = alert_id(&app.db, "bouncy.example").await.to_string();
    let webhook: Value = serde_json::from_slice(&posted[0].body).unwrap();
    assert_eq!(webhook["id"], id.as_str());
    let mails = resend.requests();
    assert_eq!(mails.len(), 1);
    assert_eq!(
        mails[0].header("idempotency-key").as_deref(),
        Some(id.as_str())
    );
    assert_eq!(
        app.db
            .count("SELECT count(*) FROM intel_health_alerts WHERE notified_at IS NOT NULL AND emailed_at IS NOT NULL")
            .await,
        1
    );

    retry_is_due(&app.db).await;
    check(&intel, &client).await;
    assert_eq!(capture.received.lock().unwrap().len(), 1);
    assert_eq!(resend.requests().len(), 1);

    capture.stop();
    resend.stop();
    app.cleanup().await;
}

#[tokio::test]
async fn a_failing_webhook_and_a_failing_mail_do_not_hold_each_other_back() {
    // The webhook has nobody listening; the mail goes out.
    let resend = MockResend::start(&[Step::Status(500)]).await;
    let mut config = config_with_email(&resend.url);
    config.alert_webhook_url = Some("http://127.0.0.1:9/unused".to_string());
    let app = app_with(config).await;
    let intel = app.intel.clone().unwrap();
    let client = client(Duration::from_secs(5));
    seed_today(&app.db, "bouncy.example", 100, 96, 4, 0).await;
    let capture = spawn_capture().await;

    // First tick: both fail, and both are tried.
    check(&intel, &client).await;
    assert_eq!(resend.requests().len(), 1);
    // Second (due) tick: the mail is confirmed while the webhook still fails.
    retry_is_due(&app.db).await;
    check(&intel, &client).await;
    assert_eq!(emailed(&app.db).await, 1);
    assert_eq!(
        app.db
            .count("SELECT count(*) FROM intel_health_alerts WHERE notified_at IS NOT NULL")
            .await,
        0
    );

    // The webhook comes back: it is delivered, and the mail is not sent again.
    let mut config = config_with_email(&resend.url);
    config.alert_webhook_url = Some(capture.url.clone());
    let restarted = Intel::new(
        &config,
        app.db.intel_pool(2).await,
        app.dns.clone() as Arc<dyn MailDns>,
    );
    retry_is_due(&app.db).await;
    check(&restarted, &client).await;
    capture.wait_for(1).await;
    assert_eq!(resend.requests().len(), 2);
    assert_eq!(resend.sent().len(), 1);

    restarted.pool.close().await;
    capture.stop();
    resend.stop();
    app.cleanup().await;
}

/// A webhook body for a mail from `from` to `to`, carrying the alert-mail tag.
fn tagged(event_type: &str, from: &str, to: &str, bounce: Option<&str>) -> Vec<u8> {
    let mut body: Value =
        serde_json::from_slice(&common::event_body(event_type, from, to, bounce)).unwrap();
    body["data"]["tags"] = serde_json::json!({ "resend_router": "sending_health_alert" });
    serde_json::to_vec(&body).unwrap()
}

async fn facts_from(app: &TestApp, signal: &str) -> i64 {
    app.db
        .count(&format!(
            "SELECT count(*) FROM intel_facts WHERE sender_domain = 'alerts.example' AND signal = '{signal}'"
        ))
        .await
}

#[tokio::test]
async fn the_alert_mail_own_events_leave_no_fact_and_raise_no_alert() {
    let resend = MockResend::start(&[]).await;
    let app = app_with(config_with_email(&resend.url)).await;
    let intel = app.intel.clone().unwrap();
    let client = client(Duration::from_secs(5));

    // The alert mail's events come back through the webhook, tagged, from the configured From
    // to the configured recipients: 25 sends and 5 hard bounces would be far above the
    // thresholds.
    for index in 0..25 {
        let status = app
            .post_webhook(
                &format!("msg_alert_sent_{index}"),
                &tagged("email.sent", FROM, OPERATOR, None),
            )
            .await;
        assert!(status.is_success());
    }
    for index in 0..5 {
        app.post_webhook(
            &format!("msg_alert_bounce_{index}"),
            &tagged("email.bounced", FROM, SECOND_OPERATOR, Some("Permanent")),
        )
        .await;
    }
    assert_eq!(app.db.count("SELECT count(*) FROM intel_facts").await, 0);
    assert_eq!(
        app.db
            .count("SELECT count(*) FROM intel_sender_daily WHERE sender_domain = 'alerts.example'")
            .await,
        0
    );
    assert_eq!(
        app.db.count("SELECT count(*) FROM intel_addresses").await,
        0
    );
    assert_eq!(
        check(&intel, &client).await,
        0,
        "no alert from the alert mail"
    );
    assert_eq!(resend.requests().len(), 0);

    resend.stop();
    app.cleanup().await;
}

/// The tag alone proves nothing: a tagged bounce from another address, from the configured
/// From to an address outside the list, or with alert email off, is an ordinary event.
#[tokio::test]
async fn a_tagged_event_that_is_not_the_alert_mail_is_counted() {
    let resend = MockResend::start(&[]).await;
    let app = app_with(config_with_email(&resend.url)).await;

    // Another sender on the same domain, tagged.
    app.post_webhook(
        "msg_tagged_other_sender",
        &tagged(
            "email.bounced",
            "News <news@alerts.example>",
            OPERATOR,
            Some("Permanent"),
        ),
    )
    .await;
    assert_eq!(facts_from(&app, "hard_bounce").await, 1);

    // The configured From, tagged, to an address that is not in ALERT_EMAIL_TO.
    app.post_webhook(
        "msg_tagged_outside_list",
        &tagged(
            "email.bounced",
            FROM,
            "made-up-customer@customer.example",
            Some("Permanent"),
        ),
    )
    .await;
    assert_eq!(facts_from(&app, "hard_bounce").await, 2);
    assert_eq!(
        app.db
            .count("SELECT count(*) FROM intel_addresses WHERE domain = 'customer.example'")
            .await,
        1,
        "and learned from"
    );

    // The same untagged mail is ordinary too.
    app.send_event("email.sent", FROM, OPERATOR, None).await;
    assert_eq!(facts_from(&app, "sent").await, 1);
    resend.stop();
    app.cleanup().await;

    // Alert email off: even the exact alert-mail shape is counted.
    let app = app_with(intel_config()).await;
    app.post_webhook(
        "msg_tagged_feature_off",
        &tagged("email.bounced", FROM, OPERATOR, Some("Permanent")),
    )
    .await;
    assert_eq!(facts_from(&app, "hard_bounce").await, 1);
    app.cleanup().await;
}

/// The router's own alert mail is never forwarded: stored as received, no delivery, even with
/// a destination for its From domain and a catch-all. Ordinary mail from that domain routes.
#[tokio::test]
async fn the_alert_mail_events_are_kept_but_never_forwarded() {
    let resend = MockResend::start(&[]).await;
    let mut catch_all = common::destination("everything", "http://127.0.0.1:9/unused", "x.example");
    catch_all.from_domains.clear();
    catch_all.catch_all = true;
    let app = spawn_app(AppOptions {
        destinations: vec![
            common::destination("by-from", "http://127.0.0.1:9/unused", "alerts.example"),
            catch_all,
        ],
        intel_config: Some(config_with_email(&resend.url)),
        ..AppOptions::default()
    })
    .await;

    for (index, (event_type, bounce)) in [
        ("email.sent", None),
        ("email.delivered", None),
        ("email.bounced", Some("Permanent")),
        ("email.complained", None),
    ]
    .into_iter()
    .enumerate()
    {
        let status = app
            .post_webhook(
                &format!("msg_own_alert_{index}"),
                &tagged(event_type, FROM, OPERATOR, bounce),
            )
            .await;
        assert_eq!(status.as_u16(), 202, "{event_type}");
    }
    // A replay is a duplicate, as for any stored event.
    app.post_webhook(
        "msg_own_alert_0",
        &tagged("email.sent", FROM, OPERATOR, None),
    )
    .await;
    assert_eq!(
        app.db
            .count("SELECT count(*) FROM webhook_events WHERE matched_destination_count = 0")
            .await,
        4,
        "stored as received"
    );
    assert_eq!(
        app.db.count("SELECT count(*) FROM delivery_jobs").await,
        0,
        "nothing forwarded"
    );

    // Ordinary mail from the same From domain (another sender, tagged or not, or the alert
    // sender to someone else) routes to both destinations.
    for (index, body) in [
        tagged("email.sent", "News <news@alerts.example>", OPERATOR, None),
        common::event_body("email.sent", FROM, OPERATOR, None),
        tagged(
            "email.sent",
            FROM,
            "made-up-customer@customer.example",
            None,
        ),
    ]
    .iter()
    .enumerate()
    {
        let status = app
            .post_webhook(&format!("msg_ordinary_{index}"), body)
            .await;
        assert_eq!(status.as_u16(), 202);
    }
    assert_eq!(
        app.db.count("SELECT count(*) FROM delivery_jobs").await,
        6,
        "three events, two destinations each"
    );

    resend.stop();
    app.cleanup().await;
}

/// Log lines written while the guard lives, on this test's thread (the app's tasks included:
/// `#[tokio::test]` runs everything on one thread).
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl Logs {
    fn capture() -> (Self, tracing::subscriber::DefaultGuard) {
        let logs = Self::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(logs.clone())
            .finish();
        (logs, tracing::subscriber::set_default(subscriber))
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl Write for Logs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Logs {
    type Writer = Logs;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn config_with_test(api_url: &str, marker: &str) -> IntelConfig {
    let mut config = config_with_email(api_url);
    config.alert_email.as_mut().unwrap().test_marker = Some(marker.to_string());
    config
}

async fn test_mail(
    intel: &Intel,
    client: &reqwest::Client,
    state: &mut AlertMailState,
    at: Instant,
) {
    health::run_alert_test(intel, client, state, at)
        .await
        .unwrap();
}

async fn recorded_markers(db: &TestDb) -> i64 {
    db.count("SELECT count(*) FROM intel_alert_email_tests")
        .await
}

#[tokio::test]
async fn the_test_mail_is_sent_once_per_marker_across_starts() {
    let resend = MockResend::start(&[]).await;
    let config = config_with_test(&resend.url, "2026-12-03");
    let app = app_with(config.clone()).await;
    let first_start = app.intel.clone().unwrap();
    let client = client(Duration::from_secs(5));
    let mut state = AlertMailState::default();
    let now = Instant::now();

    test_mail(&first_start, &client, &mut state, now).await;
    let requests = resend.requests();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(
        request.header("idempotency-key").as_deref(),
        Some("alert-test-2026-12-03")
    );
    assert_eq!(
        request.header("authorization"),
        Some(format!("Bearer {API_KEY}"))
    );
    assert_eq!(
        request.body["subject"],
        "Sending health alerts are set up (test)"
    );
    assert_eq!(request.body["from"], FROM);
    assert_eq!(
        request.body["to"],
        serde_json::json!([OPERATOR, SECOND_OPERATOR])
    );
    assert_eq!(
        request.body["tags"],
        serde_json::json!([{ "name": "resend_router", "value": "sending_health_alert" }])
    );
    let text = request.body["text"].as_str().unwrap();
    assert_eq!(text.lines().count(), 3, "{text}");
    assert!(text.starts_with("This is a test mail from resend-router"));
    assert!(text.contains("2026-12-03") && text.contains("above 2%"));
    assert!(!text.contains('@') && !text.contains("http"), "{text}");
    assert_eq!(recorded_markers(&app.db).await, 1);

    // Later ticks of the same process: nothing.
    test_mail(
        &first_start,
        &client,
        &mut state,
        now + Duration::from_secs(600),
    )
    .await;
    // A second start with the same marker: nothing.
    let second_start = Intel::new(
        &config,
        app.db.intel_pool(2).await,
        app.dns.clone() as Arc<dyn MailDns>,
    );
    test_mail(
        &second_start,
        &client,
        &mut AlertMailState::default(),
        Instant::now(),
    )
    .await;
    assert_eq!(resend.requests().len(), 1, "sent once");

    // A new marker sends again.
    let new_marker = config_with_test(&resend.url, "2026-12-04");
    let third_start = Intel::new(
        &new_marker,
        app.db.intel_pool(2).await,
        app.dns.clone() as Arc<dyn MailDns>,
    );
    test_mail(
        &third_start,
        &client,
        &mut AlertMailState::default(),
        Instant::now(),
    )
    .await;
    let requests = resend.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[1].header("idempotency-key").as_deref(),
        Some("alert-test-2026-12-04")
    );
    assert_eq!(recorded_markers(&app.db).await, 2);

    second_start.pool.close().await;
    third_start.pool.close().await;
    resend.stop();
    app.cleanup().await;
}

#[tokio::test]
async fn no_test_mail_without_the_three_variables() {
    let resend = MockResend::start(&[]).await;
    // The marker alone is a configuration problem and changes nothing else.
    let variables = HashMap::from([
        (
            "DATABASE_URL",
            "postgres://made-up:made-up@127.0.0.1:1/none",
        ),
        ("RESEND_WEBHOOK_SECRET", "whsec_bWFkZS11cC1rZXk="),
        ("ROUTER_SIGNING_SECRET", ROUTER_SECRET),
        (
            "DESTINATIONS_JSON",
            r#"[{"name":"main","url":"https://made-up.example/hook","from_domains":["made-up.example"]}]"#,
        ),
        ("INTEL_HASH_KEY", "made-up-intel-hash-key-0123456789abcdef"),
        ("ALERT_EMAIL_TEST", "2026-12-03"),
    ]);
    let (config, problems) =
        Config::from_lookup(&|key| variables.get(key).map(ToString::to_string))
            .expect("the router still starts");
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert_eq!(problems[0].variable, "ALERT_EMAIL_TEST");
    assert!(config.intel.unwrap().alert_email.is_none());

    let app = app_with(intel_config()).await;
    let intel = app.intel.clone().unwrap();
    test_mail(
        &intel,
        &client(Duration::from_secs(5)),
        &mut AlertMailState::default(),
        Instant::now(),
    )
    .await;
    assert_eq!(resend.requests().len(), 0);
    assert_eq!(recorded_markers(&app.db).await, 0);

    resend.stop();
    app.cleanup().await;
}

#[tokio::test]
async fn a_refused_test_mail_warns_records_nothing_and_gives_up_after_five_retries() {
    let resend = MockResend::start(&[]).await;
    // A revoked key: the mock answers 401.
    let mut config = config_with_test(&resend.url, "2026-12-03");
    let revoked = "re_made_up_revoked_key_0123456789";
    config.alert_email.as_mut().unwrap().api_key = revoked.to_string();
    let (logs, _guard) = Logs::capture();
    let app = app_with(config).await;
    let intel = app.intel.clone().unwrap();
    let client = client(Duration::from_secs(5));
    let mut state = AlertMailState::default();
    let start = Instant::now();

    test_mail(&intel, &client, &mut state, start).await;
    assert_eq!(resend.requests().len(), 1);
    assert_eq!(recorded_markers(&app.db).await, 0, "no record");
    let text = logs.text();
    let warn = text
        .lines()
        .find(|line| line.contains("alert test email failed"))
        .expect("the warn");
    assert!(
        warn.contains("WARN") && warn.contains("status=401"),
        "{warn}"
    );
    assert!(warn.contains("refused: key or sender"), "{warn}");

    // Not before the 4-minute schedule; then at most 5 retries.
    test_mail(&intel, &client, &mut state, start + Duration::from_secs(60)).await;
    assert_eq!(resend.requests().len(), 1);
    for retry in 1..=7 {
        test_mail(
            &intel,
            &client,
            &mut state,
            start + Duration::from_secs(300 * retry),
        )
        .await;
    }
    assert_eq!(resend.requests().len(), 6, "one try and five retries");
    assert_eq!(recorded_markers(&app.db).await, 0);
    let text = logs.text();
    assert_eq!(text.matches("alert test email failed").count(), 6);
    assert_eq!(text.matches("alert test email given up").count(), 1);
    for secret in [revoked, OPERATOR, SECOND_OPERATOR, "made-up-alerts"] {
        assert!(!text.contains(secret), "the log shows {secret}");
    }

    resend.stop();
    app.cleanup().await;
}
