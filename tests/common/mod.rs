//! Shared test harness. Needs `TEST_DATABASE_URL`; every test gets a schema of its own.
//! All secrets here are made up for the tests.
#![allow(dead_code)]

use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use base64::{Engine as _, engine::general_purpose};
use hmac::{Hmac, Mac};
use resend_router::{
    config::{Config, DestinationConfig, DestinationSecrets, IntelClientConfig, IntelConfig},
    db::Db,
    intel::{
        Intel,
        dns::{DnsLookupError, LookupFuture, MailDns, MailRecords},
        recorder::Recorder,
    },
    web,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use time::OffsetDateTime;
use tokio::{net::TcpListener, task::JoinHandle};
use uuid::Uuid;

pub const RESEND_KEY: &[u8] = b"made-up-resend-webhook-key-for-tests";
pub const ROUTER_SECRET: &str = "made-up-router-signing-secret-0123456789";
pub const HASH_KEY: &[u8] = b"made-up-intel-hash-key-0123456789abcdef";
pub const CLIENT_NAME: &str = "test-product";
pub const CLIENT_TOKEN: &str = "made-up-client-token";

type HmacSha256 = Hmac<Sha256>;

pub fn resend_secret() -> String {
    format!("whsec_{}", general_purpose::STANDARD.encode(RESEND_KEY))
}

pub struct TestDb {
    pub pool: PgPool,
    pub options: PgConnectOptions,
    pub schema: String,
    url: String,
}

impl TestDb {
    pub async fn new() -> Self {
        let url = std::env::var("TEST_DATABASE_URL").expect(
            "TEST_DATABASE_URL must point at a Postgres database these tests may create schemas in",
        );
        let schema = format!("t_{}", Uuid::new_v4().simple());
        let admin = PgPool::connect(&url)
            .await
            .expect("connect to TEST_DATABASE_URL");
        sqlx::query(&format!("CREATE SCHEMA {schema}"))
            .execute(&admin)
            .await
            .unwrap();
        admin.close().await;

        let options = url
            .parse::<PgConnectOptions>()
            .unwrap()
            .options([("search_path", schema.as_str())]);
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect_with(options.clone())
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();

        Self {
            pool,
            options,
            schema,
            url,
        }
    }

    /// Creates the intelligence tables, as the router does when intelligence is enabled.
    pub async fn with_intel_schema(self) -> Self {
        resend_router::intel::schema::apply(&self.pool)
            .await
            .unwrap();
        self
    }

    /// A pool like the router's intelligence pool (with its session limits).
    pub async fn intel_pool(&self, max_connections: u32) -> PgPool {
        PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(Duration::from_secs(2))
            .connect_with(resend_router::intel::with_session_limits(
                self.options.clone(),
            ))
            .await
            .unwrap()
    }

    pub async fn extra_pool(&self, max_connections: u32) -> PgPool {
        PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(Duration::from_secs(2))
            .connect_with(self.options.clone())
            .await
            .unwrap()
    }

    pub async fn cleanup(self) {
        self.pool.close().await;
        let admin = PgPool::connect(&self.url).await.unwrap();
        sqlx::query(&format!("DROP SCHEMA {} CASCADE", self.schema))
            .execute(&admin)
            .await
            .unwrap();
        admin.close().await;
    }

    pub async fn count(&self, sql: &str) -> i64 {
        sqlx::query_scalar::<_, i64>(sql)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }
}

#[derive(Debug, Clone)]
pub enum StubAnswer {
    Records(MailRecords),
    Fail,
    Hang,
    /// The records, after this long.
    Slow(Duration, MailRecords),
    /// Panics when called: for verdicts that must not look up.
    Panic,
}

/// DNS stub: answers per domain, healthy records otherwise; counts lookups.
pub struct StubDns {
    answers: Mutex<HashMap<String, StubAnswer>>,
    pub lookups: AtomicUsize,
    /// The domains looked up, in order.
    pub calls: Mutex<Vec<String>>,
}

impl StubDns {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(HashMap::new()),
            lookups: AtomicUsize::new(0),
            calls: Mutex::new(Vec::new()),
        })
    }

    pub fn set(&self, domain: &str, answer: StubAnswer) {
        self.answers
            .lock()
            .unwrap()
            .insert(domain.to_string(), answer);
    }

    pub fn lookup_count(&self) -> usize {
        self.lookups.load(Ordering::SeqCst)
    }
}

impl MailDns for StubDns {
    fn lookup<'a>(&'a self, domain: &'a str) -> LookupFuture<'a> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        self.calls.lock().unwrap().push(domain.to_string());
        let answer = self
            .answers
            .lock()
            .unwrap()
            .get(domain)
            .cloned()
            .unwrap_or_else(|| StubAnswer::Records(healthy_records(domain)));
        if matches!(answer, StubAnswer::Panic) {
            panic!("the resolver was called for {domain}");
        }
        Box::pin(async move {
            match answer {
                StubAnswer::Records(records) => Ok(records),
                StubAnswer::Slow(delay, records) => {
                    tokio::time::sleep(delay).await;
                    Ok(records)
                }
                StubAnswer::Panic => unreachable!(),
                StubAnswer::Fail => Err(DnsLookupError::Failed("stub failure".to_string())),
                StubAnswer::Hang => {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    Err(DnsLookupError::Failed("stub hang".to_string()))
                }
            }
        })
    }
}

pub fn healthy_records(domain: &str) -> MailRecords {
    MailRecords {
        domain_exists: Some(true),
        mx_hosts: Some(vec![format!("mx1.{domain}"), format!("mx2.{domain}")]),
        mx_count: 2,
        null_mx: false,
        mx_resolves: Some(true),
        has_address: Some(true),
        spf: Some(Some("v=spf1 include:_spf.example.net ~all".to_string())),
    }
}

pub fn throwaway_records(domain: &str) -> MailRecords {
    MailRecords {
        domain_exists: Some(true),
        mx_hosts: Some(vec![format!("mail.{domain}")]),
        mx_count: 1,
        null_mx: false,
        mx_resolves: Some(true),
        has_address: Some(false),
        spf: Some(Some("v=spf1 ip4:192.0.2.10 -all".to_string())),
    }
}

/// NXDOMAIN on every query.
pub fn missing_domain_records() -> MailRecords {
    MailRecords {
        domain_exists: Some(false),
        mx_hosts: Some(vec![]),
        mx_count: 0,
        null_mx: false,
        mx_resolves: Some(false),
        has_address: Some(false),
        spf: Some(None),
    }
}

pub fn destination(name: &str, url: &str, from_domain: &str) -> DestinationConfig {
    DestinationConfig {
        name: name.to_string(),
        url: url.to_string(),
        from_domains: vec![from_domain.to_string()],
        to_domains: vec![],
        event_types: vec![],
        catch_all: false,
        signing_secret_env: None,
    }
}

pub fn test_config(destinations: Vec<DestinationConfig>, intel: bool) -> Config {
    Config {
        database_url: "postgres://unused".to_string(),
        database_max_connections: 5,
        server_bind: "127.0.0.1:0".parse().unwrap(),
        resend_webhook_secret: resend_secret(),
        resend_signature_tolerance_secs: 300,
        router_signing_secret: ROUTER_SECRET.to_string(),
        destinations,
        destination_secrets: Default::default(),
        delivery_worker_count: 1,
        delivery_claim_limit: 5,
        delivery_timeout_secs: 5,
        retry_window_secs: 3600,
        warn_after_attempts: 10,
        stale_delivery_lock_secs: 300,
        worker_drain_timeout_secs: 5,
        intel: intel.then(intel_config),
        event_retention_days: None,
    }
}

pub fn intel_config() -> IntelConfig {
    IntelConfig {
        hash_key: HASH_KEY.to_vec(),
        clients: vec![IntelClientConfig {
            name: CLIENT_NAME.to_string(),
            token_sha256: Sha256::digest(CLIENT_TOKEN.as_bytes()).into(),
        }],
        alert_webhook_url: None,
        alert_email: None,
        check_rate_limit_per_minute: 1000,
        database_max_connections: 3,
    }
}

pub struct TestApp {
    pub base_url: String,
    pub db: TestDb,
    pub config: Arc<Config>,
    pub intel: Option<Arc<Intel>>,
    pub recorder: Option<Recorder>,
    pub dns: Arc<StubDns>,
    pub http: reqwest::Client,
    server: JoinHandle<()>,
    _shutdown: tokio::sync::watch::Sender<bool>,
}

pub struct AppOptions {
    pub destinations: Vec<DestinationConfig>,
    pub intel: bool,
    /// Replaces the intelligence pool, e.g. with one that cannot connect.
    pub intel_pool: Option<PgPool>,
    pub intel_config: Option<IntelConfig>,
    pub destination_secrets: DestinationSecrets,
    /// Replaces the stub resolver (which then counts nothing).
    pub dns: Option<Arc<dyn MailDns>>,
}

impl Default for AppOptions {
    fn default() -> Self {
        Self {
            destinations: vec![destination(
                "routed",
                "http://127.0.0.1:9/unused",
                "routed.example",
            )],
            intel: true,
            intel_pool: None,
            intel_config: None,
            destination_secrets: DestinationSecrets::default(),
            dns: None,
        }
    }
}

pub async fn spawn_app(options: AppOptions) -> TestApp {
    let mut db = TestDb::new().await;
    if options.intel {
        db = db.with_intel_schema().await;
    }
    let mut config = test_config(options.destinations, options.intel);
    config.destination_secrets = options.destination_secrets;
    if let (Some(custom), true) = (options.intel_config, options.intel) {
        config.intel = Some(custom);
    }
    let config = Arc::new(config);
    let dns = StubDns::new();

    let intel = match &config.intel {
        Some(intel_config) => {
            let pool = match options.intel_pool {
                Some(pool) => pool,
                None => {
                    // As the service's start does.
                    resend_router::intel::keycheck::verify_or_record(
                        &db.pool,
                        &intel_config.hash_key,
                    )
                    .await
                    .unwrap();
                    db.intel_pool(3).await
                }
            };
            Some(Arc::new(Intel::new(
                intel_config,
                pool,
                options
                    .dns
                    .clone()
                    .unwrap_or_else(|| dns.clone() as Arc<dyn MailDns>),
            )))
        }
        None => None,
    };

    let (shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
    let with_recorder = intel.clone().map(|intel| {
        let (recorder, _task) = Recorder::spawn(Arc::clone(&intel), shutdown_rx);
        (intel, recorder)
    });
    let recorder = with_recorder.as_ref().map(|(_, recorder)| recorder.clone());
    let state =
        web::AppState::new(Arc::clone(&config), Db::new(db.pool.clone())).with_intel(with_recorder);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, web::app(state)).await.unwrap();
    });

    TestApp {
        base_url,
        db,
        config,
        intel,
        recorder,
        dns,
        http: reqwest::Client::new(),
        server,
        _shutdown: shutdown,
    }
}

impl TestApp {
    pub async fn cleanup(self) {
        self.server.abort();
        if let Some(intel) = &self.intel {
            // A pool a test made to hang may never close.
            let _ = tokio::time::timeout(Duration::from_secs(1), intel.pool.close()).await;
        }
        self.db.cleanup().await;
    }

    /// Posts a signed webhook and waits until its fact is recorded.
    pub async fn post_webhook(&self, svix_id: &str, body: &[u8]) -> StatusCode {
        let status = self.post_webhook_unsettled(svix_id, body).await;
        self.settle().await;
        status
    }

    /// Posts a signed webhook without waiting for recording.
    pub async fn post_webhook_unsettled(&self, svix_id: &str, body: &[u8]) -> StatusCode {
        let timestamp = OffsetDateTime::now_utc().unix_timestamp().to_string();
        let signature = svix_signature(svix_id, &timestamp, body);
        let response = self
            .http
            .post(format!("{}/webhooks/resend", self.base_url))
            .header("content-type", "application/json")
            .header("svix-id", svix_id)
            .header("svix-timestamp", timestamp)
            .header("svix-signature", signature)
            .body(body.to_vec())
            .send()
            .await
            .unwrap();
        StatusCode::from_u16(response.status().as_u16()).unwrap()
    }

    /// Posts a fresh event (new svix id) and asserts the webhook was accepted.
    pub async fn send_event(&self, event_type: &str, from: &str, to: &str, bounce: Option<&str>) {
        let status = self
            .post_webhook(
                &format!("msg_{}", Uuid::new_v4().simple()),
                &event_body(event_type, from, to, bounce),
            )
            .await;
        assert!(status.is_success(), "webhook answered {status}");
    }

    /// Waits until every accepted webhook has been recorded by the background task.
    pub async fn settle(&self) {
        if let Some(recorder) = &self.recorder {
            assert!(
                recorder.wait_idle(Duration::from_secs(10)).await,
                "recording did not finish"
            );
        }
    }

    pub async fn check_with_token(
        &self,
        token: Option<&str>,
        address: &str,
        purpose: &str,
    ) -> (StatusCode, Value) {
        let mut request = self
            .http
            .post(format!("{}/v1/check", self.base_url))
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&json!({ "address": address, "purpose": purpose })).unwrap());
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        let response = request.send().await.unwrap();
        let status = StatusCode::from_u16(response.status().as_u16()).unwrap();
        let text = response.text().await.unwrap();
        let body = serde_json::from_str(&text).unwrap_or(Value::String(text));
        (status, body)
    }

    /// A check. A result it got from a lookup is cached just after the answer; this waits for
    /// that write, so a test sees the cache the next check sees. (Lookups still running are not
    /// waited for.)
    pub async fn check(&self, address: &str, purpose: &str) -> Value {
        let (status, body) = self
            .check_with_token(Some(CLIENT_TOKEN), address, purpose)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        if let Some(intel) = &self.intel {
            let started = std::time::Instant::now();
            while intel.lookups.caching() > 0 && started.elapsed() < Duration::from_secs(5) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        body
    }

    pub async fn manual(&self, domain: &str, action: &str) {
        sqlx::query(
            "INSERT INTO intel_manual_domains (domain, action, note) VALUES ($1, $2, 'test')",
        )
        .bind(domain)
        .bind(action)
        .execute(&self.db.pool)
        .await
        .unwrap();
    }
}

pub fn svix_signature(svix_id: &str, timestamp: &str, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(RESEND_KEY).unwrap();
    mac.update(svix_id.as_bytes());
    mac.update(b".");
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body);
    format!(
        "v1,{}",
        general_purpose::STANDARD.encode(mac.finalize().into_bytes())
    )
}

/// A payload shaped like Resend's documented examples.
pub fn event_body(event_type: &str, from: &str, to: &str, bounce: Option<&str>) -> Vec<u8> {
    let mut data = json!({
        "created_at": "2026-11-29T10:00:00.000Z",
        "email_id": Uuid::new_v4().to_string(),
        "from": from,
        "to": [to],
        "subject": "Made-up subject",
        "tags": { "category": "test" }
    });
    if let Some(bounce_type) = bounce {
        data["bounce"] = json!({
            "message": "made-up bounce message",
            "subType": "General",
            "type": bounce_type
        });
    }
    let now = OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    serde_json::to_vec(&json!({ "type": event_type, "created_at": now, "data": data })).unwrap()
}

pub fn reasons(body: &Value) -> Vec<String> {
    body["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|reason| reason.as_str().unwrap().to_string())
        .collect()
}

#[derive(Debug, Clone)]
pub struct CapturedRequest {
    pub headers: HeaderMap,
    pub body: Bytes,
}

pub struct Capture {
    pub url: String,
    pub received: Arc<Mutex<Vec<CapturedRequest>>>,
    server: JoinHandle<()>,
}

impl Capture {
    pub async fn wait_for(&self, count: usize) -> Vec<CapturedRequest> {
        for _ in 0..200 {
            {
                let received = self.received.lock().unwrap();
                if received.len() >= count {
                    return received.clone();
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("capture server did not receive {count} request(s)");
    }

    pub fn stop(self) {
        self.server.abort();
    }
}

/// An HTTP server that records every POST and answers 200.
pub async fn spawn_capture() -> Capture {
    async fn record(
        State(received): State<Arc<Mutex<Vec<CapturedRequest>>>>,
        headers: HeaderMap,
        body: Bytes,
    ) -> StatusCode {
        received
            .lock()
            .unwrap()
            .push(CapturedRequest { headers, body });
        StatusCode::OK
    }

    let received = Arc::new(Mutex::new(Vec::new()));
    let router = Router::new()
        .route("/{*path}", post(record))
        .with_state(Arc::clone(&received));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    Capture {
        url,
        received,
        server,
    }
}

// Resend's POST /emails, mocked for the alert-email tests.

pub const ALERT_OPERATOR: &str = "made-up-operator@made-up-ops.example";
pub const ALERT_SECOND_OPERATOR: &str = "made-up-oncall@made-up-ops.example";
pub const ALERT_FROM: &str = "Made-up Router <made-up-alerts@alerts.example>";
pub const ALERT_API_KEY: &str = "re_made_up_test_key_0123456789";

/// What the mock does with the next new mail (a request whose key it has not seen).
#[derive(Debug, Clone, Copy)]
pub enum Step {
    /// Answers this status; a 2xx sends the mail.
    Status(u16),
    /// Sends the mail but answers only after this long (past the client's time-out).
    SendThenStall(Duration),
}

#[derive(Debug, Clone)]
pub struct Request {
    pub headers: HeaderMap,
    pub body: Value,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .map(|value| value.to_str().unwrap().to_string())
    }
}

#[derive(Default)]
pub struct MockState {
    requests: Vec<Request>,
    script: VecDeque<Step>,
    /// Idempotency key -> the body of the mail sent under it.
    sent: HashMap<String, Value>,
}

pub struct MockResend {
    pub url: String,
    state: Arc<Mutex<MockState>>,
    server: JoinHandle<()>,
}

impl MockResend {
    pub async fn start(script: &[Step]) -> Self {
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
                    != Some(format!("Bearer {ALERT_API_KEY}").as_str())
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

    pub fn requests(&self) -> Vec<Request> {
        self.state.lock().unwrap().requests.clone()
    }

    pub fn sent(&self) -> HashMap<String, Value> {
        self.state.lock().unwrap().sent.clone()
    }

    pub fn stop(self) {
        self.server.abort();
    }
}

/// Adds to today's sender numbers (the recorder may have written the row already).
pub async fn seed_today(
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

/// As if `ALERT_RETRY_AFTER_MINUTES` had passed since the last attempt.
pub async fn retry_is_due(db: &TestDb) {
    sqlx::query(
        "UPDATE intel_health_alerts SET email_attempted_at = email_attempted_at - interval '5 minutes', notify_attempted_at = notify_attempted_at - interval '5 minutes'",
    )
    .execute(&db.pool)
    .await
    .unwrap();
}
