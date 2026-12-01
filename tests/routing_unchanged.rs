//! Constraint 1: a matched event is forwarded exactly as before, with or without intelligence.
//! Constraint 2: intelligence failures never block routing.
//! Constraint 3: without the new configuration nothing new happens.

mod common;

use base64::{Engine as _, engine::general_purpose};
use common::{AppOptions, ROUTER_SECRET, destination, spawn_app, spawn_capture};
use hmac::{Hmac, Mac};
use resend_router::{db::Db, delivery};
use sha2::Sha256;
use sqlx::postgres::PgPoolOptions;
use std::{sync::Arc, time::Duration};
use tokio::sync::watch;
use uuid::Uuid;

/// Raw bytes with odd spacing, key order, escapes and non-ASCII, so any re-serialisation shows.
const RAW_BODY: &[u8] = b"{\"type\":\"email.delivered\",   \"created_at\":\"2026-11-29T10:00:00.000Z\",\n \"data\":{\"to\":[\"Person <person@customer.example>\"],\"from\":\"Routed <hello@routed.example>\",\"email_id\":\"email_routing_test\",\"subject\":\"R\xc3\xa4ksm\xc3\xb6rg\xc3\xa5s \\u00e5\",\"n\":1.50}}";

/// Exactly the headers a forwarded delivery carries.
const FORWARDED_HEADERS: [&str; 10] = [
    "accept",
    "content-length",
    "content-type",
    "host",
    "user-agent",
    "x-resend-router-attempt",
    "x-resend-router-delivery-id",
    "x-resend-router-destination",
    "x-resend-router-event-id",
    "x-resend-router-signature",
];

struct Forwarded {
    body: Vec<u8>,
    header_names: Vec<String>,
    content_type: String,
    user_agent: String,
    attempt: String,
    destination: String,
    event_id: String,
    delivery_id: String,
    timestamp: String,
    signature: String,
    stored_event_ids: Vec<Uuid>,
}

async fn forward_once(intel: bool) -> Forwarded {
    let capture = spawn_capture().await;
    let app = spawn_app(AppOptions {
        destinations: vec![destination("main-app", &capture.url, "routed.example")],
        intel,
        ..AppOptions::default()
    })
    .await;

    let status = app.post_webhook("msg_routing_test", RAW_BODY).await;
    assert_eq!(status.as_u16(), 202);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let worker = tokio::spawn(delivery::run_worker(
        Db::new(app.db.pool.clone()),
        Arc::clone(&app.config),
        reqwest::Client::new(),
        0,
        shutdown_rx,
    ));
    let captured = capture.wait_for(1).await;
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), worker).await;

    let stored_event_ids =
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM webhook_events ORDER BY received_at")
            .fetch_all(&app.db.pool)
            .await
            .unwrap();
    let forwarded = read_forwarded(&captured[0], stored_event_ids);

    capture.stop();
    app.cleanup().await;
    forwarded
}

fn read_forwarded(request: &common::CapturedRequest, stored_event_ids: Vec<Uuid>) -> Forwarded {
    let header = |name: &str| {
        request
            .headers
            .get(name)
            .unwrap_or_else(|| panic!("missing {name}"))
            .to_str()
            .unwrap()
            .to_string()
    };
    let mut header_names = request
        .headers
        .keys()
        .map(|name| name.as_str().to_string())
        .collect::<Vec<_>>();
    header_names.sort();
    header_names.retain(|name| name != "x-resend-router-timestamp");

    Forwarded {
        body: request.body.to_vec(),
        header_names,
        content_type: header("content-type"),
        user_agent: header("user-agent"),
        attempt: header("x-resend-router-attempt"),
        destination: header("x-resend-router-destination"),
        event_id: header("x-resend-router-event-id"),
        delivery_id: header("x-resend-router-delivery-id"),
        timestamp: header("x-resend-router-timestamp"),
        signature: header("x-resend-router-signature"),
        stored_event_ids,
    }
}

/// The documented signature, computed here independently of `signing::sign_delivery`:
/// base64(hmac_sha256(ROUTER_SIGNING_SECRET, "{timestamp}.{delivery_id}.{event_id}.{destination}.{attempt}.{raw_body}"))
fn expected_signature(forwarded: &Forwarded) -> String {
    expected_signature_with(ROUTER_SECRET, forwarded)
}

/// The same with a destination's own secret.
fn expected_signature_with(secret: &str, forwarded: &Forwarded) -> String {
    let mut signed = format!(
        "{}.{}.{}.{}.{}.",
        forwarded.timestamp,
        forwarded.delivery_id,
        forwarded.event_id,
        forwarded.destination,
        forwarded.attempt
    )
    .into_bytes();
    signed.extend_from_slice(RAW_BODY);

    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(&signed);
    format!(
        "v1,{}",
        general_purpose::STANDARD.encode(mac.finalize().into_bytes())
    )
}

#[tokio::test]
async fn forwarded_bytes_and_signature_input_are_unchanged() {
    let without_intel = forward_once(false).await;
    let with_intel = forward_once(true).await;

    for forwarded in [&without_intel, &with_intel] {
        assert_eq!(
            forwarded.body, RAW_BODY,
            "body must be the raw Resend bytes"
        );
        assert_eq!(forwarded.signature, expected_signature(forwarded));
        assert_eq!(forwarded.header_names, FORWARDED_HEADERS);
        assert_eq!(forwarded.content_type, "application/json");
        assert_eq!(forwarded.user_agent, "resend-router/0.1.0");
        assert_eq!(forwarded.attempt, "1");
        assert_eq!(forwarded.destination, "main-app");
        assert_eq!(forwarded.stored_event_ids.len(), 1);
        assert_eq!(
            forwarded.event_id,
            forwarded.stored_event_ids[0].to_string()
        );
    }

    assert_eq!(without_intel.body, with_intel.body);
    assert_eq!(without_intel.header_names, with_intel.header_names);
}

/// Round 5, item 3: a destination that names its own secret is signed with it; one that does
/// not (as playpark) is forwarded exactly as before, byte for byte, even next to it.
#[tokio::test]
async fn a_destination_with_its_own_secret_is_signed_with_it_and_the_others_are_unchanged() {
    const OWN_SECRET: &str = "made-up-own-app-signing-secret-abcdefghij";
    let capture = spawn_capture().await;
    let destinations = format!(
        r#"[
            {{"name": "main-app", "url": "{url}", "from_domains": ["routed.example"]}},
            {{"name": "own-app", "url": "{url}", "from_domains": ["routed.example"],
              "signing_secret_env": "OWN_APP_SIGNING_SECRET"}}
        ]"#,
        url = capture.url
    );
    let vars = std::collections::HashMap::from([
        (
            "DATABASE_URL",
            "postgres://made-up:made-up@127.0.0.1:1/none".to_string(),
        ),
        ("RESEND_WEBHOOK_SECRET", common::resend_secret()),
        ("ROUTER_SIGNING_SECRET", ROUTER_SECRET.to_string()),
        ("DESTINATIONS_JSON", destinations),
        ("OWN_APP_SIGNING_SECRET", OWN_SECRET.to_string()),
    ]);
    let (config, _) =
        resend_router::config::Config::from_lookup(&|key| vars.get(key).cloned()).unwrap();
    let app = spawn_app(AppOptions {
        destinations: config.destinations.clone(),
        destination_secrets: config.destination_secrets.clone(),
        ..AppOptions::default()
    })
    .await;

    assert_eq!(
        app.post_webhook("msg_own_secret", RAW_BODY).await.as_u16(),
        202
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let worker = tokio::spawn(delivery::run_worker(
        Db::new(app.db.pool.clone()),
        Arc::clone(&app.config),
        reqwest::Client::new(),
        0,
        shutdown_rx,
    ));
    let captured = capture.wait_for(2).await;
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), worker).await;
    let stored_event_ids =
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM webhook_events ORDER BY received_at")
            .fetch_all(&app.db.pool)
            .await
            .unwrap();

    let mut by_destination = captured
        .iter()
        .map(|request| read_forwarded(request, stored_event_ids.clone()))
        .map(|forwarded| (forwarded.destination.clone(), forwarded))
        .collect::<std::collections::HashMap<_, _>>();
    let main = by_destination
        .remove("main-app")
        .expect("main-app delivery");
    let own = by_destination.remove("own-app").expect("own-app delivery");

    for forwarded in [&main, &own] {
        assert_eq!(forwarded.body, RAW_BODY);
        assert_eq!(forwarded.header_names, FORWARDED_HEADERS);
        assert_eq!(forwarded.content_type, "application/json");
        assert_eq!(forwarded.user_agent, "resend-router/0.1.0");
        assert_eq!(forwarded.attempt, "1");
        assert_eq!(forwarded.event_id, stored_event_ids[0].to_string());
    }
    // Shared secret, documented input: unchanged.
    assert_eq!(main.signature, expected_signature(&main));
    // Its own secret, same input; the shared secret does not verify it.
    assert_eq!(own.signature, expected_signature_with(OWN_SECRET, &own));
    assert_ne!(own.signature, expected_signature(&own));

    capture.stop();
    app.cleanup().await;
}

#[tokio::test]
async fn intelligence_failure_does_not_block_routing() {
    // An intelligence database that accepts connections and never answers: every fact write
    // and every check query hangs until its own time limit.
    let hanging = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = hanging.local_addr().unwrap().port();
    let _hold = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = hanging.accept().await {
            held.push(socket);
        }
    });
    let hanging_pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_secs(60))
        .connect_lazy(&format!("postgres://nobody:nothing@127.0.0.1:{port}/none"))
        .unwrap();
    let app = spawn_app(AppOptions {
        intel_pool: Some(hanging_pool),
        ..AppOptions::default()
    })
    .await;

    let matched = common::event_body(
        "email.bounced",
        "Routed <hello@routed.example>",
        "someone@customer.example",
        Some("Permanent"),
    );
    let unmatched = common::event_body(
        "email.bounced",
        "Other <hello@other.example>",
        "someone@customer.example",
        Some("Permanent"),
    );

    // The handler answers at once: recording happens in the background.
    for (svix_id, body, status) in [
        ("msg_matched", &matched, 202),
        ("msg_unmatched", &unmatched, 204),
        ("msg_matched_again", &matched, 202),
    ] {
        let started = std::time::Instant::now();
        assert_eq!(
            app.post_webhook_unsettled(svix_id, body).await.as_u16(),
            status
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "{svix_id} took {elapsed:?}"
        );
    }
    assert_eq!(app.db.count("SELECT count(*) FROM webhook_events").await, 2);
    assert_eq!(
        app.db
            .count("SELECT count(*) FROM delivery_jobs WHERE status = 'queued'")
            .await,
        2
    );

    // The check endpoint fails open as well, once its own 1.1 s limit ends the wait for the
    // hanging database...
    let timed = |address: &'static str, purpose: &'static str| {
        let app = &app;
        async move {
            let started = std::time::Instant::now();
            let body = app.check(address, purpose).await;
            let elapsed = started.elapsed();
            assert!(
                // Round 7: the lower bound is the check's own 1.1 s limit (less scheduling
                // jitter); the upper one allows a machine loaded by parallel builds and tests.
                elapsed >= Duration::from_millis(1_000) && elapsed < Duration::from_millis(2_500),
                "{address} {purpose}: {elapsed:?}"
            );
            body
        }
    };
    let body = timed("someone@customer.example", "signup").await;
    assert_eq!(body["verdict"], "allow");
    assert_eq!(common::reasons(&body), vec!["domain_unknown"]);

    // ...except that the in-memory throwaway list still applies.
    for purpose in ["signup", "user_sent"] {
        let listed = timed("someone@mailinator.com", purpose).await;
        assert_eq!(listed["verdict"], "refuse", "{purpose}");
        assert_eq!(
            common::reasons(&listed),
            vec!["domain_disposable", "domain_unknown"]
        );
        assert_eq!(listed["domain"]["listed"], true);
    }
    let system = timed("someone@mailinator.com", "system").await;
    assert_eq!(system["verdict"], "allow");

    app.cleanup().await;
}

#[tokio::test]
async fn unmatched_events_leave_facts_but_no_raw_body() {
    let app = spawn_app(AppOptions::default()).await;
    let body = common::event_body(
        "email.delivered",
        "Stable <hello@stable.example>",
        "someone@customer.example",
        None,
    );

    assert_eq!(app.post_webhook("msg_unmatched", &body).await.as_u16(), 204);
    assert_eq!(app.db.count("SELECT count(*) FROM webhook_events").await, 0);
    assert_eq!(app.db.count("SELECT count(*) FROM intel_facts").await, 1);

    app.cleanup().await;
}

#[tokio::test]
async fn without_intel_configuration_nothing_new_happens() {
    let app = spawn_app(AppOptions {
        intel: false,
        ..AppOptions::default()
    })
    .await;
    let body = common::event_body(
        "email.bounced",
        "Routed <hello@routed.example>",
        "someone@customer.example",
        Some("Permanent"),
    );

    assert_eq!(app.post_webhook("msg_off", &body).await.as_u16(), 202);
    // Not even the intelligence tables exist: the database is as the routing migrations left it.
    assert_eq!(
        app.db
            .count(
                "SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name LIKE 'intel%'"
            )
            .await,
        0
    );
    let migrations =
        sqlx::query_scalar::<_, i64>("SELECT version FROM _sqlx_migrations ORDER BY version")
            .fetch_all(&app.db.pool)
            .await
            .unwrap();
    assert_eq!(migrations, [1]);

    let (status, _) = app
        .check_with_token(
            Some(common::CLIENT_TOKEN),
            "someone@customer.example",
            "signup",
        )
        .await;
    assert_eq!(status.as_u16(), 404);
    let health = app
        .http
        .get(format!("{}/v1/health/sending", app.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status().as_u16(), 404);

    app.cleanup().await;
}
