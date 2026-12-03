//! What the intelligence tables hold: no clear addresses, backfill, retention, sending health.

mod common;

use base64::{Engine as _, engine::general_purpose};
use common::{
    AppOptions, CLIENT_TOKEN, ROUTER_SECRET, TestDb, destination, event_body, intel_config,
    spawn_app, spawn_capture,
};
use hmac::{Hmac, Mac};
use resend_router::{
    config::DestinationConfig,
    db::Db,
    intel::{
        Intel,
        backfill::{self, BackfillResult},
        health,
        prune::{self, PruneOutcome},
    },
    resend::parse_event_for_routing,
    retention,
};
use serde_json::Value;
use sha2::Sha256;
use std::sync::Arc;
use time::{Duration, OffsetDateTime};
use tokio::sync::watch;
use uuid::Uuid;

const SENDER: &str = "Stable <noreply@stable.example>";
const INTEL_TABLES: [&str; 8] = [
    "intel_facts",
    "intel_addresses",
    "intel_domains",
    "intel_sender_daily",
    "intel_domain_dns",
    "intel_manual_domains",
    "intel_health_alerts",
    "intel_backfill",
];

#[tokio::test]
async fn no_address_is_stored_in_clear() {
    let app = spawn_app(AppOptions::default()).await;
    let local = "very.distinctive.person";
    let address = format!("{local}@customer.example");

    app.send_event("email.sent", SENDER, &address, None).await;
    app.send_event(
        "email.delivered",
        SENDER,
        &format!("Some One <{address}>"),
        None,
    )
    .await;
    app.send_event("email.bounced", SENDER, &address, Some("Permanent"))
        .await;
    app.send_event("email.received", &address, "inbox@stable.example", None)
        .await;
    app.check(&address, "signup").await;

    for table in INTEL_TABLES {
        let hits = app
            .db
            .count(&format!(
                "SELECT count(*) FROM {table} row WHERE lower(row::text) LIKE '%{local}%'"
            ))
            .await;
        assert_eq!(hits, 0, "{table} contains the local part");
    }

    let hashes = sqlx::query_scalar::<_, String>(
        "SELECT DISTINCT recipient_hash FROM intel_facts WHERE recipient_domain = 'customer.example'",
    )
    .fetch_all(&app.db.pool)
    .await
    .unwrap();
    assert_eq!(hashes.len(), 1, "display name and plain form hash alike");
    assert_eq!(hashes[0].len(), 64);
    // The inbound event carries no signal and leaves no fact.
    assert_eq!(app.db.count("SELECT count(*) FROM intel_facts").await, 3);
    assert_eq!(
        app.db.count("SELECT count(*) FROM intel_addresses").await,
        1
    );

    app.cleanup().await;
}

/// Inserts a routed event the way the router stores it, without recording facts.
async fn store_routed_event(
    db: &TestDb,
    svix_id: &str,
    body: &[u8],
    received_at: OffsetDateTime,
) -> Uuid {
    let event = parse_event_for_routing(body).unwrap();
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("svix-id", svix_id.parse().unwrap());
    headers.insert("svix-timestamp", "1800000000".parse().unwrap());
    let destinations: Vec<DestinationConfig> = vec![destination(
        "routed",
        "http://127.0.0.1:9/unused",
        "stable.example",
    )];
    let outcome = Db::new(db.pool.clone())
        .enqueue_event(
            &headers,
            &bytes::Bytes::copy_from_slice(body),
            &event,
            &destinations,
            Duration::hours(1),
        )
        .await
        .unwrap();
    let resend_router::db::EnqueueOutcome::Inserted(id) = outcome else {
        panic!("duplicate");
    };
    sqlx::query("UPDATE webhook_events SET received_at = $2 WHERE id = $1")
        .bind(id)
        .bind(received_at)
        .execute(&db.pool)
        .await
        .unwrap();
    id
}

#[tokio::test]
async fn backfill_records_existing_events_once() {
    let app = spawn_app(AppOptions::default()).await;
    let intel = app.intel.clone().unwrap();
    let now = OffsetDateTime::now_utc();

    for (index, local) in ["a", "b", "c"].iter().enumerate() {
        store_routed_event(
            &app.db,
            &format!("msg_old_{index}"),
            &event_body(
                "email.bounced",
                SENDER,
                &format!("{local}@old-bounces.example"),
                Some("Permanent"),
            ),
            now - Duration::days(2),
        )
        .await;
    }
    // Valid JSON but no Resend signal: scanned, leaves no fact.
    store_routed_event(&app.db, "msg_old_bad", b"{\"not\": \"resend\"}", now).await;

    let (_tx, shutdown) = watch::channel(false);
    let first = backfill::backfill_once(&intel, &shutdown).await.unwrap();
    assert_eq!(
        first,
        BackfillResult::Completed {
            events_scanned: 4,
            facts_recorded: 3,
            unparsable: 0
        }
    );
    let counters = |pool: sqlx::PgPool| async move {
        sqlx::query_as::<_, (i64, i64, i64)>(
            "SELECT (SELECT count(*) FROM intel_facts), (SELECT sum(hard_bounces)::bigint FROM intel_addresses), (SELECT hard_bounces FROM intel_domains WHERE domain = 'old-bounces.example')",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let after_first = counters(app.db.pool.clone()).await;
    assert_eq!(after_first, (3, 3, 3));

    // Idempotent over the same events, not merely because of the marker row: remove the
    // marker and run it again.
    sqlx::query("DELETE FROM intel_backfill")
        .execute(&app.db.pool)
        .await
        .unwrap();
    assert_eq!(
        backfill::backfill_once(&intel, &shutdown).await.unwrap(),
        BackfillResult::Completed {
            events_scanned: 4,
            facts_recorded: 0,
            unparsable: 0
        }
    );
    assert_eq!(counters(app.db.pool.clone()).await, after_first);
    assert_eq!(
        backfill::backfill_once(&intel, &shutdown).await.unwrap(),
        BackfillResult::AlreadyDone
    );

    // Three bounced addresses, ordinary mail records: suspect, not blocked.
    let body = app.check("new@old-bounces.example", "signup").await;
    assert_eq!(body["verdict"], "risky");
    assert_eq!(common::reasons(&body), vec!["domain_suspect"]);
    assert_eq!(
        app.db
            .count("SELECT count(*) FROM intel_facts WHERE origin = 'backfill'")
            .await,
        3
    );

    app.cleanup().await;
}

#[tokio::test]
async fn retention_deletes_events_30_days_after_their_deliveries_finished() {
    let db = TestDb::new().await;
    let now = OffsetDateTime::now_utc();
    let body = event_body("email.delivered", SENDER, "x@customer.example", None);

    let old_done = store_routed_event(&db, "msg_old_done", &body, now - Duration::days(40)).await;
    let old_failed =
        store_routed_event(&db, "msg_old_failed", &body, now - Duration::days(40)).await;
    let recently_done =
        store_routed_event(&db, "msg_recent", &body, now - Duration::days(40)).await;
    let still_retrying =
        store_routed_event(&db, "msg_retrying", &body, now - Duration::days(40)).await;
    let set_job = |event: Uuid, status: &'static str, completed_days_ago: Option<i64>| {
        let pool = db.pool.clone();
        async move {
            sqlx::query(
                "UPDATE delivery_jobs SET status = $2, completed_at = $3 WHERE event_id = $1",
            )
            .bind(event)
            .bind(status)
            .bind(completed_days_ago.map(|days| now - Duration::days(days)))
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    set_job(old_done, "succeeded", Some(31)).await;
    set_job(old_failed, "failed", Some(35)).await;
    set_job(recently_done, "succeeded", Some(29)).await;
    set_job(still_retrying, "retrying", None).await;
    let job_id = sqlx::query_scalar::<_, Uuid>("SELECT id FROM delivery_jobs WHERE event_id = $1")
        .bind(old_done)
        .fetch_one(&db.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO delivery_attempts (id, job_id, attempt_number, attempted_at, status_code, duration_ms, will_retry) VALUES ($1, $2, 1, now(), 200, 5, false)",
    )
    .bind(Uuid::new_v4())
    .bind(job_id)
    .execute(&db.pool)
    .await
    .unwrap();

    let (_stop, shutdown) = watch::channel(false);
    let deleted = retention::delete_finished_events(&db.pool, Duration::days(30), now, &shutdown)
        .await
        .unwrap();

    assert_eq!(deleted, 2);
    let remaining = sqlx::query_scalar::<_, Uuid>("SELECT id FROM webhook_events")
        .fetch_all(&db.pool)
        .await
        .unwrap();
    assert!(remaining.contains(&recently_done));
    assert!(remaining.contains(&still_retrying));
    assert_eq!(remaining.len(), 2);
    assert_eq!(db.count("SELECT count(*) FROM delivery_jobs").await, 2);
    assert_eq!(db.count("SELECT count(*) FROM delivery_attempts").await, 0);

    db.cleanup().await;
}

async fn seed_sender_day(
    db: &TestDb,
    domain: &str,
    sent: i64,
    delivered: i64,
    hard: i64,
    complaints: i64,
) {
    sqlx::query(
        "INSERT INTO intel_sender_daily (sender_domain, day, sent, delivered, hard_bounces, complaints) VALUES ($1, (now() AT TIME ZONE 'utc')::date - 2, $2, $3, $4, $5)",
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

#[tokio::test]
async fn sending_health_reports_windows() {
    let app = spawn_app(AppOptions::default()).await;
    app.send_event("email.sent", SENDER, "a@customer.example", None)
        .await;
    app.send_event("email.delivered", SENDER, "a@customer.example", None)
        .await;
    app.send_event("email.sent", SENDER, "b@customer.example", None)
        .await;
    app.send_event(
        "email.bounced",
        SENDER,
        "b@customer.example",
        Some("Permanent"),
    )
    .await;
    seed_sender_day(&app.db, "stable.example", 98, 97, 1, 0).await;

    let response = app
        .http
        .get(format!("{}/v1/health/sending", app.base_url))
        .bearer_auth(CLIENT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let body: Value = serde_json::from_str(&response.text().await.unwrap()).unwrap();
    let stable = &body["sender_domains"][0];

    assert_eq!(stable["sender_domain"], "stable.example");
    assert_eq!(stable["last_24h"]["sent"], 2);
    assert_eq!(stable["last_24h"]["delivered"], 1);
    assert_eq!(stable["last_24h"]["hard_bounces"], 1);
    assert_eq!(stable["last_24h"]["hard_bounce_rate"], 0.5);
    assert_eq!(stable["last_7d"]["sent"], 100);
    assert_eq!(stable["last_7d"]["hard_bounces"], 2);
    assert_eq!(stable["last_7d"]["hard_bounce_rate"], 0.02);
    assert_eq!(stable["last_7d"]["complaint_rate"], 0.0);
    assert_eq!(body["thresholds"]["min_sends"], 20);
    // Drops are visible (none here), as is what is still queued.
    assert_eq!(body["recording"]["dropped_since_start"], 0);
    assert_eq!(body["recording"]["pending"], 0);

    app.cleanup().await;
}

#[tokio::test]
async fn alert_is_raised_once_per_domain_and_day_and_posted_signed() {
    let capture = spawn_capture().await;
    let mut config = intel_config();
    config.alert_webhook_url = Some(capture.url.clone());
    let app = spawn_app(AppOptions {
        intel_config: Some(config),
        ..AppOptions::default()
    })
    .await;
    let intel: Arc<Intel> = app.intel.clone().unwrap();
    seed_sender_day(&app.db, "bouncy.example", 100, 96, 4, 0).await;
    seed_sender_day(&app.db, "fine.example", 100, 98, 2, 0).await;
    seed_sender_day(&app.db, "tiny.example", 10, 5, 5, 0).await;
    seed_sender_day(&app.db, "complained.example", 1000, 1000, 0, 1).await;

    let client = reqwest::Client::new();
    let now = OffsetDateTime::now_utc();
    let (_keep, shutdown) = watch::channel(false);
    let first = health::run_alert_check(&intel, &client, ROUTER_SECRET, now, &shutdown)
        .await
        .unwrap();
    let second = health::run_alert_check(&intel, &client, ROUTER_SECRET, now, &shutdown)
        .await
        .unwrap();
    assert_eq!((first, second), (2, 0));

    let posted = capture.wait_for(2).await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(capture.received.lock().unwrap().len(), 2, "no repeat POST");
    let mut domains = Vec::new();
    for request in &posted {
        let header = |name: &str| {
            request
                .headers
                .get(name)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string()
        };
        let mut signed = format!(
            "{}.{}.{}.{}.{}.",
            header("x-resend-router-timestamp"),
            header("x-resend-router-delivery-id"),
            header("x-resend-router-event-id"),
            header("x-resend-router-destination"),
            header("x-resend-router-attempt"),
        )
        .into_bytes();
        signed.extend_from_slice(&request.body);
        let mut mac = Hmac::<Sha256>::new_from_slice(ROUTER_SECRET.as_bytes()).unwrap();
        mac.update(&signed);
        let expected = format!(
            "v1,{}",
            general_purpose::STANDARD.encode(mac.finalize().into_bytes())
        );
        assert_eq!(header("x-resend-router-signature"), expected);
        assert_eq!(
            header("x-resend-router-destination"),
            "sending-health-alert"
        );

        let body: Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(body["type"], "sending_health.threshold_exceeded");
        domains.push(body["sender_domain"].as_str().unwrap().to_string());
    }
    domains.sort();
    assert_eq!(domains, ["bouncy.example", "complained.example"]);
    assert_eq!(
        app.db
            .count("SELECT count(*) FROM intel_health_alerts WHERE notified_at IS NOT NULL")
            .await,
        2
    );

    capture.stop();
    app.cleanup().await;
}

#[tokio::test]
async fn intelligence_retention_prunes_old_facts_idle_addresses_and_idle_dns_rows() {
    let app = spawn_app(AppOptions::default()).await;
    let intel = app.intel.clone().unwrap();
    app.send_event(
        "email.bounced",
        SENDER,
        "old@retained.example",
        Some("Permanent"),
    )
    .await;
    app.send_event("email.delivered", SENDER, "recent@retained.example", None)
        .await;

    // The bounce fact is 36 days old and its address idle for 396 days; the delivery fact is
    // 34 days old and its address idle for 394 days.
    for (signal, fact_days, address_days) in [("hard_bounce", 36, 396), ("delivered", 34, 394)] {
        sqlx::query(
            "UPDATE intel_facts SET event_at = now() - make_interval(days => $2) WHERE signal = $1",
        )
        .bind(signal)
        .bind(fact_days)
        .execute(&app.db.pool)
        .await
        .unwrap();
        sqlx::query(
            r#"
            UPDATE intel_addresses
            SET first_seen_at = now() - make_interval(days => $2),
                last_event_at = now() - make_interval(days => $2)
            WHERE address_hash = (SELECT recipient_hash FROM intel_facts WHERE signal = $1)
            "#,
        )
        .bind(signal)
        .bind(address_days)
        .execute(&app.db.pool)
        .await
        .unwrap();
    }

    sqlx::query(
        r#"
        INSERT INTO intel_domain_dns
            (domain, checked_at, last_read_at, domain_exists, mx_known, mx_hosts, mx_count, null_mx, mx_resolves, has_address, spf_known, spf)
        VALUES
            ('fresh.example', now(), now(), true, true, '{mx.fresh.example}', 1, false, true, true, true, NULL),
            ('read-lately.example', now() - interval '40 days', now() - interval '5 days', true, true, '{mx.read-lately.example}', 1, false, true, true, true, NULL),
            ('idle.example', now() - interval '31 days', now() - interval '31 days', true, true, '{mx.idle.example}', 1, false, true, true, true, NULL)
        "#,
    )
    .execute(&app.db.pool)
    .await
    .unwrap();

    let (_stop, shutdown) = watch::channel(false);
    let outcome = prune::prune(&intel.pool, OffsetDateTime::now_utc(), &shutdown)
        .await
        .unwrap();
    assert_eq!(
        outcome,
        PruneOutcome {
            facts: 1,
            forget_marks: 0,
            addresses: 1,
            dns_rows: 1
        }
    );
    assert_eq!(
        (prune::FACT_RETENTION_DAYS, prune::ADDRESS_RETENTION_DAYS),
        (35, 395)
    );

    let signals = sqlx::query_scalar::<_, String>("SELECT signal FROM intel_facts")
        .fetch_all(&app.db.pool)
        .await
        .unwrap();
    assert_eq!(signals, ["delivered"]);
    let dns =
        sqlx::query_scalar::<_, String>("SELECT domain FROM intel_domain_dns ORDER BY domain")
            .fetch_all(&app.db.pool)
            .await
            .unwrap();
    assert_eq!(dns, ["fresh.example", "read-lately.example"]);

    // Domain rows stay, with their counters.
    let old = app.check("old@retained.example", "signup").await;
    assert_eq!(old["address"]["known"], false);
    assert_eq!(old["domain"]["hard_bounces"], 1);
    assert_eq!(old["domain"]["delivered"], 1);
    let recent = app.check("recent@retained.example", "signup").await;
    assert_eq!(recent["address"]["known"], true);

    // A second run finds nothing more.
    assert_eq!(
        prune::prune(&intel.pool, OffsetDateTime::now_utc(), &shutdown)
            .await
            .unwrap(),
        PruneOutcome::default()
    );

    app.cleanup().await;
}

#[tokio::test]
async fn intel_schema_is_applied_once_and_is_idempotent() {
    let db = TestDb::new().await;

    let first = resend_router::intel::schema::apply(&db.pool).await.unwrap();
    let second = resend_router::intel::schema::apply(&db.pool).await.unwrap();
    assert_eq!((first, second), (4, 4));
    assert_eq!(
        db.count("SELECT count(*) FROM intel_schema_version").await,
        4
    );

    // Concurrent instances: the advisory lock serialises them.
    let pool = db.pool.clone();
    let (a, b) = tokio::join!(
        resend_router::intel::schema::apply(&pool),
        resend_router::intel::schema::apply(&pool)
    );
    assert_eq!((a.unwrap(), b.unwrap()), (4, 4));

    // The sqlx migrator still knows only the routing migration.
    assert_eq!(db.count("SELECT count(*) FROM _sqlx_migrations").await, 1);

    // Idempotent even without its version row.
    sqlx::query("DELETE FROM intel_schema_version")
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(
        resend_router::intel::schema::apply(&db.pool).await.unwrap(),
        4
    );

    db.cleanup().await;
}

/// Rounds 5 and 6: a database at step 1 (the deployed build) gains steps 2 and 3, which only
/// add tables, and step 4 (alerts by email), which adds a table and two nullable columns to
/// `intel_health_alerts`; its rows stay as they were.
#[tokio::test]
async fn later_steps_only_add_tables_to_a_step_1_database() {
    let db = TestDb::new().await;
    let columns = |db: &TestDb| {
        let pool = db.pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                r#"
                SELECT table_name || '.' || column_name || ':' || data_type
                FROM information_schema.columns
                WHERE table_schema = current_schema() AND table_name LIKE 'intel%'
                  AND table_name NOT IN ('intel_forgotten_facts', 'intel_audit', 'intel_key_check', 'intel_dns_refresh', 'intel_alert_email_tests')
                ORDER BY 1
                "#,
            )
            .fetch_all(&pool)
            .await
            .unwrap()
        }
    };

    // Step 1 exactly as the deployed build applied it.
    sqlx::raw_sql(include_str!("../src/intel/schema/v1.sql"))
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::raw_sql(
        "CREATE TABLE intel_schema_version (version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now()); INSERT INTO intel_schema_version (version) VALUES (1);",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO intel_health_alerts (id, sender_domain, day, sends, delivered, hard_bounces, complaints, hard_bounce_rate, complaint_rate, created_at, notified_at) VALUES ($1, 'kept.example', '2026-12-01', 100, 95, 5, 0, 0.05, 0, now(), now())",
    )
    .bind(Uuid::new_v4())
    .execute(&db.pool)
    .await
    .unwrap();
    let before = columns(&db).await;

    assert_eq!(
        resend_router::intel::schema::apply(&db.pool).await.unwrap(),
        4
    );
    let mut expected = before.clone();
    expected.extend([
        "intel_health_alerts.email_attempted_at:timestamp with time zone".to_string(),
        "intel_health_alerts.emailed_at:timestamp with time zone".to_string(),
    ]);
    expected.sort();
    let mut after = columns(&db).await;
    after.sort();
    assert_eq!(after, expected, "only the two alert-email columns are new");
    assert_eq!(
        db.count("SELECT count(*) FROM intel_health_alerts WHERE sender_domain = 'kept.example' AND sends = 100 AND notified_at IS NOT NULL AND emailed_at IS NULL AND email_attempted_at IS NULL")
            .await,
        1,
        "the alert row is kept as it was"
    );
    for table in [
        "intel_forgotten_facts",
        "intel_audit",
        "intel_key_check",
        "intel_dns_refresh",
        "intel_alert_email_tests",
    ] {
        assert_eq!(
            db.count(&format!(
                "SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = '{table}'"
            ))
            .await,
            1,
            "{table}"
        );
    }

    db.cleanup().await;
}

#[tokio::test]
async fn retention_works_in_small_batches_and_stops_on_shutdown() {
    let db = TestDb::new().await;
    let now = OffsetDateTime::now_utc();
    let body = event_body("email.delivered", SENDER, "x@customer.example", None);
    for index in 0..250 {
        store_routed_event(
            &db,
            &format!("msg_batch_{index}"),
            &body,
            now - Duration::days(40),
        )
        .await;
    }
    sqlx::query(
        "UPDATE delivery_jobs SET status = 'succeeded', completed_at = now() - interval '31 days'",
    )
    .execute(&db.pool)
    .await
    .unwrap();

    // Already shutting down: one batch of RETENTION_BATCH, then it stops.
    let (stop, shutdown) = watch::channel(true);
    let first = retention::delete_finished_events(&db.pool, Duration::days(30), now, &shutdown)
        .await
        .unwrap();
    assert_eq!(first, retention::RETENTION_BATCH as u64);
    drop(stop);

    // Running: the rest, in batches with a pause between them.
    let (_stop, shutdown) = watch::channel(false);
    let started = std::time::Instant::now();
    let rest = retention::delete_finished_events(&db.pool, Duration::days(30), now, &shutdown)
        .await
        .unwrap();
    assert_eq!(rest, 150);
    assert!(
        started.elapsed() >= retention::RETENTION_PAUSE,
        "paused between the two batches"
    );
    assert_eq!(db.count("SELECT count(*) FROM webhook_events").await, 0);

    db.cleanup().await;
}

#[tokio::test]
async fn concurrent_recording_loses_no_update() {
    let db = TestDb::new().await.with_intel_schema().await;
    let config = intel_config();
    let pool = db.extra_pool(config.database_max_connections).await;
    let intel = Arc::new(Intel::new(
        &config,
        pool,
        Arc::new(resend_router::intel::dns::NoDns),
    ));
    let (_stop, shutdown) = watch::channel(false);
    let (recorder, _task) =
        resend_router::intel::recorder::Recorder::spawn(Arc::clone(&intel), shutdown);

    // 300 events for five addresses on one domain and one sender, interleaved, so concurrent
    // transactions contend for the same address, domain and sender-day rows.
    for index in 0..300 {
        let (event_type, bounce) = match index % 3 {
            0 => ("email.sent", None),
            1 => ("email.delivered", None),
            _ => ("email.bounced", Some("Permanent")),
        };
        let body = event_body(
            event_type,
            SENDER,
            &format!("person-{}@contended.example", index % 5),
            bounce,
        );
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("svix-id", format!("msg_contended_{index}").parse().unwrap());
        assert!(recorder.submit(&headers, &bytes::Bytes::from(body)));
    }
    assert!(recorder.wait_idle(std::time::Duration::from_secs(60)).await);

    assert_eq!(db.count("SELECT count(*) FROM intel_facts").await, 300);
    let domain = sqlx::query_as::<_, (i64, i64, i64)>(
        "SELECT addresses, delivered, hard_bounces FROM intel_domains WHERE domain = 'contended.example'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(domain, (5, 100, 100));
    assert_eq!(
        db.count("SELECT sum(delivered)::bigint FROM intel_addresses")
            .await,
        100
    );
    assert_eq!(
        db.count("SELECT sum(sent)::bigint FROM intel_sender_daily")
            .await,
        100
    );

    intel.pool.close().await;
    db.cleanup().await;
}

#[tokio::test]
async fn the_schema_step_gives_up_when_another_session_holds_its_lock() {
    use resend_router::intel::schema::{self, SCHEMA_LOCK_KEY, SchemaLimits};
    use std::time::{Duration as StdDuration, Instant};

    let db = TestDb::new().await;
    // Another session holds the schema lock (the key is per database, so keep this short).
    let mut holder = db.pool.acquire().await.unwrap();
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(SCHEMA_LOCK_KEY)
        .execute(&mut *holder)
        .await
        .unwrap();

    // The lock timeout ends the wait...
    let started = Instant::now();
    let by_lock_timeout = schema::apply_within(
        &db.pool,
        SchemaLimits {
            lock_timeout: StdDuration::from_millis(300),
            statement_timeout: StdDuration::from_secs(5),
            total: StdDuration::from_secs(10),
        },
    )
    .await;
    assert!(by_lock_timeout.is_err());
    assert!(
        started.elapsed() < StdDuration::from_secs(3),
        "{:?}",
        started.elapsed()
    );

    // ...and so does the overall limit, whatever the lock timeout.
    let started = Instant::now();
    let by_total = schema::apply_within(
        &db.pool,
        SchemaLimits {
            lock_timeout: StdDuration::from_secs(60),
            statement_timeout: StdDuration::from_secs(60),
            total: StdDuration::from_millis(500),
        },
    )
    .await;
    let elapsed = started.elapsed();
    assert!(by_total.unwrap_err().to_string().contains("longer than"));
    assert!(elapsed >= StdDuration::from_millis(500) && elapsed < StdDuration::from_secs(3));

    // Nothing was created while it waited.
    assert_eq!(
        db.count("SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name LIKE 'intel%'")
            .await,
        0
    );

    sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(SCHEMA_LOCK_KEY)
        .execute(&mut *holder)
        .await
        .unwrap();
    drop(holder);
    assert_eq!(
        schema::apply_within(&db.pool, SchemaLimits::default())
            .await
            .unwrap(),
        4
    );

    db.cleanup().await;
}

#[tokio::test]
async fn event_retention_waits_for_a_backfill_that_really_finished() {
    use resend_router::maintenance::event_retention_allowed;

    let db = TestDb::new().await;
    // Without intelligence configured, event retention may run.
    assert!(event_retention_allowed(&db.pool, false, false).await);
    // Configured, but the schema step failed: no intelligence tables, no backfill. Wait.
    assert!(!event_retention_allowed(&db.pool, true, false).await);

    let db = db.with_intel_schema().await;
    // Tables, but the backfill has not finished.
    assert!(!event_retention_allowed(&db.pool, true, false).await);

    let config = intel_config();
    let intel = Intel::new(
        &config,
        db.extra_pool(2).await,
        Arc::new(resend_router::intel::dns::NoDns),
    );
    let (_stop, shutdown) = watch::channel(false);
    assert!(matches!(
        backfill::backfill_once(&intel, &shutdown).await.unwrap(),
        BackfillResult::Completed { .. }
    ));
    assert!(event_retention_allowed(&db.pool, true, false).await);

    intel.pool.close().await;
    db.cleanup().await;
}

/// Round 6, S10: a different INTEL_HASH_KEY is noticed.
#[tokio::test]
async fn the_hash_key_is_compared_with_its_stored_check_value() {
    use resend_router::intel::keycheck::{self, KeyCheck};
    let db = TestDb::new().await.with_intel_schema().await;
    let key = b"made-up-intel-hash-key-0123456789abcdef";
    let other = b"made-up-other-intel-hash-key-0123456789";

    // An operator command never records the first value.
    assert_eq!(
        keycheck::compare(&db.pool, key).await.unwrap(),
        KeyCheck::Missing
    );
    assert_eq!(db.count("SELECT count(*) FROM intel_key_check").await, 0);

    assert_eq!(
        keycheck::verify_or_record(&db.pool, key).await.unwrap(),
        KeyCheck::Recorded
    );
    assert_eq!(
        keycheck::verify_or_record(&db.pool, key).await.unwrap(),
        KeyCheck::Matches
    );
    assert_eq!(
        keycheck::compare(&db.pool, key).await.unwrap(),
        KeyCheck::Matches
    );
    assert_eq!(
        keycheck::verify_or_record(&db.pool, other).await.unwrap(),
        KeyCheck::Mismatch
    );
    assert_eq!(
        keycheck::compare(&db.pool, other).await.unwrap(),
        KeyCheck::Mismatch
    );
    // The stored value is the truncated check value, never the key.
    let stored = sqlx::query_scalar::<_, String>("SELECT check_value FROM intel_key_check")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(stored, keycheck::check_value(key));
    assert_eq!(stored.len(), 16);

    db.cleanup().await;
}

/// Round 6, S11: the intelligence pool's sessions have a statement and a lock timeout, and a
/// fact lost to a lock wait is counted in `recording.dropped_since_start`.
#[tokio::test]
async fn a_fact_lost_to_a_lock_wait_is_counted_as_dropped() {
    let app = spawn_app(AppOptions::default()).await;
    let intel = app.intel.clone().unwrap();
    let limits = sqlx::query_as::<_, (String, String)>(
        "SELECT current_setting('statement_timeout'), current_setting('lock_timeout')",
    )
    .fetch_one(&intel.pool)
    .await
    .unwrap();
    assert_eq!(limits, ("5s".to_string(), "2s".to_string()));

    app.send_event("email.delivered", SENDER, "locked@customer.example", None)
        .await;
    // Another session (a forget, say) holds the address row.
    let mut holder = app.db.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM intel_addresses WHERE domain = 'customer.example' FOR UPDATE")
        .execute(&mut *holder)
        .await
        .unwrap();

    let started = std::time::Instant::now();
    app.send_event("email.delivered", SENDER, "locked@customer.example", None)
        .await;
    let waited = started.elapsed();
    holder.rollback().await.unwrap();

    // Round 7: at least the 2 s lock timeout; the upper bound allows the recording's own 3 s
    // limit plus a loaded machine.
    assert!(
        waited >= std::time::Duration::from_secs(2) && waited < std::time::Duration::from_secs(5),
        "gave up at the 2 s lock timeout: {waited:?}"
    );
    assert_eq!(app.recorder.as_ref().unwrap().dropped(), 1);
    let health: Value = serde_json::from_slice(
        &app.http
            .get(format!("{}/v1/health/sending", app.base_url))
            .bearer_auth(CLIENT_TOKEN)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(health["recording"]["dropped_since_start"], 1, "{health}");
    // The lost event left nothing half-written.
    assert_eq!(app.db.count("SELECT count(*) FROM intel_facts").await, 1);

    app.cleanup().await;
}

/// Round 6, S7: a lookup that started earlier but finished later never replaces a newer cached
/// result.
#[tokio::test]
async fn an_older_lookup_never_replaces_a_newer_cached_one() {
    use resend_router::intel::{dns::MailRecords, store};
    let db = TestDb::new().await.with_intel_schema().await;
    let domain = "raced.example";
    let now = OffsetDateTime::now_utc();
    let complete = common::healthy_records(domain);
    let partial = MailRecords {
        has_address: None,
        ..common::healthy_records(domain)
    };

    store::save_dns(&db.pool, domain, now, &complete)
        .await
        .unwrap();
    store::save_dns(&db.pool, domain, now - Duration::seconds(2), &partial)
        .await
        .unwrap();
    let mut connection = db.pool.acquire().await.unwrap();
    let cached = store::load_dns(&mut connection, domain)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cached.records, complete);
    assert_eq!(cached.checked_at.unix_timestamp(), now.unix_timestamp());

    // A newer one still replaces it.
    store::save_dns(&db.pool, domain, now + Duration::seconds(1), &partial)
        .await
        .unwrap();
    let cached = store::load_dns(&mut connection, domain)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cached.records, partial);
    drop(connection);

    db.cleanup().await;
}
