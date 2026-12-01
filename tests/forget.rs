//! Round 5, item 2: undoing what the router learned. A provider that rejects our mail for a
//! few hours teaches the router that good addresses are dead; the operator forgets the bounces
//! of that range, or one address. All secrets and addresses here are made up.

mod common;

use common::{AppOptions, StubAnswer, TestApp, reasons, spawn_app, throwaway_records};
use resend_router::intel::{
    address::parse_address,
    forget::{self, ForgetCounts, Reason},
};
use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

const SENDER: &str = "Stable <noreply@stable.example>";

async fn app() -> TestApp {
    spawn_app(AppOptions::default()).await
}

/// Posts an event that happened at `at`.
async fn event(
    app: &TestApp,
    event_type: &str,
    to: &str,
    bounce: Option<&str>,
    at: OffsetDateTime,
) {
    let mut data = json!({
        "email_id": Uuid::new_v4().to_string(),
        "from": SENDER,
        "to": [to],
        "subject": "Made-up subject",
    });
    if let Some(bounce_type) = bounce {
        data["bounce"] = json!({ "message": "made-up", "subType": "General", "type": bounce_type });
    }
    let body = serde_json::to_vec(&json!({
        "type": event_type,
        "created_at": at.format(&Rfc3339).unwrap(),
        "data": data,
    }))
    .unwrap();
    let status = app
        .post_webhook(&format!("msg_{}", Uuid::new_v4().simple()), &body)
        .await;
    assert!(status.is_success());
}

async fn bounce(app: &TestApp, to: &str, at: OffsetDateTime) {
    event(app, "email.bounced", to, Some("Permanent"), at).await;
}

fn reason(text: &str) -> Reason {
    Reason::parse(text).unwrap()
}

async fn verdict(app: &TestApp, address: &str) -> (String, Vec<String>) {
    let body: Value = app.check(address, "signup").await;
    (
        body["verdict"].as_str().unwrap().to_string(),
        reasons(&body),
    )
}

async fn learned_state(app: &TestApp, domain: &str) -> String {
    sqlx::query_scalar::<_, String>("SELECT learned_state FROM intel_domains WHERE domain = $1")
        .bind(domain)
        .fetch_one(&app.db.pool)
        .await
        .unwrap()
}

/// Every audit column as text, to look for addresses and digests.
async fn audit_rows(app: &TestApp) -> Vec<String> {
    sqlx::query_scalar::<_, String>(
        "SELECT row_to_json(a)::text FROM intel_audit a ORDER BY created_at",
    )
    .fetch_all(&app.db.pool)
    .await
    .unwrap()
}

fn hash(app: &TestApp, address: &str) -> String {
    app.intel
        .as_ref()
        .unwrap()
        .hasher
        .hash(&parse_address(address).unwrap())
}

#[tokio::test]
async fn forgetting_a_provider_outage_restores_good_addresses_and_recomputes_domains() {
    let app = app().await;
    let now = OffsetDateTime::now_utc();
    let outage = (now - Duration::hours(6))..(now - Duration::hours(2));
    let during = now - Duration::hours(4);

    // Delivered before, bounced during the outage: refused now, good really.
    event(
        &app,
        "email.delivered",
        "good@customer.example",
        None,
        now - Duration::hours(8),
    )
    .await;
    bounce(&app, "good@customer.example", during).await;
    // Bounced long before the outage too (and never delivered): stays refused.
    bounce(&app, "dead@customer.example", now - Duration::days(3)).await;
    bounce(&app, "dead@customer.example", during).await;
    // Bounced during the outage and again after it: stays refused.
    bounce(&app, "again@customer.example", during).await;
    bounce(&app, "again@customer.example", now - Duration::hours(1)).await;
    // Complained: a complaint is not a bounce.
    bounce(&app, "annoyed@customer.example", during).await;
    event(
        &app,
        "email.complained",
        "annoyed@customer.example",
        None,
        now - Duration::hours(3),
    )
    .await;
    // A throwaway-shaped domain learned as blocked only from outage bounces.
    let shaped = "shaped-outage.example";
    app.dns
        .set(shaped, StubAnswer::Records(throwaway_records(shaped)));
    app.check(&format!("someone@{shaped}"), "signup").await;
    for local in ["a", "b", "c"] {
        bounce(&app, &format!("{local}@{shaped}"), during).await;
    }
    assert_eq!(learned_state(&app, shaped).await, "blocked");

    for address in [
        "good@customer.example",
        "dead@customer.example",
        "again@customer.example",
    ] {
        assert_eq!(verdict(&app, address).await.0, "refuse", "{address}");
    }

    // The dry run counts and changes nothing.
    let dry = forget::forget_bounces(&app.db.pool, outage.clone(), &reason("dry"), true, now)
        .await
        .unwrap();
    assert_eq!(
        dry,
        ForgetCounts {
            facts: 7,
            addresses: 7,
            addresses_cleared: 4,
            domains: 2,
            domains_changed: 1
        }
    );
    assert_eq!(verdict(&app, "good@customer.example").await.0, "refuse");
    assert_eq!(learned_state(&app, shaped).await, "blocked");
    assert!(
        audit_rows(&app).await.is_empty(),
        "a dry run writes no audit row"
    );

    let done = forget::forget_bounces(
        &app.db.pool,
        outage.clone(),
        &reason("provider rejected all mail 10-14 UTC (ticket 123)"),
        false,
        now,
    )
    .await
    .unwrap();
    assert_eq!(done, dry, "the dry run said what would happen");

    assert_eq!(
        verdict(&app, "good@customer.example").await,
        ("allow".to_string(), vec![])
    );
    assert_eq!(
        verdict(&app, "dead@customer.example").await,
        (
            "refuse".to_string(),
            vec!["address_hard_bounced".to_string()]
        )
    );
    assert_eq!(verdict(&app, "again@customer.example").await.0, "refuse");
    assert_eq!(
        verdict(&app, "annoyed@customer.example").await,
        ("refuse".to_string(), vec!["address_complained".to_string()])
    );
    let dead = app.check("dead@customer.example", "signup").await;
    assert_eq!(dead["address"]["hard_bounces"], 1);
    // Recomputed: no recent bounce is left at the shaped domain, so its learning ends.
    assert_eq!(learned_state(&app, shaped).await, "ok");
    assert_eq!(
        app.db
            .count("SELECT hard_bounces FROM intel_domains WHERE domain = 'shaped-outage.example'")
            .await,
        0
    );

    // One audit row with the reason and counts, and nothing that is an address or a digest.
    let rows = audit_rows(&app).await;
    assert_eq!(rows.len(), 1);
    assert!(
        rows[0].contains("provider rejected all mail"),
        "{}",
        rows[0]
    );
    assert!(rows[0].contains(r#""addresses_cleared":4"#), "{}", rows[0]);
    for address in [
        "good@customer.example",
        "dead@customer.example",
        "a@shaped-outage.example",
    ] {
        assert!(!rows[0].contains(address));
        assert!(!rows[0].contains(&hash(&app, address)));
    }

    // Running it again changes nothing (the facts are marked), and says so.
    let again = forget::forget_bounces(&app.db.pool, outage, &reason("again"), false, now)
        .await
        .unwrap();
    assert_eq!(again, ForgetCounts::default());
    assert_eq!(verdict(&app, "dead@customer.example").await.0, "refuse");

    app.cleanup().await;
}

#[tokio::test]
async fn a_replayed_webhook_of_a_forgotten_bounce_teaches_nothing() {
    let app = app().await;
    let now = OffsetDateTime::now_utc();
    let at = now - Duration::hours(3);
    let body = serde_json::to_vec(&json!({
        "type": "email.bounced",
        "created_at": at.format(&Rfc3339).unwrap(),
        "data": {
            "email_id": "made-up-replayed",
            "from": SENDER,
            "to": ["replayed@customer.example"],
            "bounce": { "type": "Permanent", "subType": "General", "message": "made-up" }
        }
    }))
    .unwrap();
    app.post_webhook("msg_replayed", &body).await;
    assert_eq!(verdict(&app, "replayed@customer.example").await.0, "refuse");

    forget::forget_bounces(
        &app.db.pool,
        (now - Duration::hours(4))..now,
        &reason("outage"),
        false,
        now,
    )
    .await
    .unwrap();
    assert_eq!(verdict(&app, "replayed@customer.example").await.0, "allow");

    // Resend redelivers the same event: a duplicate, nothing learned again.
    app.post_webhook("msg_replayed", &body).await;
    assert_eq!(verdict(&app, "replayed@customer.example").await.0, "allow");

    app.cleanup().await;
}

#[tokio::test]
async fn bounces_older_than_the_facts_are_forgotten_from_the_address_row() {
    let app = app().await;
    let now = OffsetDateTime::now_utc();
    let long_ago = now - Duration::days(60);
    bounce(&app, "old-outage@customer.example", long_ago).await;
    // The facts' retention has run: only the address row remembers.
    sqlx::query("DELETE FROM intel_facts")
        .execute(&app.db.pool)
        .await
        .unwrap();
    assert_eq!(
        verdict(&app, "old-outage@customer.example").await.0,
        "refuse"
    );

    let counts = forget::forget_bounces(
        &app.db.pool,
        (long_ago - Duration::hours(1))..(long_ago + Duration::hours(1)),
        &reason("outage two months ago"),
        false,
        now,
    )
    .await
    .unwrap();
    assert_eq!(
        (counts.facts, counts.addresses, counts.addresses_cleared),
        (0, 1, 1)
    );
    assert_eq!(
        verdict(&app, "old-outage@customer.example").await.0,
        "allow"
    );

    app.cleanup().await;
}

#[tokio::test]
async fn forgetting_one_address_removes_it_and_recomputes_its_domain() {
    let app = app().await;
    let now = OffsetDateTime::now_utc();
    let domain = "shaped-one.example";
    app.dns
        .set(domain, StubAnswer::Records(throwaway_records(domain)));
    app.check(&format!("someone@{domain}"), "signup").await;
    for local in ["a", "b", "c"] {
        bounce(&app, &format!("{local}@{domain}"), now - Duration::hours(1)).await;
    }
    assert_eq!(learned_state(&app, domain).await, "blocked");
    let forgotten = format!("a@{domain}");
    let forgotten_hash = hash(&app, &forgotten);

    let intel = app.intel.clone().unwrap();
    let counts = forget::forget_address(
        &app.db.pool,
        &intel.hasher,
        &parse_address(&forgotten).unwrap(),
        &reason("the person asked us to forget them"),
        now,
    )
    .await
    .unwrap();
    assert_eq!(
        counts,
        ForgetCounts {
            facts: 1,
            addresses: 1,
            addresses_cleared: 1,
            domains: 1,
            domains_changed: 1
        }
    );

    // Nothing left that holds its digest.
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT (SELECT count(*) FROM intel_addresses WHERE address_hash = $1) + (SELECT count(*) FROM intel_facts WHERE recipient_hash = $1)"
        )
        .bind(&forgotten_hash)
        .fetch_one(&app.db.pool)
        .await
        .unwrap(),
        0
    );
    // Its facts keep no Resend email id either (it joins to the raw event).
    assert_eq!(
        app.db
            .count("SELECT count(*) FROM intel_facts WHERE recipient_hash IS NULL AND resend_email_id IS NOT NULL")
            .await,
        0
    );
    assert_eq!(
        app.db
            .count("SELECT count(*) FROM intel_facts WHERE recipient_hash IS NULL")
            .await,
        1,
        "the fact row itself stays"
    );
    let body = app.check(&forgotten, "signup").await;
    assert_eq!(body["address"]["known"], false);
    // Two bounced addresses remain: suspect, recomputed with the cached shape.
    assert_eq!(learned_state(&app, domain).await, "suspect");
    assert_eq!(body["domain"]["hard_bounces"], 2);

    // An address the router never saw: nothing to do, still audited.
    let unknown = forget::forget_address(
        &app.db.pool,
        &intel.hasher,
        &parse_address("never-seen@customer.example").unwrap(),
        &reason("asked"),
        now,
    )
    .await
    .unwrap();
    assert_eq!(unknown, ForgetCounts::default());

    let rows = audit_rows(&app).await;
    assert_eq!(rows.len(), 2);
    for row in &rows {
        assert!(!row.contains(&forgotten), "{row}");
        assert!(!row.contains(&forgotten_hash), "{row}");
        assert!(!row.contains("never-seen"), "{row}");
    }

    app.cleanup().await;
}

/// Round 6, M1: forgetting the one address that ever received mail at a small domain must not
/// make the domain `suspect` or `blocked` for its colleagues.
#[tokio::test]
async fn forgetting_the_only_delivered_address_keeps_the_domain_ok() {
    let app = app().await;
    let now = OffsetDateTime::now_utc();
    let domain = "small-company.example";
    app.dns
        .set(domain, StubAnswer::Records(throwaway_records(domain)));
    app.check(&format!("someone@{domain}"), "signup").await;
    event(
        &app,
        "email.delivered",
        &format!("good@{domain}"),
        None,
        now - Duration::days(20),
    )
    .await;
    for local in ["mistyped-1", "mistyped-2", "mistyped-3"] {
        bounce(&app, &format!("{local}@{domain}"), now - Duration::days(3)).await;
    }
    assert_eq!(
        learned_state(&app, domain).await,
        "ok",
        "the delivery keeps it ok"
    );

    let intel = app.intel.clone().unwrap();
    let counts = forget::forget_address(
        &app.db.pool,
        &intel.hasher,
        &parse_address(&format!("good@{domain}")).unwrap(),
        &reason("the person asked to be forgotten"),
        now,
    )
    .await
    .unwrap();
    assert_eq!((counts.addresses, counts.domains_changed), (1, 0));
    assert_eq!(learned_state(&app, domain).await, "ok");
    assert_eq!(
        app.db
            .count("SELECT delivered FROM intel_domains WHERE domain = 'small-company.example'")
            .await,
        1,
        "the domain keeps the delivery"
    );
    // A colleague is still welcome.
    let colleague = app.check(&format!("colleague@{domain}"), "signup").await;
    assert_ne!(colleague["verdict"], "refuse", "{colleague}");
    assert!(!reasons(&colleague).contains(&"domain_blocked".to_string()));

    app.cleanup().await;
}

/// Round 6: a suppression in the range, at SQL level. `email.suppressed` makes an address
/// `bounced`; forgetting the range undoes it, and the fact is marked.
#[tokio::test]
async fn a_suppression_in_the_range_is_forgotten() {
    let app = app().await;
    let now = OffsetDateTime::now_utc();
    let range = (now - Duration::hours(4))..(now - Duration::hours(2));
    event(
        &app,
        "email.suppressed",
        "suppressed-in-range@customer.example",
        None,
        now - Duration::hours(3),
    )
    .await;
    event(
        &app,
        "email.suppressed",
        "suppressed-later@customer.example",
        None,
        now - Duration::hours(1),
    )
    .await;
    for address in [
        "suppressed-in-range@customer.example",
        "suppressed-later@customer.example",
    ] {
        assert_eq!(verdict(&app, address).await.0, "refuse", "{address}");
    }
    let state_of = |address: &'static str| {
        let (pool, hash) = (app.db.pool.clone(), hash(&app, address));
        async move {
            sqlx::query_as::<_, (String, i64, Option<OffsetDateTime>)>(
                "SELECT state, suppressions, last_suppressed_at FROM intel_addresses WHERE address_hash = $1",
            )
            .bind(hash)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };

    let counts = forget::forget_bounces(&app.db.pool, range, &reason("outage"), false, now)
        .await
        .unwrap();
    assert_eq!(
        (counts.facts, counts.addresses, counts.addresses_cleared),
        (1, 1, 1)
    );
    assert_eq!(
        state_of("suppressed-in-range@customer.example").await,
        ("ok".to_string(), 0, None)
    );
    assert_eq!(
        state_of("suppressed-later@customer.example").await.0,
        "bounced",
        "outside the range: kept"
    );
    assert_eq!(
        app.db
            .count(
                "SELECT count(*) FROM intel_forgotten_facts x JOIN intel_facts f ON f.id = x.fact_id WHERE f.signal = 'suppressed'"
            )
            .await,
        1
    );

    app.cleanup().await;
}

/// Round 6: a forget running while the recorder writes neither deadlocks nor loses an event,
/// and an event recorded meanwhile is kept.
#[tokio::test]
async fn a_forget_while_the_recorder_writes_loses_nothing() {
    let app = app().await;
    let now = OffsetDateTime::now_utc();
    let range = (now - Duration::hours(4))..(now - Duration::hours(2));
    for index in 0..60 {
        bounce(
            &app,
            &format!("outage-{index}@busy.example"),
            now - Duration::hours(3),
        )
        .await;
    }
    let facts_before = app.db.count("SELECT count(*) FROM intel_facts").await;

    // Meanwhile: new bounces (after the range) for the first 20, deliveries elsewhere.
    let mut writes = Vec::new();
    for index in 0..200 {
        let (to, bounce_type, event_type) = if index < 20 {
            (
                format!("outage-{index}@busy.example"),
                Some("Permanent"),
                "email.bounced",
            )
        } else {
            (
                format!("other-{index}@busy.example"),
                None,
                "email.delivered",
            )
        };
        let mut data =
            json!({ "email_id": Uuid::new_v4().to_string(), "from": SENDER, "to": [to] });
        if let Some(bounce_type) = bounce_type {
            data["bounce"] =
                json!({ "type": bounce_type, "subType": "General", "message": "made-up" });
        }
        writes.push(
            serde_json::to_vec(&json!({
                "type": event_type,
                "created_at": now.format(&Rfc3339).unwrap(),
                "data": data,
            }))
            .unwrap(),
        );
    }
    // Round 7: force the overlap. Another session holds one outage address's row, so the
    // forget stops in the middle of its transaction (holding the rows before it) and waits;
    // the recorder writes meanwhile; then the row is released.
    let mut holder = app.db.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM intel_addresses WHERE address_hash = $1 FOR UPDATE")
        .bind(hash(&app, "outage-59@busy.example"))
        .execute(&mut *holder)
        .await
        .unwrap();
    let (rebounces, deliveries) = writes.split_at(20);
    let driving = async {
        // 1. The forget is waiting for the held row.
        let started = std::time::Instant::now();
        while app
            .db
            .count(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE '%fact_stats%'",
            )
            .await
            == 0
        {
            assert!(started.elapsed() < std::time::Duration::from_secs(3), "the forget never waited");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        // 2. While it waits, deliveries are recorded (they touch no row it holds).
        for (index, body) in deliveries.iter().enumerate() {
            let status = app
                .post_webhook_unsettled(&format!("msg_busy_delivery_{index}"), body)
                .await;
            assert!(status.is_success());
        }
        app.settle().await;
        let recorded_during = app.db.count("SELECT count(*) FROM intel_facts").await - facts_before;
        // 3. New bounces for outage addresses, some of which wait for the forget's rows.
        for (index, body) in rebounces.iter().enumerate() {
            let status = app
                .post_webhook_unsettled(&format!("msg_busy_rebounce_{index}"), body)
                .await;
            assert!(status.is_success());
        }
        // 4. Let the forget go on.
        holder.rollback().await.unwrap();
        recorded_during
    };
    let outage = reason("outage");
    let (counts, recorded_during) = tokio::join!(
        forget::forget_bounces(&app.db.pool, range, &outage, false, now),
        driving
    );
    let counts = counts.unwrap();
    app.settle().await;
    assert_eq!(
        recorded_during, 180,
        "recorded while the forget held its rows"
    );

    assert_eq!(app.recorder.as_ref().unwrap().dropped(), 0, "no event lost");
    assert_eq!(
        app.db.count("SELECT count(*) FROM intel_facts").await,
        facts_before + 200
    );
    assert_eq!(counts.facts, 60);
    // The 20 that bounced again are refused for that newer bounce; the other 40 are ok.
    for index in 0..60 {
        let expected = if index < 20 { "refuse" } else { "allow" };
        assert_eq!(
            verdict(&app, &format!("outage-{index}@busy.example"))
                .await
                .0,
            expected,
            "outage-{index}"
        );
    }

    app.cleanup().await;
}

/// The binary itself: the address comes from standard input, and nothing it prints or logs
/// holds the address or its digest.
#[tokio::test]
async fn the_subcommand_reads_the_address_from_standard_input_and_never_prints_it() {
    let app = app().await;
    let address = "stdin-person@customer.example";
    bounce(
        &app,
        address,
        OffsetDateTime::now_utc() - Duration::hours(1),
    )
    .await;
    let digest = hash(&app, address);

    let base = std::env::var("TEST_DATABASE_URL").unwrap();
    let separator = if base.contains('?') { '&' } else { '?' };
    let database_url = format!("{base}{separator}options[search_path]={}", app.db.schema);
    let run = |args: &[&str], stdin: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_resend-router"))
            .args(args)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("RUST_LOG", "info")
            .env("DATABASE_URL", &database_url)
            .env("RESEND_WEBHOOK_SECRET", common::resend_secret())
            .env("ROUTER_SIGNING_SECRET", common::ROUTER_SECRET)
            .env(
                "DESTINATIONS_JSON",
                r#"[{"name":"routed","url":"http://127.0.0.1:9/unused","from_domains":["routed.example"]}]"#,
            )
            .env("INTEL_HASH_KEY", std::str::from_utf8(common::HASH_KEY).unwrap())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).to_string()
                + &String::from_utf8_lossy(&output.stderr),
        )
    };

    // An address on the command line is refused, and not repeated.
    let (code, output) = run(&["forget-address", address, "--reason", "asked"], "");
    assert_eq!(code, Some(2), "{output}");
    assert!(!output.contains("stdin-person"), "{output}");

    let (code, output) = run(
        &["forget-address", "--reason", "the person asked by mail"],
        &format!("  {address}\n"),
    );
    assert_eq!(code, Some(0), "{output}");
    assert!(
        output.contains("operator forgot learned email intelligence"),
        "{output}"
    );
    assert!(output.contains("Forgot the address"), "{output}");
    assert!(!output.contains("stdin-person"), "{output}");
    assert!(!output.contains(&digest), "{output}");
    assert_eq!(verdict(&app, address).await, ("allow".to_string(), vec![]));
    assert_eq!(audit_rows(&app).await.len(), 1);

    let (code, output) = run(
        &[
            "forget-bounces",
            "--from",
            "2026-01-01T00:00:00Z",
            "--to",
            "2026-01-02T00:00:00Z",
            "--reason",
            "nothing in this range",
            "--dry-run",
        ],
        "",
    );
    assert_eq!(code, Some(0), "{output}");
    assert!(output.contains("Dry run, nothing changed"), "{output}");
    assert_eq!(
        audit_rows(&app).await.len(),
        1,
        "a dry run writes no audit row"
    );

    app.cleanup().await;
}

/// How long `forget-bounces` takes on a big table. Ignored by default; run with
/// `cargo test --test forget -- --ignored --nocapture`.
#[tokio::test]
#[ignore = "benchmark; run explicitly"]
async fn forget_bounces_at_scale() {
    let db = common::TestDb::new().await.with_intel_schema().await;
    let now = OffsetDateTime::now_utc();
    // 5,000 addresses that bounced in the range, 195,000 other facts over 30 days.
    sqlx::raw_sql(
        r#"
        INSERT INTO intel_addresses (address_hash, domain, hard_bounces, first_seen_at, last_event_at,
                                     last_hard_bounce_at, state, updated_at)
        SELECT md5('a' || n), 'd' || (n % 200) || '.example', 1, now() - interval '3 hours',
               now() - interval '3 hours', now() - interval '3 hours', 'bounced', now()
        FROM generate_series(1, 5000) n;
        INSERT INTO intel_facts (id, source_svix_id, event_type, signal, recipient_count,
                                 recipient_domain, recipient_hash, event_at, received_at, origin)
        SELECT gen_random_uuid(), 'msg_bounce_' || n, 'email.bounced', 'hard_bounce', 1,
               'd' || (n % 200) || '.example', md5('a' || n), now() - interval '3 hours', now(), 'webhook'
        FROM generate_series(1, 5000) n;
        INSERT INTO intel_facts (id, source_svix_id, event_type, signal, recipient_count,
                                 recipient_domain, recipient_hash, event_at, received_at, origin)
        SELECT gen_random_uuid(), 'msg_other_' || n, 'email.delivered', 'delivered', 1,
               'e' || (n % 500) || '.example', md5('b' || n), now() - (n % 30) * interval '1 day', now(), 'webhook'
        FROM generate_series(1, 195000) n;
        INSERT INTO intel_domains (domain, addresses, hard_bounces, first_seen_at, last_event_at, updated_at)
        SELECT 'd' || n || '.example', 25, 25, now(), now(), now() FROM generate_series(0, 199) n;
        ANALYZE intel_facts; ANALYZE intel_addresses;
        "#,
    )
    .execute(&db.pool)
    .await
    .unwrap();

    let started = std::time::Instant::now();
    let counts = forget::forget_bounces(
        &db.pool,
        (now - Duration::hours(4))..(now - Duration::hours(2)),
        &reason("bench"),
        false,
        now,
    )
    .await
    .unwrap();
    println!(
        "BENCH forget-bounces over 200,000 facts: {counts:?} in {:.2} s",
        started.elapsed().as_secs_f64()
    );
    assert_eq!(
        (counts.facts, counts.addresses, counts.addresses_cleared),
        (5000, 5000, 5000)
    );

    db.cleanup().await;
}
