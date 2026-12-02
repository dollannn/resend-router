//! Round 5, item 1: `/v1/check` answers inside its callers' limit. The products give up after
//! 1.5 s and send the mail; the router promises 1.2 s, waits at most 0.9 s for DNS, answers a
//! verdict that needs no DNS without starting a lookup, and lets a slow lookup finish in the
//! background so the next check gets the full verdict.

mod common;

use common::{
    AppOptions, CLIENT_TOKEN, StubAnswer, TestApp, reasons, spawn_app, throwaway_records,
};
use resend_router::intel::{check::CHECK_TIME_LIMIT, lookup::MAX_LOOKUPS_IN_FLIGHT};
use serde_json::{Value, json};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

const PROMISE: Duration = Duration::from_millis(1_200);
const SENDER: &str = "Stable <noreply@stable.example>";

async fn app() -> TestApp {
    spawn_app(AppOptions::default()).await
}

fn assert_verdict(body: &Value, verdict: &str, expected_reasons: &[&str]) {
    assert_eq!(body["verdict"], verdict, "{body}");
    assert_eq!(reasons(body), expected_reasons, "{body}");
}

/// A check and how long it took, end to end over HTTP.
async fn timed_check(app: &TestApp, address: &str, purpose: &str) -> (Value, Duration) {
    let started = Instant::now();
    let body = app.check(address, purpose).await;
    (body, started.elapsed())
}

async fn dns_rows(app: &TestApp, domain: &str) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM intel_domain_dns WHERE domain = $1")
        .bind(domain)
        .fetch_one(&app.db.pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_resolver_that_takes_5_s_is_answered_in_time_and_the_next_ask_from_the_cache() {
    let app = app().await;
    let domain = "slow-throwaway.example";
    app.dns.set(
        domain,
        StubAnswer::Slow(Duration::from_secs(5), throwaway_records(domain)),
    );

    let (first, elapsed) = timed_check(&app, &format!("first@{domain}"), "signup").await;
    assert!(elapsed < PROMISE, "answered in {elapsed:?}");
    assert_verdict(&first, "allow", &["domain_unknown"]);
    assert_eq!(dns_rows(&app, domain).await, 0, "not known yet");

    // The lookup goes on in the background and caches what it finds.
    let waiting = Instant::now();
    while dns_rows(&app, domain).await == 0 {
        assert!(
            waiting.elapsed() < Duration::from_secs(10),
            "the background lookup never cached its result"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(app.dns.lookup_count(), 1);

    // The person who tries again, and the next signup from the domain, get the full verdict.
    for local in ["first", "next"] {
        let (body, elapsed) = timed_check(&app, &format!("{local}@{domain}"), "signup").await;
        assert!(elapsed < Duration::from_millis(300), "took {elapsed:?}");
        assert_verdict(&body, "risky", &["domain_throwaway_pattern"]);
    }
    assert_eq!(app.dns.lookup_count(), 1, "answered from the cache");

    app.cleanup().await;
}

#[tokio::test]
async fn verdicts_that_need_no_dns_never_call_the_resolver() {
    let app = app().await;

    // A domain learned as blocked while its shape was known; then its cached lookup ages.
    let learned = "learned-blocked.example";
    app.dns
        .set(learned, StubAnswer::Records(throwaway_records(learned)));
    app.check(&format!("someone@{learned}"), "signup").await;
    for local in ["a", "b", "c"] {
        app.send_event(
            "email.bounced",
            SENDER,
            &format!("{local}@{learned}"),
            Some("Permanent"),
        )
        .await;
    }
    sqlx::query("UPDATE intel_domain_dns SET checked_at = now() - interval '2 days'")
        .execute(&app.db.pool)
        .await
        .unwrap();

    // An address that hard bounced and one that complained, at a domain never looked up.
    app.send_event(
        "email.bounced",
        SENDER,
        "gone@unlooked.example",
        Some("Permanent"),
    )
    .await;
    app.send_event("email.complained", SENDER, "annoyed@unlooked.example", None)
        .await;
    app.manual("blocked-by-hand.example", "block").await;

    let lookups_before = app.dns.lookup_count();
    for domain in [
        learned,
        "unlooked.example",
        "blocked-by-hand.example",
        "mailinator.com",
        "ruutukf.com",
        "gotypes.com",
    ] {
        app.dns.set(domain, StubAnswer::Panic);
    }

    let cases: [(&str, &str, &[&str]); 8] = [
        ("x@mailinator.com", "signup", &["domain_disposable"]),
        ("x@ruutukf.com", "user_sent", &["domain_disposable"]),
        ("x@gotypes.com", "signup", &["domain_disposable"]),
        (
            "someone-else@learned-blocked.example",
            "signup",
            &["domain_blocked"],
        ),
        ("gone@unlooked.example", "signup", &["address_hard_bounced"]),
        (
            "annoyed@unlooked.example",
            "user_sent",
            &["address_complained"],
        ),
        ("x@blocked-by-hand.example", "signup", &["domain_blocked"]),
        (
            "not an address@mailinator.com",
            "signup",
            &["address_invalid"],
        ),
    ];
    for (address, purpose, expected) in cases {
        let (body, elapsed) = timed_check(&app, address, purpose).await;
        assert_verdict(&body, "refuse", expected);
        assert!(
            elapsed < Duration::from_millis(300),
            "{address}: {elapsed:?}"
        );
    }
    assert_eq!(
        app.dns.lookup_count(),
        lookups_before,
        "no verdict above called the resolver"
    );
    assert_eq!(
        app.intel.as_ref().unwrap().lookups.in_flight(),
        0,
        "none was started"
    );

    // The learned state was not touched by the unknown shape.
    let state = sqlx::query_scalar::<_, String>(
        "SELECT learned_state FROM intel_domains WHERE domain = $1",
    )
    .bind(learned)
    .fetch_one(&app.db.pool)
    .await
    .unwrap();
    assert_eq!(state, "blocked");

    app.cleanup().await;
}

#[tokio::test]
async fn a_verdict_that_dns_can_change_still_looks_up() {
    let app = app().await;
    // Suspect by bounces (risky): DNS can still make it a refusal, so it is looked up.
    let domain = "no-mail-suspect.example";
    for local in ["a", "b"] {
        app.send_event(
            "email.bounced",
            SENDER,
            &format!("{local}@{domain}"),
            Some("Permanent"),
        )
        .await;
    }
    app.dns.set(
        domain,
        StubAnswer::Records(common::missing_domain_records()),
    );

    let body = app.check(&format!("someone@{domain}"), "signup").await;
    assert_verdict(&body, "refuse", &["domain_suspect", "domain_no_mail"]);
    assert_eq!(app.dns.lookup_count(), 1);

    app.cleanup().await;
}

#[tokio::test]
async fn at_most_32_lookups_run_at_once() {
    let app = app().await;
    let domains = (0..MAX_LOOKUPS_IN_FLIGHT)
        .map(|index| format!("hanging-{index}.example"))
        .collect::<Vec<_>>();
    for domain in &domains {
        app.dns.set(domain, StubAnswer::Hang);
    }

    let mut checks = tokio::task::JoinSet::new();
    for domain in &domains {
        let request = app
            .http
            .post(format!("{}/v1/check", app.base_url))
            .header("content-type", "application/json")
            .bearer_auth(CLIENT_TOKEN)
            .body(
                serde_json::to_vec(
                    &json!({ "address": format!("x@{domain}"), "purpose": "signup" }),
                )
                .unwrap(),
            );
        checks.spawn(async move {
            let started = Instant::now();
            let response = request.send().await.unwrap();
            assert_eq!(response.status().as_u16(), 200);
            let body = serde_json::from_slice::<Value>(&response.bytes().await.unwrap()).unwrap();
            (body, started.elapsed())
        });
    }
    while let Some(result) = checks.join_next().await {
        let (body, elapsed) = result.unwrap();
        assert_verdict(&body, "allow", &["domain_unknown"]);
        assert!(elapsed < PROMISE, "answered in {elapsed:?}");
    }
    let intel = app.intel.clone().unwrap();
    assert_eq!(intel.lookups.in_flight(), MAX_LOOKUPS_IN_FLIGHT);
    assert_eq!(app.dns.lookup_count(), MAX_LOOKUPS_IN_FLIGHT);

    // Round 6, S6: a 33rd domain waits for a slot within its DNS wait (no slot frees here),
    // then answers domain_unknown; its lookup stays queued and runs when a slot frees.
    app.dns.set("one-too-many.example", StubAnswer::Hang);
    let (body, elapsed) = timed_check(&app, "x@one-too-many.example", "signup").await;
    assert_verdict(&body, "allow", &["domain_unknown"]);
    assert!(
        elapsed >= Duration::from_millis(850) && elapsed < PROMISE,
        "waited for a slot within its DNS wait: {elapsed:?}"
    );
    assert_eq!(app.dns.lookup_count(), MAX_LOOKUPS_IN_FLIGHT, "not run yet");
    assert_eq!(intel.lookups.pending(), MAX_LOOKUPS_IN_FLIGHT + 1, "queued");

    app.cleanup().await;
}

/// Round 6, S6: a bulk invite of 100 addresses at one uncached domain makes one lookup, and
/// every check gets its result.
#[tokio::test]
async fn checks_of_one_domain_share_one_lookup() {
    let app = app().await;
    let domain = "bulk-invite.example";
    app.dns.set(
        domain,
        StubAnswer::Slow(Duration::from_millis(400), common::missing_domain_records()),
    );

    let mut checks = tokio::task::JoinSet::new();
    for index in 0..100 {
        let request = app
            .http
            .post(format!("{}/v1/check", app.base_url))
            .header("content-type", "application/json")
            .bearer_auth(CLIENT_TOKEN)
            .body(
                serde_json::to_vec(
                    &json!({ "address": format!("invitee-{index}@{domain}"), "purpose": "user_sent" }),
                )
                .unwrap(),
            );
        checks.spawn(async move {
            let started = Instant::now();
            let response = request.send().await.unwrap();
            let body = serde_json::from_slice::<Value>(&response.bytes().await.unwrap()).unwrap();
            (body, started.elapsed())
        });
    }
    while let Some(result) = checks.join_next().await {
        let (body, elapsed) = result.unwrap();
        assert_verdict(&body, "refuse", &["domain_no_mail"]);
        assert!(elapsed < PROMISE, "answered in {elapsed:?}");
    }
    assert_eq!(app.dns.lookup_count(), 1, "one lookup for the whole invite");

    app.cleanup().await;
}

#[tokio::test]
async fn maintenance_looks_at_a_blocked_domain_whose_shape_is_no_longer_known() {
    let app = app().await;
    let domain = "changed-shape.example";
    app.dns
        .set(domain, StubAnswer::Records(throwaway_records(domain)));
    app.check(&format!("someone@{domain}"), "signup").await;
    for local in ["a", "b", "c"] {
        app.send_event(
            "email.bounced",
            SENDER,
            &format!("{local}@{domain}"),
            Some("Permanent"),
        )
        .await;
    }
    let intel = app.intel.clone().unwrap();
    let state = |app: &TestApp| {
        let pool = app.db.pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT learned_state FROM intel_domains WHERE domain = $1",
            )
            .bind(domain)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(state(&app).await, "blocked");

    // Fresh cache: the refresh does not look up.
    let (_running, shutdown) = tokio::sync::watch::channel(false);
    let refresh = || {
        resend_router::intel::refresh::refresh_learned_domains(
            &intel,
            time::OffsetDateTime::now_utc(),
            &shutdown,
        )
    };
    refresh().await.unwrap();
    assert_eq!(app.dns.lookup_count(), 1);

    // The cached lookup ages and the domain's records change: the refresh looks it up again
    // and the domain is no longer blocked.
    sqlx::query("UPDATE intel_domain_dns SET checked_at = now() - interval '2 days'")
        .execute(&app.db.pool)
        .await
        .unwrap();
    app.dns
        .set(domain, StubAnswer::Records(common::healthy_records(domain)));
    refresh().await.unwrap();
    assert_eq!(app.dns.lookup_count(), 2);
    assert_eq!(state(&app).await, "suspect");

    app.cleanup().await;
}

/// Round 6, S2: the learned-state write runs after the answer. A row lock held by another
/// session (a forget, say) used to hold the check until its time limit, and the computed
/// refusal became the fail-open allow.
#[tokio::test]
async fn a_slow_learned_state_write_does_not_turn_a_refusal_into_an_allow() {
    let app = app().await;
    let domain = "write-locked.example";
    for local in ["a", "b", "c"] {
        app.send_event(
            "email.bounced",
            SENDER,
            &format!("{local}@{domain}"),
            Some("Permanent"),
        )
        .await;
    }
    let state = || {
        let pool = app.db.pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT learned_state FROM intel_domains WHERE domain = $1",
            )
            .bind(domain)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    // Recorded without a known shape: suspect, and blocked as soon as the shape is known.
    assert_eq!(state().await, "suspect");
    app.dns
        .set(domain, StubAnswer::Records(throwaway_records(domain)));

    let mut holder = app.db.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM intel_domains WHERE domain = $1 FOR UPDATE")
        .bind(domain)
        .execute(&mut *holder)
        .await
        .unwrap();
    let (body, elapsed) = timed_check(&app, &format!("someone@{domain}"), "signup").await;
    assert_verdict(
        &body,
        "refuse",
        &["domain_blocked", "domain_throwaway_pattern"],
    );
    // Inside the check's limit with room to spare: the old bug waited for the lock until the
    // limit and answered the fail-open allow.
    assert!(
        elapsed < CHECK_TIME_LIMIT - Duration::from_millis(100),
        "took {elapsed:?}"
    );
    holder.rollback().await.unwrap();

    // The write lands once the row is free.
    let waiting = Instant::now();
    while state().await != "blocked" {
        assert!(waiting.elapsed() < Duration::from_secs(3), "never stored");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    app.cleanup().await;
}

/// Round 6, S8: the maintenance re-lookup takes the least recently tried first, remembers a
/// failed try, keeps going past a failing domain, and stops on shutdown.
#[tokio::test]
async fn the_relookup_is_capped_fair_and_survives_failures() {
    use resend_router::intel::refresh::{REFRESH_LOOKUPS_PER_RUN, refresh_learned_domains};
    let app = app().await;
    let intel = app.intel.clone().unwrap();
    // 30 blocked domains, each with three recent hard-bounced addresses, none with a cached
    // lookup; every lookup fails, and the first one panics.
    sqlx::raw_sql(
        r#"
        INSERT INTO intel_domains (domain, addresses, hard_bounces, first_seen_at, last_event_at,
                                   learned_state, updated_at)
        SELECT format('blocked-%s.example', lpad(n::text, 2, '0')), 3, 3, now(), now(), 'blocked', now()
        FROM generate_series(0, 29) n;
        INSERT INTO intel_addresses (address_hash, domain, hard_bounces, first_seen_at, last_event_at,
                                     last_hard_bounce_at, state, updated_at)
        SELECT md5(n::text || '-' || a), format('blocked-%s.example', lpad(n::text, 2, '0')), 1,
               now(), now(), now() - interval '1 day', 'bounced', now()
        FROM generate_series(0, 29) n, generate_series(1, 3) a;
        "#,
    )
    .execute(&app.db.pool)
    .await
    .unwrap();
    let domain = |n: usize| format!("blocked-{n:02}.example");
    for n in 0..30 {
        app.dns.set(&domain(n), StubAnswer::Fail);
    }
    app.dns.set(&domain(0), StubAnswer::Panic);
    let (stop, shutdown) = tokio::sync::watch::channel(false);
    let now = time::OffsetDateTime::now_utc;

    let first = refresh_learned_domains(&intel, now(), &shutdown)
        .await
        .unwrap();
    assert_eq!(first.lookups, REFRESH_LOOKUPS_PER_RUN);
    assert_eq!(
        (first.domains, first.failures),
        (30, 0),
        "the panic did not stop the run"
    );
    let tried_first = app.dns.calls.lock().unwrap().clone();
    assert_eq!(tried_first, (0..25).map(domain).collect::<Vec<_>>());

    // The five never tried come first in the next run, even though every try failed.
    let second = refresh_learned_domains(&intel, now(), &shutdown)
        .await
        .unwrap();
    assert_eq!(second.lookups, REFRESH_LOOKUPS_PER_RUN);
    let tried_second = app.dns.calls.lock().unwrap()[25..].to_vec();
    assert_eq!(tried_second[..5], (25..30).map(domain).collect::<Vec<_>>());
    assert_eq!(
        app.db.count("SELECT count(*) FROM intel_dns_refresh").await,
        30
    );
    // Still blocked: a failed lookup is no evidence.
    assert_eq!(
        app.db
            .count("SELECT count(*) FROM intel_domains WHERE learned_state = 'blocked'")
            .await,
        30
    );

    stop.send(true).unwrap();
    let stopped = refresh_learned_domains(&intel, now(), &shutdown)
        .await
        .unwrap();
    assert_eq!((stopped.lookups, stopped.domains), (0, 0));

    app.cleanup().await;
}

/// Round 7, item 1: 100 concurrent checks of one domain whose learned state is due a write,
/// with the row held by another session: one follow-up write waits, every check answers within
/// its promise, another domain's check and another address's fact still get a connection, and
/// the write lands once the row is free.
#[tokio::test]
async fn a_burst_of_checks_of_a_locked_domain_runs_one_follow_up_write() {
    let app = app().await;
    let intel = app.intel.clone().unwrap();
    let domain = "burst-locked.example";
    for local in ["a", "b", "c"] {
        app.send_event(
            "email.bounced",
            SENDER,
            &format!("{local}@{domain}"),
            Some("Permanent"),
        )
        .await;
    }
    app.dns
        .set(domain, StubAnswer::Records(throwaway_records(domain)));
    let state = || {
        let pool = app.db.pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT learned_state FROM intel_domains WHERE domain = $1",
            )
            .bind(domain)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(state().await, "suspect");

    let mut holder = app.db.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM intel_domains WHERE domain = $1 FOR UPDATE")
        .bind(domain)
        .execute(&mut *holder)
        .await
        .unwrap();
    let locked_at = Instant::now();

    // Watch how many follow-up writes run while the burst is answered.
    let most = Arc::new(AtomicUsize::new(0));
    let watching = Arc::new(AtomicBool::new(true));
    let watcher = {
        let (intel, most, watching) =
            (Arc::clone(&intel), Arc::clone(&most), Arc::clone(&watching));
        tokio::spawn(async move {
            while watching.load(Ordering::SeqCst) {
                most.fetch_max(intel.follow_ups.running(), Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
    };
    let mut checks = tokio::task::JoinSet::new();
    for index in 0..100 {
        let request = app
            .http
            .post(format!("{}/v1/check", app.base_url))
            .header("content-type", "application/json")
            .bearer_auth(CLIENT_TOKEN)
            .body(
                serde_json::to_vec(
                    &json!({ "address": format!("user-{index}@{domain}"), "purpose": "signup" }),
                )
                .unwrap(),
            );
        checks.spawn(async move {
            let started = Instant::now();
            let response = request.send().await.unwrap();
            let body = serde_json::from_slice::<Value>(&response.bytes().await.unwrap()).unwrap();
            (body, started.elapsed())
        });
    }
    while let Some(result) = checks.join_next().await {
        let (body, elapsed) = result.unwrap();
        assert_verdict(
            &body,
            "refuse",
            &["domain_blocked", "domain_throwaway_pattern"],
        );
        assert!(elapsed < PROMISE, "answered in {elapsed:?}");
    }

    // The pool still serves another domain's check and another address's fact.
    let (other, elapsed) = timed_check(&app, "someone@other-healthy.example", "signup").await;
    assert_verdict(&other, "allow", &[]);
    assert!(elapsed < PROMISE, "{elapsed:?}");
    let facts = app.db.count("SELECT count(*) FROM intel_facts").await;
    app.send_event("email.delivered", SENDER, "someone@recorded.example", None)
        .await;
    assert_eq!(
        app.db.count("SELECT count(*) FROM intel_facts").await,
        facts + 1
    );
    assert_eq!(app.recorder.as_ref().unwrap().dropped(), 0);

    watching.store(false, Ordering::SeqCst);
    watcher.await.unwrap();
    assert_eq!(
        most.load(Ordering::SeqCst),
        1,
        "one follow-up write at a time"
    );
    assert_eq!(state().await, "suspect", "still held");
    // Within the write's 2 s lock timeout, so the waiting write is the one that lands.
    assert!(
        locked_at.elapsed() < Duration::from_millis(1_800),
        "{:?}",
        locked_at.elapsed()
    );
    holder.rollback().await.unwrap();

    let waiting = Instant::now();
    while state().await != "blocked" {
        assert!(
            waiting.elapsed() < Duration::from_secs(3),
            "the write never landed"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(intel.follow_ups.running(), 0);

    app.cleanup().await;
}
