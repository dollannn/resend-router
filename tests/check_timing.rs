//! Round 5, item 1: `/v1/check` answers inside its callers' limit. The products give up after
//! 1.5 s and send the mail; the router promises 1.2 s, waits at most 0.9 s for DNS, answers a
//! verdict that needs no DNS without starting a lookup, and lets a slow lookup finish in the
//! background so the next check gets the full verdict.

mod common;

use common::{
    AppOptions, CLIENT_TOKEN, StubAnswer, TestApp, reasons, spawn_app, throwaway_records,
};
use resend_router::intel::lookup::MAX_LOOKUPS_IN_FLIGHT;
use serde_json::{Value, json};
use std::time::{Duration, Instant};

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

    // A 33rd domain is answered at once, without a lookup.
    app.dns.set("one-too-many.example", StubAnswer::Hang);
    let (body, elapsed) = timed_check(&app, "x@one-too-many.example", "signup").await;
    assert_verdict(&body, "allow", &["domain_unknown"]);
    assert!(elapsed < Duration::from_millis(300), "took {elapsed:?}");
    assert_eq!(app.dns.lookup_count(), MAX_LOOKUPS_IN_FLIGHT);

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
    let refresh = || {
        resend_router::intel::store::refresh_learned_domains(
            &intel.pool,
            intel.dns.as_ref(),
            time::OffsetDateTime::now_utc(),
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
