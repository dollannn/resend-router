//! `/v1/check` end to end: webhooks in, verdicts out. DNS is a stub.

mod common;

use common::{
    AppOptions, CLIENT_TOKEN, StubAnswer, TestApp, healthy_records, intel_config, reasons,
    spawn_app, throwaway_records,
};
use resend_router::intel::dns::MailRecords;
use serde_json::Value;
use std::time::{Duration, Instant};

const SENDER: &str = "Stable <noreply@stable.example>";

async fn app() -> TestApp {
    spawn_app(AppOptions::default()).await
}

fn assert_verdict(body: &Value, verdict: &str, expected_reasons: &[&str]) {
    assert_eq!(body["verdict"], verdict, "{body}");
    assert_eq!(reasons(body), expected_reasons, "{body}");
}

#[tokio::test]
async fn reason_address_invalid() {
    let app = app().await;

    let body = app.check("not an address@example.com", "signup").await;
    assert_verdict(&body, "refuse", &["address_invalid"]);
    assert_eq!(body["domain"]["name"], "example.com");
    assert_eq!(body["address"]["known"], false);

    assert_verdict(
        &app.check("nobody", "user_sent").await,
        "refuse",
        &["address_invalid"],
    );
    // `system` refuses only bounced or complaining addresses.
    assert_verdict(
        &app.check("nobody", "system").await,
        "allow",
        &["address_invalid"],
    );
    assert_eq!(
        app.dns.lookup_count(),
        0,
        "no lookup for an invalid address"
    );

    app.cleanup().await;
}

#[tokio::test]
async fn reason_address_hard_bounced() {
    let app = app().await;
    let address = "new.person@customer.example";

    let before = app.check(address, "signup").await;
    assert_verdict(&before, "allow", &[]);
    assert_eq!(before["address"]["known"], false);

    app.send_event("email.bounced", SENDER, address, Some("Permanent"))
        .await;

    let after = app.check(address, "signup").await;
    assert_verdict(&after, "refuse", &["address_hard_bounced"]);
    assert_eq!(after["address"]["known"], true);
    assert_eq!(after["address"]["hard_bounces"], 1);
    assert!(
        after["address"]["last_hard_bounce_at"]
            .as_str()
            .unwrap()
            .ends_with('Z')
    );
    assert_eq!(after["domain"]["hard_bounces"], 1);
    assert_verdict(
        &app.check("New.Person@Customer.Example", "system").await,
        "refuse",
        &["address_hard_bounced"],
    );
    assert_verdict(
        &app.check(address, "user_sent").await,
        "refuse",
        &["address_hard_bounced"],
    );

    app.cleanup().await;
}

#[tokio::test]
async fn soft_bounce_is_counted_but_not_refused() {
    let app = app().await;
    let address = "full.mailbox@customer.example";

    app.send_event("email.bounced", SENDER, address, Some("Transient"))
        .await;

    let body = app.check(address, "signup").await;
    assert_verdict(&body, "allow", &[]);
    assert_eq!(body["address"]["known"], true);
    assert_eq!(body["address"]["hard_bounces"], 0);

    app.cleanup().await;
}

#[tokio::test]
async fn reason_address_complained() {
    let app = app().await;
    let address = "annoyed@customer.example";

    app.send_event("email.delivered", SENDER, address, None)
        .await;
    app.send_event("email.complained", SENDER, address, None)
        .await;

    let body = app.check(address, "system").await;
    assert_verdict(&body, "refuse", &["address_complained"]);
    assert_eq!(body["address"]["complaints"], 1);
    assert_eq!(body["address"]["delivered"], 1);

    app.cleanup().await;
}

#[tokio::test]
async fn reason_domain_disposable() {
    let app = app().await;

    for address in ["x@mailinator.com", "x@gotypes.com", "x@ruutukf.com"] {
        let body = app.check(address, "signup").await;
        assert_verdict(&body, "refuse", &["domain_disposable"]);
        assert_eq!(body["domain"]["listed"], true);
        assert_eq!(body["domain"]["state"], "blocked");
    }
    assert_verdict(
        &app.check("x@mailinator.com", "system").await,
        "allow",
        &["domain_disposable"],
    );

    app.cleanup().await;
}

async fn bounce(app: &TestApp, address: &str) {
    app.send_event("email.bounced", SENDER, address, Some("Permanent"))
        .await;
}

async fn learned_state(app: &TestApp, domain: &str) -> String {
    sqlx::query_scalar::<_, String>("SELECT learned_state FROM intel_domains WHERE domain = $1")
        .bind(domain)
        .fetch_one(&app.db.pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn reason_domain_suspect_by_learning_and_never_blocked_by_bounces_alone() {
    let app = app().await;
    let domain = "small-company.example";

    assert_verdict(
        &app.check(&format!("someone@{domain}"), "signup").await,
        "allow",
        &[],
    );

    // The same address twice is one address.
    bounce(&app, &format!("a@{domain}")).await;
    bounce(&app, &format!("a@{domain}")).await;
    assert_verdict(
        &app.check(&format!("someone@{domain}"), "signup").await,
        "allow",
        &[],
    );

    bounce(&app, &format!("b@{domain}")).await;
    let suspect = app.check(&format!("someone@{domain}"), "signup").await;
    assert_verdict(&suspect, "risky", &["domain_suspect"]);
    assert_eq!(suspect["domain"]["state"], "suspect");
    assert_verdict(
        &app.check(&format!("someone@{domain}"), "system").await,
        "allow",
        &["domain_suspect"],
    );

    // Someone types made-up addresses at a real company's domain: still only suspect.
    for local in ["c", "d", "e", "f"] {
        bounce(&app, &format!("{local}@{domain}")).await;
    }
    let still = app.check(&format!("someone@{domain}"), "signup").await;
    assert_verdict(&still, "risky", &["domain_suspect"]);
    assert_eq!(still["domain"]["hard_bounces"], 7);
    assert_eq!(learned_state(&app, domain).await, "suspect");

    // One delivery to any address of the domain undoes the learned state.
    app.send_event("email.delivered", SENDER, &format!("g@{domain}"), None)
        .await;
    assert_verdict(
        &app.check(&format!("someone@{domain}"), "signup").await,
        "allow",
        &[],
    );
    assert_eq!(learned_state(&app, domain).await, "ok");

    app.cleanup().await;
}

#[tokio::test]
async fn reason_domain_blocked_by_learning_needs_the_throwaway_shape() {
    let app = app().await;
    let domain = "fresh-throwaway-learned.example";
    app.dns
        .set(domain, StubAnswer::Records(throwaway_records(domain)));

    assert_verdict(
        &app.check(&format!("someone@{domain}"), "signup").await,
        "risky",
        &["domain_throwaway_pattern"],
    );
    for local in ["a", "b"] {
        bounce(&app, &format!("{local}@{domain}")).await;
    }
    assert_verdict(
        &app.check(&format!("someone@{domain}"), "signup").await,
        "risky",
        &["domain_suspect", "domain_throwaway_pattern"],
    );

    bounce(&app, &format!("c@{domain}")).await;
    // Recorded with the cached shape: blocked before anyone checks again.
    assert_eq!(learned_state(&app, domain).await, "blocked");
    let blocked = app.check(&format!("someone@{domain}"), "signup").await;
    assert_verdict(
        &blocked,
        "refuse",
        &["domain_blocked", "domain_throwaway_pattern"],
    );
    assert_eq!(blocked["domain"]["state"], "blocked");

    app.cleanup().await;
}

#[tokio::test]
async fn an_unknown_shape_never_lets_learning_refuse() {
    let app = app().await;
    let domain = "shape-unknown-learned.example";
    app.dns.set(
        domain,
        StubAnswer::Records(MailRecords {
            has_address: None,
            ..throwaway_records(domain)
        }),
    );
    for local in ["a", "b", "c"] {
        bounce(&app, &format!("{local}@{domain}")).await;
    }

    assert_verdict(
        &app.check(&format!("someone@{domain}"), "signup").await,
        "risky",
        &["domain_suspect", "domain_unknown"],
    );

    app.cleanup().await;
}

#[tokio::test]
async fn learned_states_end_when_the_bounces_leave_the_30_day_window() {
    let app = app().await;
    let domain = "decaying.example";
    app.dns
        .set(domain, StubAnswer::Records(throwaway_records(domain)));
    app.check(&format!("someone@{domain}"), "signup").await;
    for local in ["a", "b", "c"] {
        bounce(&app, &format!("{local}@{domain}")).await;
    }
    assert_eq!(learned_state(&app, domain).await, "blocked");

    let age = |local: &'static str, days: i32| {
        let pool = app.db.pool.clone();
        let hash = app.intel.as_ref().unwrap().hasher.hash(
            &resend_router::intel::address::parse_address(&format!("{local}@{domain}")).unwrap(),
        );
        async move {
            sqlx::query(
                "UPDATE intel_addresses SET last_hard_bounce_at = now() - make_interval(days => $2) WHERE address_hash = $1",
            )
            .bind(hash)
            .bind(days)
            .execute(&pool)
            .await
            .unwrap();
        }
    };

    // One bounce leaves the window: two remain, so suspect. The periodic refresh notices
    // without anyone checking.
    age("a", 31).await;
    let intel = app.intel.clone().unwrap();
    resend_router::intel::refresh::refresh_learned_domains(
        &intel,
        time::OffsetDateTime::now_utc(),
        &tokio::sync::watch::channel(false).1,
    )
    .await
    .unwrap();
    assert_eq!(learned_state(&app, domain).await, "suspect");

    // All three leave it: the learned state ends.
    age("b", 31).await;
    age("c", 40).await;
    resend_router::intel::refresh::refresh_learned_domains(
        &intel,
        time::OffsetDateTime::now_utc(),
        &tokio::sync::watch::channel(false).1,
    )
    .await
    .unwrap();
    assert_eq!(learned_state(&app, domain).await, "ok");
    assert_verdict(
        &app.check(&format!("someone@{domain}"), "signup").await,
        "risky",
        &["domain_throwaway_pattern"],
    );

    app.cleanup().await;
}

#[tokio::test]
async fn learned_domains_are_listed_in_sending_health() {
    let app = app().await;
    for local in ["a", "b"] {
        bounce(&app, &format!("{local}@listed-in-health.example")).await;
    }

    let response = app
        .http
        .get(format!("{}/v1/health/sending", app.base_url))
        .bearer_auth(CLIENT_TOKEN)
        .send()
        .await
        .unwrap();
    let body: Value = serde_json::from_str(&response.text().await.unwrap()).unwrap();
    let learned = body["learned_domains"].as_array().unwrap();

    assert_eq!(learned.len(), 1, "{body}");
    assert_eq!(learned[0]["domain"], "listed-in-health.example");
    assert_eq!(learned[0]["state"], "suspect");
    assert_eq!(learned[0]["hard_bounced_addresses"], 2);
    assert_eq!(learned[0]["delivered"], 0);
    assert!(learned[0]["changed_at"].as_str().unwrap().ends_with('Z'));

    app.cleanup().await;
}

#[tokio::test]
async fn providers_are_never_blocked_by_learning() {
    let app = app().await;

    for local in ["a", "b", "c", "d"] {
        app.send_event(
            "email.bounced",
            SENDER,
            &format!("{local}@gmail.com"),
            Some("Permanent"),
        )
        .await;
    }

    assert_verdict(&app.check("e@gmail.com", "signup").await, "allow", &[]);
    assert_verdict(
        &app.check("a@gmail.com", "signup").await,
        "refuse",
        &["address_hard_bounced"],
    );

    app.cleanup().await;
}

#[tokio::test]
async fn reason_domain_blocked_by_hand_and_allow_by_hand() {
    let app = app().await;
    app.manual("blocked-by-hand.example", "block").await;
    app.manual("mailinator.com", "allow").await;

    let blocked = app.check("x@blocked-by-hand.example", "user_sent").await;
    assert_verdict(&blocked, "refuse", &["domain_blocked"]);
    assert_eq!(blocked["domain"]["state"], "blocked");

    let allowed = app.check("x@mailinator.com", "signup").await;
    assert_verdict(&allowed, "allow", &[]);
    assert_eq!(allowed["domain"]["state"], "ok");
    assert_eq!(allowed["domain"]["listed"], true);

    app.cleanup().await;
}

#[tokio::test]
async fn reason_domain_no_mail() {
    let app = app().await;
    let null_mx = MailRecords {
        mx_hosts: Some(vec![".".to_string()]),
        mx_count: 1,
        null_mx: true,
        mx_resolves: Some(false),
        ..healthy_records("null-mx.example")
    };
    let nothing = common::missing_domain_records();
    let dangling = MailRecords {
        mx_resolves: Some(false),
        ..healthy_records("dangling-mx.example")
    };
    let address_only = MailRecords {
        mx_hosts: Some(vec![]),
        mx_count: 0,
        mx_resolves: Some(false),
        ..healthy_records("address-only.example")
    };
    app.dns.set("null-mx.example", StubAnswer::Records(null_mx));
    app.dns
        .set("no-such-domain.example", StubAnswer::Records(nothing));
    app.dns
        .set("dangling-mx.example", StubAnswer::Records(dangling));
    app.dns
        .set("address-only.example", StubAnswer::Records(address_only));

    for domain in [
        "null-mx.example",
        "no-such-domain.example",
        "dangling-mx.example",
    ] {
        let address = format!("x@{domain}");
        assert_verdict(
            &app.check(&address, "signup").await,
            "refuse",
            &["domain_no_mail"],
        );
        assert_verdict(
            &app.check(&address, "system").await,
            "allow",
            &["domain_no_mail"],
        );
    }
    // No MX but an address record: mail goes to the address (implicit MX).
    assert_verdict(
        &app.check("x@address-only.example", "signup").await,
        "allow",
        &[],
    );

    app.cleanup().await;
}

#[tokio::test]
async fn reason_domain_throwaway_pattern() {
    let app = app().await;
    app.dns.set(
        "fresh-throwaway.example",
        StubAnswer::Records(throwaway_records("fresh-throwaway.example")),
    );

    assert_verdict(
        &app.check("x@fresh-throwaway.example", "signup").await,
        "risky",
        &["domain_throwaway_pattern"],
    );
    assert_verdict(
        &app.check("x@fresh-throwaway.example", "system").await,
        "allow",
        &["domain_throwaway_pattern"],
    );

    app.cleanup().await;
}

#[tokio::test]
async fn reason_domain_unknown_never_refuses() {
    let app = app().await;
    app.dns.set("failing.example", StubAnswer::Fail);
    app.dns.set("hanging.example", StubAnswer::Hang);

    assert_verdict(
        &app.check("x@failing.example", "signup").await,
        "allow",
        &["domain_unknown"],
    );

    let started = Instant::now();
    let body = app.check("x@hanging.example", "signup").await;
    let elapsed = started.elapsed();
    assert_verdict(&body, "allow", &["domain_unknown"]);
    assert!(elapsed < Duration::from_millis(1_200), "took {elapsed:?}");
    assert!(
        elapsed >= Duration::from_millis(900),
        "a check waits 0.9 s for DNS: {elapsed:?}"
    );

    // Failures are not cached: the next check looks again.
    let lookups = app.dns.lookup_count();
    app.check("x@failing.example", "signup").await;
    assert_eq!(app.dns.lookup_count(), lookups + 1);

    app.cleanup().await;
}

#[tokio::test]
async fn mail_records_are_cached_for_a_day() {
    let app = app().await;

    app.check("a@cached.example", "signup").await;
    app.check("b@cached.example", "signup").await;
    assert_eq!(app.dns.lookup_count(), 1);

    sqlx::query("UPDATE intel_domain_dns SET checked_at = now() - interval '25 hours'")
        .execute(&app.db.pool)
        .await
        .unwrap();
    app.check("c@cached.example", "signup").await;
    assert_eq!(app.dns.lookup_count(), 2);

    app.cleanup().await;
}

#[tokio::test]
async fn duplicate_webhooks_count_once() {
    let app = app().await;
    let body = common::event_body(
        "email.bounced",
        SENDER,
        "twice@customer.example",
        Some("Permanent"),
    );

    for _ in 0..3 {
        assert!(app.post_webhook("msg_same_id", &body).await.is_success());
    }

    assert_eq!(app.db.count("SELECT count(*) FROM intel_facts").await, 1);
    let check = app.check("twice@customer.example", "signup").await;
    assert_eq!(check["address"]["hard_bounces"], 1);

    app.cleanup().await;
}

#[tokio::test]
async fn bearer_token_is_required() {
    let app = app().await;

    let (missing, _) = app
        .check_with_token(None, "x@customer.example", "signup")
        .await;
    let (wrong, _) = app
        .check_with_token(Some("not-the-token"), "x@customer.example", "signup")
        .await;
    let (right, _) = app
        .check_with_token(Some(CLIENT_TOKEN), "x@customer.example", "signup")
        .await;
    let health = app
        .http
        .get(format!("{}/v1/health/sending", app.base_url))
        .bearer_auth("not-the-token")
        .send()
        .await
        .unwrap();

    assert_eq!(missing.as_u16(), 401);
    assert_eq!(wrong.as_u16(), 401);
    assert_eq!(right.as_u16(), 200);
    assert_eq!(health.status().as_u16(), 401);

    app.cleanup().await;
}

#[tokio::test]
async fn bad_requests_are_rejected() {
    let app = app().await;

    let (status, _) = app
        .check_with_token(Some(CLIENT_TOKEN), "x@customer.example", "marketing")
        .await;
    assert_eq!(status.as_u16(), 400);

    app.cleanup().await;
}

#[tokio::test]
async fn clients_are_rate_limited() {
    let mut config = intel_config();
    config.check_rate_limit_per_minute = 2;
    let app = spawn_app(AppOptions {
        intel_config: Some(config),
        ..AppOptions::default()
    })
    .await;

    let mut statuses = Vec::new();
    for _ in 0..3 {
        let (status, _) = app
            .check_with_token(Some(CLIENT_TOKEN), "x@customer.example", "signup")
            .await;
        statuses.push(status.as_u16());
    }
    assert_eq!(statuses, vec![200, 200, 429]);

    app.cleanup().await;
}

#[tokio::test]
async fn response_has_exactly_the_contract_fields() {
    let app = app().await;
    app.send_event(
        "email.bounced",
        SENDER,
        "shape@customer.example",
        Some("Permanent"),
    )
    .await;

    let body = app.check("shape@customer.example", "signup").await;
    let keys = |value: &Value| {
        let mut keys = value
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        keys.sort();
        keys
    };

    assert_eq!(keys(&body), ["address", "domain", "reasons", "verdict"]);
    assert_eq!(
        keys(&body["address"]),
        [
            "complaints",
            "delivered",
            "hard_bounces",
            "known",
            "last_hard_bounce_at"
        ]
    );
    assert_eq!(
        keys(&body["domain"]),
        ["delivered", "hard_bounces", "listed", "name", "state"]
    );
    let at = body["address"]["last_hard_bounce_at"].as_str().unwrap();
    assert_eq!(at.len(), "2026-11-29T14:31:00Z".len(), "{at}");

    app.cleanup().await;
}

#[tokio::test]
async fn suppressed_address_is_refused_without_feeding_rates_or_learning() {
    let app = app().await;
    let domain = "suppressed.example";

    for local in ["a", "b", "c"] {
        app.send_event(
            "email.suppressed",
            SENDER,
            &format!("{local}@{domain}"),
            None,
        )
        .await;
    }

    let body = app.check(&format!("a@{domain}"), "signup").await;
    assert_verdict(&body, "refuse", &["address_hard_bounced"]);
    assert_eq!(body["address"]["known"], true);
    assert_eq!(body["address"]["hard_bounces"], 0);
    assert_eq!(body["domain"]["hard_bounces"], 0);
    assert_verdict(
        &app.check(&format!("a@{domain}"), "system").await,
        "refuse",
        &["address_hard_bounced"],
    );

    // Three suppressed addresses do not make the domain suspect or blocked.
    assert_verdict(
        &app.check(&format!("other@{domain}"), "signup").await,
        "allow",
        &[],
    );
    // Not a send and not a bounce for the sender's numbers.
    assert_eq!(
        app.db
            .count("SELECT count(*) FROM intel_sender_daily")
            .await,
        0
    );
    assert_eq!(
        app.db
            .count("SELECT count(*) FROM intel_facts WHERE signal = 'suppressed'")
            .await,
        3
    );

    // A later delivery clears it, as for a hard bounce.
    app.send_event("email.delivered", SENDER, &format!("a@{domain}"), None)
        .await;
    assert_verdict(
        &app.check(&format!("a@{domain}"), "signup").await,
        "allow",
        &[],
    );

    app.cleanup().await;
}

#[tokio::test]
async fn reading_a_cached_row_marks_it_read() {
    let app = app().await;
    app.check("a@touched.example", "signup").await;
    sqlx::query(
        "UPDATE intel_domain_dns SET checked_at = now() - interval '2 hours', last_read_at = now() - interval '40 days'",
    )
    .execute(&app.db.pool)
    .await
    .unwrap();

    app.check("b@touched.example", "signup").await;

    assert_eq!(app.dns.lookup_count(), 1, "served from the cache");
    // Marked read just after the answer (round 6, S2: the answer does not wait for it).
    let started = Instant::now();
    while app
        .db
        .count("SELECT count(*) FROM intel_domain_dns WHERE last_read_at > now() - interval '1 minute'")
        .await
        == 0
    {
        assert!(started.elapsed() < Duration::from_secs(3), "never marked read");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    app.cleanup().await;
}

#[tokio::test]
async fn refusals_and_unknowns_are_cached_for_15_minutes_clean_results_for_a_day() {
    let app = app().await;
    app.dns.set(
        "gone.example",
        StubAnswer::Records(common::missing_domain_records()),
    );
    app.dns.set(
        "half-known.example",
        StubAnswer::Records(MailRecords {
            has_address: None,
            ..healthy_records("half-known.example")
        }),
    );

    assert_verdict(
        &app.check("a@gone.example", "signup").await,
        "refuse",
        &["domain_no_mail"],
    );
    app.check("a@half-known.example", "signup").await;
    app.check("a@still-here.example", "signup").await;
    app.check("b@gone.example", "signup").await;
    app.check("b@half-known.example", "signup").await;
    app.check("b@still-here.example", "signup").await;
    assert_eq!(app.dns.lookup_count(), 3, "all three cached");

    sqlx::query("UPDATE intel_domain_dns SET checked_at = now() - interval '16 minutes'")
        .execute(&app.db.pool)
        .await
        .unwrap();
    app.check("c@gone.example", "signup").await;
    app.check("c@half-known.example", "signup").await;
    app.check("c@still-here.example", "signup").await;
    assert_eq!(
        app.dns.lookup_count(),
        5,
        "the refusal and the half-known result are looked up again, the clean one is not"
    );

    app.cleanup().await;
}

#[tokio::test]
async fn unknown_facts_never_refuse_or_make_the_throwaway_shape() {
    let app = app().await;
    // The throwaway shape except that the address queries failed: unknown, so allow.
    app.dns.set(
        "shape-unknown.example",
        StubAnswer::Records(MailRecords {
            has_address: None,
            ..throwaway_records("shape-unknown.example")
        }),
    );
    // No MX, and whether the domain has an address record is unknown (A SERVFAIL, AAAA no data).
    app.dns.set(
        "no-mx-unknown.example",
        StubAnswer::Records(MailRecords {
            mx_hosts: Some(vec![]),
            mx_count: 0,
            mx_resolves: Some(false),
            has_address: None,
            ..healthy_records("no-mx-unknown.example")
        }),
    );
    // MX hosts whose resolution is unknown (more than five, the first five failed).
    app.dns.set(
        "mx-unknown.example",
        StubAnswer::Records(MailRecords {
            mx_resolves: None,
            ..healthy_records("mx-unknown.example")
        }),
    );

    for domain in [
        "shape-unknown.example",
        "no-mx-unknown.example",
        "mx-unknown.example",
    ] {
        assert_verdict(
            &app.check(&format!("x@{domain}"), "signup").await,
            "allow",
            &["domain_unknown"],
        );
    }

    app.cleanup().await;
}

#[tokio::test]
async fn request_and_address_size_limits() {
    let app = app().await;

    // A body over 4 KiB is refused before it is read.
    let padding = "x".repeat(5 * 1024);
    let response = app
        .http
        .post(format!("{}/v1/check", app.base_url))
        .bearer_auth(CLIENT_TOKEN)
        .header("content-type", "application/json")
        .body(format!(
            r#"{{"address": "a@customer.example", "purpose": "signup", "padding": "{padding}"}}"#
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 413);

    // An address over 320 characters is invalid, with no domain work at all.
    let long = format!("{}@mailinator.com", "a".repeat(306));
    assert_eq!(long.len(), 321);
    let body = app.check(&long, "signup").await;
    assert_verdict(&body, "refuse", &["address_invalid"]);
    assert_eq!(body["domain"]["name"], "");
    assert_eq!(body["domain"]["listed"], false);

    // At the limit the input is still examined (and invalid, being over 254).
    let at_limit = format!("{}@mailinator.com", "a".repeat(305));
    let body = app.check(&at_limit, "signup").await;
    assert_verdict(&body, "refuse", &["address_invalid"]);
    assert_eq!(body["domain"]["name"], "mailinator.com");
    assert_eq!(app.dns.lookup_count(), 0);

    app.cleanup().await;
}

#[tokio::test]
async fn authentication_runs_before_the_body_is_read() {
    let app = app().await;
    let post = |token: Option<&'static str>, body: String| {
        let mut request = app
            .http
            .post(format!("{}/v1/check", app.base_url))
            .header("content-type", "application/json")
            .body(body);
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        request.send()
    };

    // Without a token, neither size nor content matters: 401.
    let huge = format!(
        r#"{{"address": "{}@customer.example", "purpose": "signup"}}"#,
        "a".repeat(100 * 1024)
    );
    assert_eq!(
        post(None, huge.clone()).await.unwrap().status().as_u16(),
        401
    );
    assert_eq!(
        post(None, "not json".to_string())
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );

    // With a token, a 100 KB address is refused by the body limit, quickly.
    let started = Instant::now();
    assert_eq!(
        post(Some(CLIENT_TOKEN), huge)
            .await
            .unwrap()
            .status()
            .as_u16(),
        413
    );
    assert!(started.elapsed() < Duration::from_secs(1));

    app.cleanup().await;
}

#[tokio::test]
async fn text_from_an_unparsable_address_is_never_returned() {
    let app = app().await;

    for address in [
        "someone@secret part.example",
        "someone@mailinator.com>",
        "Name <someone@mailinator.com>",
        "someone@",
    ] {
        let body = app.check(address, "signup").await;
        assert_verdict(&body, "refuse", &["address_invalid"]);
        assert_eq!(body["domain"]["name"], "", "{address}");
        assert_eq!(body["domain"]["listed"], false, "{address}");
    }
    assert_eq!(app.dns.lookup_count(), 0);

    app.cleanup().await;
}

#[tokio::test]
async fn several_recipients_teach_nothing_about_addresses_and_count_once() {
    let app = app().await;
    let body = serde_json::to_vec(&serde_json::json!({
        "type": "email.bounced",
        "created_at": "2026-11-29T10:00:00.000Z",
        "data": {
            "email_id": "made-up-multi",
            "from": SENDER,
            "to": ["a@multi.example", "b@multi.example", "c@multi.example"],
            "bounce": { "type": "Permanent", "subType": "General", "message": "made-up" }
        }
    }))
    .unwrap();
    assert!(app.post_webhook("msg_multi", &body).await.is_success());
    app.settle().await;

    for local in ["a", "b", "c"] {
        let check = app.check(&format!("{local}@multi.example"), "signup").await;
        assert_verdict(&check, "allow", &[]);
        assert_eq!(check["address"]["known"], false);
        assert_eq!(check["domain"]["hard_bounces"], 0);
    }
    assert_eq!(
        app.db
            .count(
                "SELECT hard_bounces FROM intel_sender_daily WHERE sender_domain = 'stable.example'"
            )
            .await,
        1,
        "the sender's day counts the event once"
    );
    assert_eq!(
        app.db
            .count("SELECT count(*) FROM intel_facts WHERE recipient_count = 3 AND recipient_hash IS NULL")
            .await,
        1
    );

    app.cleanup().await;
}

#[tokio::test]
async fn a_bounce_without_a_known_type_is_soft() {
    let app = app().await;
    app.send_event(
        "email.bounced",
        SENDER,
        "typeless@customer.example",
        Some("SomethingNew"),
    )
    .await;
    let body = serde_json::to_vec(&serde_json::json!({
        "type": "email.bounced",
        "created_at": "2026-11-29T10:00:00.000Z",
        "data": { "from": SENDER, "to": ["typeless@customer.example"], "bounce": {} }
    }))
    .unwrap();
    assert!(app.post_webhook("msg_typeless", &body).await.is_success());
    app.settle().await;

    let check = app.check("typeless@customer.example", "signup").await;
    assert_verdict(&check, "allow", &[]);
    assert_eq!(check["address"]["hard_bounces"], 0);
    assert_eq!(
        app.db
            .count("SELECT count(*) FROM intel_facts WHERE signal = 'soft_bounce'")
            .await,
        2
    );

    app.cleanup().await;
}

#[tokio::test]
async fn system_purpose_never_looks_up_dns() {
    let app = app().await;
    app.dns.set("never-looked-up.example", StubAnswer::Hang);

    let started = Instant::now();
    assert_verdict(
        &app.check("x@never-looked-up.example", "system").await,
        "allow",
        &[],
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(app.dns.lookup_count(), 0);

    // A fresh cached lookup is still used for the reasons.
    app.dns.set(
        "cached-shape.example",
        StubAnswer::Records(throwaway_records("cached-shape.example")),
    );
    app.check("x@cached-shape.example", "signup").await;
    assert_verdict(
        &app.check("x@cached-shape.example", "system").await,
        "allow",
        &["domain_throwaway_pattern"],
    );
    assert_eq!(app.dns.lookup_count(), 1);

    app.cleanup().await;
}

#[tokio::test]
async fn a_lookup_that_failed_entirely_leaves_no_cache_row() {
    let app = app().await;
    app.dns.set(
        "all-failed.example",
        StubAnswer::Records(MailRecords::unknown()),
    );
    app.dns.set("errored.example", StubAnswer::Fail);

    for domain in ["all-failed.example", "errored.example"] {
        for _ in 0..2 {
            assert_verdict(
                &app.check(&format!("x@{domain}"), "signup").await,
                "allow",
                &["domain_unknown"],
            );
        }
    }
    assert_eq!(app.dns.lookup_count(), 4, "looked up again every time");
    assert_eq!(
        app.db.count("SELECT count(*) FROM intel_domain_dns").await,
        0
    );

    // A partial failure is still a result, kept for 15 minutes.
    app.dns.set(
        "half-failed.example",
        StubAnswer::Records(MailRecords {
            has_address: None,
            ..healthy_records("half-failed.example")
        }),
    );
    app.check("x@half-failed.example", "signup").await;
    assert_eq!(
        app.db.count("SELECT count(*) FROM intel_domain_dns").await,
        1
    );

    app.cleanup().await;
}
