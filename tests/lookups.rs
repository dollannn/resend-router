//! Round 6, S6: the shared lookups. Permits and pending entries come back however a lookup
//! ends: success, failure, panic, or the 10-second abandon.

mod common;

use common::{StubAnswer, StubDns, TestDb, healthy_records};
use resend_router::intel::{
    dns::MailDns,
    lookup::{
        BACKGROUND_LOOKUP_LIMIT, Lookups, MAINTENANCE_CLIENT, MAX_LOOKUPS_PENDING,
        MAX_MAINTENANCE_LOOKUPS_PENDING, Waited,
    },
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

const CLIENT: &str = "test-product";

async fn settled(lookups: &Lookups) {
    let started = Instant::now();
    while lookups.in_flight() > 0 || lookups.pending() > 0 {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "in flight {}, pending {}",
            lookups.in_flight(),
            lookups.pending()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn permits_come_back_after_success_failure_panic_and_abandon() {
    let db = TestDb::new().await.with_intel_schema().await;
    let stub = StubDns::new();
    stub.set(
        "ok.example",
        StubAnswer::Records(healthy_records("ok.example")),
    );
    stub.set("fails.example", StubAnswer::Fail);
    stub.set("panics.example", StubAnswer::Panic);
    stub.set("hangs.example", StubAnswer::Hang);
    let dns = stub.clone() as Arc<dyn MailDns>;
    let lookups = Lookups::default();
    let wait = Duration::from_secs(1);

    let ok = lookups
        .lookup(
            CLIENT,
            Arc::clone(&dns),
            db.pool.clone(),
            "ok.example",
            wait,
        )
        .await;
    assert!(matches!(ok, Waited::Done(Ok(_))), "{ok:?}");
    settled(&lookups).await;

    let failed = lookups
        .lookup(
            CLIENT,
            Arc::clone(&dns),
            db.pool.clone(),
            "fails.example",
            wait,
        )
        .await;
    assert!(matches!(failed, Waited::Done(Err(_))), "{failed:?}");
    settled(&lookups).await;

    let panicked = lookups
        .lookup(
            CLIENT,
            Arc::clone(&dns),
            db.pool.clone(),
            "panics.example",
            wait,
        )
        .await;
    assert!(matches!(panicked, Waited::Done(Err(_))), "{panicked:?}");
    settled(&lookups).await;

    // Abandoned after BACKGROUND_LOOKUP_LIMIT (10 s); the caller stopped waiting long before.
    let started = Instant::now();
    let hung = lookups
        .lookup(
            CLIENT,
            Arc::clone(&dns),
            db.pool.clone(),
            "hangs.example",
            wait,
        )
        .await;
    assert!(matches!(hung, Waited::StillRunning), "{hung:?}");
    assert_eq!((lookups.in_flight(), lookups.pending()), (1, 1));
    while lookups.in_flight() > 0 {
        assert!(started.elapsed() < BACKGROUND_LOOKUP_LIMIT + Duration::from_secs(3));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(started.elapsed() >= BACKGROUND_LOOKUP_LIMIT);
    settled(&lookups).await;

    // A later caller joins nothing stale: a new lookup starts.
    let before = stub.lookup_count();
    let again = lookups
        .lookup(
            CLIENT,
            Arc::clone(&dns),
            db.pool.clone(),
            "ok.example",
            wait,
        )
        .await;
    assert!(matches!(again, Waited::Done(Ok(_))));
    assert_eq!(stub.lookup_count(), before + 1);
    settled(&lookups).await;

    db.cleanup().await;
}

#[tokio::test]
async fn a_lookup_waits_for_a_slot_and_runs_when_one_frees() {
    let db = TestDb::new().await.with_intel_schema().await;
    let stub = StubDns::new();
    stub.set(
        "slow.example",
        StubAnswer::Slow(Duration::from_millis(600), healthy_records("slow.example")),
    );
    let dns = stub.clone() as Arc<dyn MailDns>;
    // One slot.
    let lookups = Arc::new(Lookups::new(1, BACKGROUND_LOOKUP_LIMIT));

    let first = {
        let (lookups, dns, pool) = (Arc::clone(&lookups), Arc::clone(&dns), db.pool.clone());
        tokio::spawn(async move {
            lookups
                .lookup(CLIENT, dns, pool, "slow.example", Duration::from_secs(2))
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    // The second domain waits for the slot, then runs: done within its 2 s.
    let started = Instant::now();
    let second = lookups
        .lookup(
            CLIENT,
            Arc::clone(&dns),
            db.pool.clone(),
            "other.example",
            Duration::from_secs(2),
        )
        .await;
    assert!(matches!(second, Waited::Done(Ok(_))), "{second:?}");
    assert!(
        started.elapsed() >= Duration::from_millis(400),
        "it waited for the slot"
    );
    assert!(matches!(first.await.unwrap(), Waited::Done(Ok(_))));
    settled(&lookups).await;

    db.cleanup().await;
}

/// Round 7, item 2: one client floods with 600 distinct new domains; another client's lookup
/// of a new domain still runs and is judged within its check.
#[tokio::test]
async fn one_clients_flood_leaves_room_for_another() {
    let app = common::spawn_app(common::AppOptions::default()).await;
    let intel = app.intel.clone().unwrap();
    let dns = app.dns.clone() as Arc<dyn MailDns>;
    for index in 0..600 {
        app.dns.set(
            &format!("flood-{index}.example"),
            StubAnswer::Slow(Duration::from_millis(300), healthy_records("flood.example")),
        );
    }
    let other = "new-for-the-other-client.example";
    app.dns.set(
        other,
        StubAnswer::Slow(Duration::from_millis(100), common::throwaway_records(other)),
    );

    let mut flood = tokio::task::JoinSet::new();
    for index in 0..600 {
        let (intel, dns, pool) = (Arc::clone(&intel), Arc::clone(&dns), app.db.pool.clone());
        flood.spawn(async move {
            intel
                .lookups
                .lookup(
                    "flooder",
                    dns,
                    pool,
                    &format!("flood-{index}.example"),
                    Duration::from_millis(900),
                )
                .await
        });
    }
    // Let the flood take its share first.
    let started = Instant::now();
    while intel.lookups.in_flight_for("flooder") < 32 {
        assert!(started.elapsed() < Duration::from_secs(5));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        intel.lookups.pending_for("flooder") <= 128,
        "half of the queue at most"
    );

    let started = Instant::now();
    let body = app.check(&format!("someone@{other}"), "signup").await;
    let elapsed = started.elapsed();
    assert_eq!(body["verdict"], "risky", "{body}");
    assert_eq!(common::reasons(&body), ["domain_throwaway_pattern"]);
    assert!(
        elapsed < Duration::from_millis(1_200),
        "judged in {elapsed:?}"
    );

    let mut full = 0;
    while let Some(result) = flood.join_next().await {
        if matches!(result.unwrap(), Waited::Full) {
            full += 1;
        }
    }
    assert!(
        full >= 600 - 128 - 64,
        "the flood was held to its share: {full} refused"
    );

    app.cleanup().await;
}

/// Round 7, item 2: a client alone gets all 32 slots.
#[tokio::test]
async fn a_lone_client_gets_every_slot() {
    let db = TestDb::new().await.with_intel_schema().await;
    let stub = StubDns::new();
    for index in 0..40 {
        stub.set(&format!("hang-{index}.example"), StubAnswer::Hang);
    }
    let dns = stub.clone() as Arc<dyn MailDns>;
    let lookups = Arc::new(Lookups::default());
    for index in 0..40 {
        let (lookups, dns, pool) = (Arc::clone(&lookups), Arc::clone(&dns), db.pool.clone());
        tokio::spawn(async move {
            lookups
                .lookup(
                    CLIENT,
                    dns,
                    pool,
                    &format!("hang-{index}.example"),
                    Duration::from_secs(1),
                )
                .await
        });
    }
    let started = Instant::now();
    while lookups.in_flight() < 32 {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{}",
            lookups.in_flight()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(lookups.in_flight_for(CLIENT), 32);
    assert_eq!(lookups.pending(), 40);

    db.cleanup().await;
}

/// Round 7: a client's half of the pending entries, and the 256-pending ceiling, each answer
/// `Full` at once.
#[tokio::test]
async fn the_pending_ceiling_answers_busy_at_once() {
    let db = TestDb::new().await.with_intel_schema().await;
    let stub = StubDns::new();
    let dns = stub.clone() as Arc<dyn MailDns>;
    let lookups = Arc::new(Lookups::default());
    let start = |client: &'static str, domain: String| {
        stub.set(&domain, StubAnswer::Hang);
        let (lookups, dns, pool) = (Arc::clone(&lookups), Arc::clone(&dns), db.pool.clone());
        async move {
            let started = Instant::now();
            let waited = lookups
                .lookup(client, dns, pool, &domain, Duration::ZERO)
                .await;
            (waited, started.elapsed())
        }
    };

    // Client A takes its half (128), and its 129th is refused at once, while the total (128)
    // is far from the ceiling and client B is still accepted.
    for index in 0..128 {
        let (waited, _) = start("client-a", format!("a-{index}.example")).await;
        assert!(!matches!(waited, Waited::Full), "a {index}");
    }
    let (waited, elapsed) = start("client-a", "a-128.example".to_string()).await;
    assert!(matches!(waited, Waited::Full), "{waited:?}");
    assert!(elapsed < Duration::from_millis(100), "at once: {elapsed:?}");
    assert_eq!(lookups.pending(), 128);

    // Client B fills the rest; then the ceiling refuses client C, which holds nothing.
    for index in 0..128 {
        let (waited, _) = start("client-b", format!("b-{index}.example")).await;
        assert!(!matches!(waited, Waited::Full), "b {index}");
    }
    assert_eq!(lookups.pending(), 256);
    let (waited, elapsed) = start("client-c", "c-0.example".to_string()).await;
    assert!(matches!(waited, Waited::Full), "{waited:?}");
    assert!(elapsed < Duration::from_millis(100), "at once: {elapsed:?}");

    db.cleanup().await;
}

/// Round 8: the maintenance task's lookups have a ceiling of their own. Products filling the
/// 256 entries cannot refuse it, and its entries take none of theirs.
#[tokio::test]
async fn the_maintenance_task_has_a_pending_ceiling_of_its_own() {
    let db = TestDb::new().await.with_intel_schema().await;
    let stub = StubDns::new();
    let dns = stub.clone() as Arc<dyn MailDns>;
    let lookups = Arc::new(Lookups::default());
    let start = |client: &'static str, domain: String| {
        stub.set(&domain, StubAnswer::Hang);
        let (lookups, dns, pool) = (Arc::clone(&lookups), Arc::clone(&dns), db.pool.clone());
        async move {
            let started = Instant::now();
            let waited = lookups
                .lookup(client, dns, pool, &domain, Duration::ZERO)
                .await;
            (waited, started.elapsed())
        }
    };

    // Maintenance first: its entries leave the products' 256 whole.
    for index in 0..3 {
        let (waited, _) = start(MAINTENANCE_CLIENT, format!("m-{index}.example")).await;
        assert!(!matches!(waited, Waited::Full), "m {index}");
    }
    for (client, prefix) in [("client-a", "a"), ("client-b", "b")] {
        for index in 0..MAX_LOOKUPS_PENDING / 2 {
            let (waited, _) = start(client, format!("{prefix}-{index}.example")).await;
            assert!(!matches!(waited, Waited::Full), "{client} {index}");
        }
    }
    assert_eq!(lookups.pending(), MAX_LOOKUPS_PENDING + 3);
    assert_eq!(lookups.pending_for(MAINTENANCE_CLIENT), 3);

    // The products' ceiling is reached: another product is refused, maintenance is not.
    let (waited, elapsed) = start("client-c", "c-0.example".to_string()).await;
    assert!(matches!(waited, Waited::Full), "{waited:?}");
    assert!(elapsed < Duration::from_millis(100), "at once: {elapsed:?}");
    for index in 3..MAX_MAINTENANCE_LOOKUPS_PENDING {
        let (waited, _) = start(MAINTENANCE_CLIENT, format!("m-{index}.example")).await;
        assert!(!matches!(waited, Waited::Full), "m {index}");
    }

    // Its own ceiling bounds it.
    let (waited, elapsed) = start(MAINTENANCE_CLIENT, "m-last.example".to_string()).await;
    assert!(matches!(waited, Waited::Full), "{waited:?}");
    assert!(elapsed < Duration::from_millis(100), "at once: {elapsed:?}");
    assert_eq!(
        lookups.pending(),
        MAX_LOOKUPS_PENDING + MAX_MAINTENANCE_LOOKUPS_PENDING
    );

    db.cleanup().await;
}

/// Round 7: a queued lookup whose 10-second wait for a slot runs out releases its entry.
#[tokio::test]
async fn a_queued_lookup_that_never_gets_a_slot_releases_its_entry() {
    let db = TestDb::new().await.with_intel_schema().await;
    let stub = StubDns::new();
    stub.set("holds-the-slot.example", StubAnswer::Hang);
    let dns = stub.clone() as Arc<dyn MailDns>;
    // One slot, held for 30 s: longer than the 10 s wait for a slot.
    let lookups = Lookups::new(1, Duration::from_secs(30));

    let holder = lookups
        .lookup(
            "client-a",
            Arc::clone(&dns),
            db.pool.clone(),
            "holds-the-slot.example",
            Duration::from_millis(200),
        )
        .await;
    assert!(matches!(holder, Waited::StillRunning), "{holder:?}");
    let queued = lookups
        .lookup(
            "client-b",
            Arc::clone(&dns),
            db.pool.clone(),
            "queued.example",
            Duration::from_millis(200),
        )
        .await;
    assert!(matches!(queued, Waited::StillWaiting), "{queued:?}");
    assert_eq!(lookups.pending(), 2);

    let started = Instant::now();
    while lookups.pending() > 1 {
        assert!(
            started.elapsed()
                < resend_router::intel::lookup::PERMIT_WAIT_LIMIT + Duration::from_secs(2),
            "the queued entry was never released"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(lookups.pending_for("client-b"), 0);
    assert_eq!(lookups.in_flight(), 1, "the holder still runs");
    assert_eq!(stub.lookup_count(), 1, "the queued one never looked up");

    db.cleanup().await;
}
