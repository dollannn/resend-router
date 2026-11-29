//! Round 6, S6: the shared lookups. Permits and pending entries come back however a lookup
//! ends: success, failure, panic, or the 10-second abandon.

mod common;

use common::{StubAnswer, StubDns, TestDb, healthy_records};
use resend_router::intel::{
    dns::MailDns,
    lookup::{BACKGROUND_LOOKUP_LIMIT, Lookups, Waited},
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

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
        .lookup(Arc::clone(&dns), db.pool.clone(), "ok.example", wait)
        .await;
    assert!(matches!(ok, Waited::Done(Ok(_))), "{ok:?}");
    settled(&lookups).await;

    let failed = lookups
        .lookup(Arc::clone(&dns), db.pool.clone(), "fails.example", wait)
        .await;
    assert!(matches!(failed, Waited::Done(Err(_))), "{failed:?}");
    settled(&lookups).await;

    let panicked = lookups
        .lookup(Arc::clone(&dns), db.pool.clone(), "panics.example", wait)
        .await;
    assert!(matches!(panicked, Waited::Done(Err(_))), "{panicked:?}");
    settled(&lookups).await;

    // Abandoned after BACKGROUND_LOOKUP_LIMIT (10 s); the caller stopped waiting long before.
    let started = Instant::now();
    let hung = lookups
        .lookup(Arc::clone(&dns), db.pool.clone(), "hangs.example", wait)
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
        .lookup(Arc::clone(&dns), db.pool.clone(), "ok.example", wait)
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
                .lookup(dns, pool, "slow.example", Duration::from_secs(2))
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    // The second domain waits for the slot, then runs: done within its 2 s.
    let started = Instant::now();
    let second = lookups
        .lookup(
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
