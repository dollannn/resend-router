//! Round 4, N2: how fast the recorder records against a real database. Ignored by default
//! (it takes seconds and its numbers depend on the machine); run with
//! `cargo test --test recorder_throughput -- --ignored --nocapture --test-threads=1`.

mod common;

use axum::http::{HeaderMap, HeaderValue};
use bytes::Bytes;
use common::{TestDb, intel_config};
use resend_router::intel::{
    Intel,
    dns::{MailDns, NoDns},
    recorder::{Job, RecordFn, Recorder, RecorderOptions},
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::watch;

/// A broadcast: every address gets `email.sent`, then `email.delivered`; one in fifty bounces.
fn broadcast(addresses: usize) -> Vec<(HeaderMap, Bytes)> {
    let mut events = Vec::with_capacity(addresses * 2);
    for index in 0..addresses {
        let to = format!("reader-{index}@domain-{}.example", index % 50);
        let second = if index % 50 == 0 {
            "email.bounced"
        } else {
            "email.delivered"
        };
        for (step, event_type) in ["email.sent", second].iter().enumerate() {
            let body = serde_json::json!({
                "type": event_type,
                "created_at": time::OffsetDateTime::now_utc()
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap(),
                "data": {
                    "email_id": format!("made-up-{index}"),
                    "from": "Stable <noreply@stable.example>",
                    "to": [to],
                    "subject": "Made-up newsletter",
                    "bounce": { "type": "Permanent", "subType": "General", "message": "made-up" }
                }
            });
            let mut headers = HeaderMap::new();
            headers.insert(
                "svix-id",
                HeaderValue::from_str(&format!("msg_bench_{index}_{step}")).unwrap(),
            );
            events.push((headers, Bytes::from(serde_json::to_vec(&body).unwrap())));
        }
    }
    events
}

async fn intel(db: &TestDb) -> Arc<Intel> {
    let config = intel_config();
    // The production default unless BENCH_INTEL_POOL says otherwise.
    let size = std::env::var("BENCH_INTEL_POOL")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(resend_router::config::DEFAULT_INTEL_DATABASE_MAX_CONNECTIONS);
    println!("BENCH intelligence pool: {size} connections");
    let pool = db.extra_pool(size).await;
    Arc::new(Intel::new(
        &config,
        pool,
        Arc::new(NoDns) as Arc<dyn MailDns>,
    ))
}

fn record_with(intel: &Arc<Intel>) -> RecordFn {
    let intel = Arc::clone(intel);
    Arc::new(move |job: Job| {
        let intel = Arc::clone(&intel);
        Box::pin(async move {
            intel.record(&job.svix_id, &job.body, job.received_at).await;
        })
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark; run explicitly"]
async fn events_per_second() {
    let db = TestDb::new().await.with_intel_schema().await;
    let intel = intel(&db).await;
    let events = broadcast(2_000);
    let (_stop, shutdown) = watch::channel(false);
    // A queue large enough to hold everything, so this measures recording alone.
    let (recorder, _task) = Recorder::spawn_with(
        record_with(&intel),
        RecorderOptions {
            capacity: events.len() + 1,
            ..RecorderOptions::default()
        },
        shutdown,
    );

    let started = Instant::now();
    for (headers, body) in &events {
        assert!(recorder.submit(headers, body));
    }
    assert!(recorder.wait_idle(Duration::from_secs(600)).await);
    let elapsed = started.elapsed();

    let facts = db.count("SELECT count(*) FROM intel_facts").await;
    assert_eq!(facts, events.len() as i64);
    println!(
        "BENCH recorded {} events in {:.2} s: {:.0} events/s",
        events.len(),
        elapsed.as_secs_f64(),
        events.len() as f64 / elapsed.as_secs_f64()
    );

    intel.pool.close().await;
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark; run explicitly"]
async fn burst_with_the_default_queue() {
    let db = TestDb::new().await.with_intel_schema().await;
    let intel = intel(&db).await;
    let events = broadcast(5_000);
    let (_stop, shutdown) = watch::channel(false);
    let (recorder, _task) = Recorder::spawn(Arc::clone(&intel), shutdown);

    // As fast as the handler could hand them over.
    let started = Instant::now();
    for (headers, body) in &events {
        recorder.submit(headers, body);
    }
    let submitted_in = started.elapsed();
    assert!(recorder.wait_idle(Duration::from_secs(600)).await);
    let elapsed = started.elapsed();

    let facts = db.count("SELECT count(*) FROM intel_facts").await;
    println!(
        "BENCH burst of {} events handed over in {:.3} s: {} recorded, {} dropped, drained in {:.2} s",
        events.len(),
        submitted_in.as_secs_f64(),
        facts,
        recorder.dropped(),
        elapsed.as_secs_f64()
    );
    assert_eq!(facts as u64 + recorder.dropped(), events.len() as u64);

    intel.pool.close().await;
    db.cleanup().await;
}
