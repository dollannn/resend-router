//! Round 3, S2: the recording queue. No database: the record step is injected.

use axum::http::{HeaderMap, HeaderValue};
use bytes::Bytes;
use resend_router::intel::recorder::{Job, RecordFn, Recorder, RecorderOptions};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Barrier, Notify, watch};

fn headers(svix_id: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("svix-id", HeaderValue::from_str(svix_id).unwrap());
    headers
}

fn body() -> Bytes {
    Bytes::from_static(b"{}")
}

#[tokio::test]
async fn a_full_queue_drops_and_counts_without_waiting() {
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let record: RecordFn = {
        let (started, release) = (Arc::clone(&started), Arc::clone(&release));
        Arc::new(move |_job: Job| {
            let (started, release) = (Arc::clone(&started), Arc::clone(&release));
            Box::pin(async move {
                started.notify_one();
                release.notified().await;
                true
            })
        })
    };
    let (_shutdown, shutdown_rx) = watch::channel(false);
    let (recorder, _task) = Recorder::spawn_with(
        record,
        RecorderOptions {
            capacity: 1,
            concurrency: 1,
            drain_time: Duration::from_millis(100),
        },
        shutdown_rx,
    );

    assert!(recorder.submit(&headers("msg_1"), &body()));
    started.notified().await; // the task holds msg_1
    assert!(recorder.submit(&headers("msg_2"), &body())); // queued
    let before = std::time::Instant::now();
    assert!(!recorder.submit(&headers("msg_3"), &body())); // full: dropped
    assert!(
        before.elapsed() < Duration::from_millis(50),
        "submit never waits"
    );
    assert_eq!(recorder.dropped(), 1);
    assert_eq!(recorder.pending(), 2);

    release.notify_one();
    release.notify_one();
    assert!(recorder.wait_idle(Duration::from_secs(2)).await);
}

#[tokio::test]
async fn a_panic_while_recording_does_not_stop_the_task() {
    let recorded = Arc::new(AtomicUsize::new(0));
    let record: RecordFn = {
        let recorded = Arc::clone(&recorded);
        Arc::new(move |job: Job| {
            let recorded = Arc::clone(&recorded);
            Box::pin(async move {
                if job.svix_id == "msg_boom" {
                    panic!("made-up failure while recording");
                }
                recorded.fetch_add(1, Ordering::SeqCst);
                true
            })
        })
    };
    let (_shutdown, shutdown_rx) = watch::channel(false);
    let (recorder, task) = Recorder::spawn_with(record, RecorderOptions::default(), shutdown_rx);

    for svix_id in ["msg_a", "msg_boom", "msg_b", "msg_boom", "msg_c"] {
        assert!(recorder.submit(&headers(svix_id), &body()));
    }
    assert!(recorder.wait_idle(Duration::from_secs(2)).await);
    assert_eq!(recorded.load(Ordering::SeqCst), 3);
    assert!(!task.is_finished());
}

#[tokio::test]
async fn shutdown_drains_then_stops_within_the_drain_time() {
    let recorded = Arc::new(AtomicUsize::new(0));
    let record: RecordFn = {
        let recorded = Arc::clone(&recorded);
        Arc::new(move |job: Job| {
            let recorded = Arc::clone(&recorded);
            Box::pin(async move {
                if job.svix_id == "msg_hang" {
                    std::future::pending::<()>().await;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
                recorded.fetch_add(1, Ordering::SeqCst);
                true
            })
        })
    };
    let (shutdown, shutdown_rx) = watch::channel(false);
    let (recorder, task) = Recorder::spawn_with(
        record,
        RecorderOptions {
            capacity: 16,
            concurrency: 1,
            drain_time: Duration::from_millis(300),
        },
        shutdown_rx,
    );

    for svix_id in ["msg_1", "msg_2", "msg_3", "msg_hang", "msg_never"] {
        assert!(recorder.submit(&headers(svix_id), &body()));
    }
    shutdown.send(true).unwrap();

    let stopped = tokio::time::timeout(Duration::from_secs(2), task).await;
    assert!(stopped.is_ok(), "the task stops within the drain time");
    assert_eq!(
        recorded.load(Ordering::SeqCst),
        3,
        "what was queued before the stuck one is recorded"
    );
}

#[tokio::test]
async fn an_event_without_svix_id_is_not_queued() {
    let record: RecordFn = Arc::new(|_job: Job| Box::pin(async { true }));
    let (_shutdown, shutdown_rx) = watch::channel(false);
    let (recorder, _task) = Recorder::spawn_with(record, RecorderOptions::default(), shutdown_rx);

    assert!(!recorder.submit(&HeaderMap::new(), &body()));
    assert_eq!(recorder.pending(), 0);
    assert_eq!(recorder.dropped(), 0);
}

#[tokio::test]
async fn records_up_to_four_events_at_once_and_no_more() {
    // Four jobs that each wait for the other three: only concurrent recording finishes them.
    let barrier = Arc::new(Barrier::new(4));
    let running = Arc::new(AtomicUsize::new(0));
    let most = Arc::new(AtomicUsize::new(0));
    let record: RecordFn = {
        let (barrier, running, most) = (
            Arc::clone(&barrier),
            Arc::clone(&running),
            Arc::clone(&most),
        );
        Arc::new(move |job: Job| {
            let (barrier, running, most) = (
                Arc::clone(&barrier),
                Arc::clone(&running),
                Arc::clone(&most),
            );
            Box::pin(async move {
                let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                most.fetch_max(now, Ordering::SeqCst);
                if job.svix_id.starts_with("msg_barrier") {
                    barrier.wait().await;
                } else {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                running.fetch_sub(1, Ordering::SeqCst);
                true
            })
        })
    };
    let (_shutdown, shutdown_rx) = watch::channel(false);
    let (recorder, _task) = Recorder::spawn_with(record, RecorderOptions::default(), shutdown_rx);
    assert_eq!(RecorderOptions::default().concurrency, 4);

    for index in 0..4 {
        assert!(recorder.submit(&headers(&format!("msg_barrier_{index}")), &body()));
    }
    for index in 0..20 {
        assert!(recorder.submit(&headers(&format!("msg_sleep_{index}")), &body()));
    }
    assert!(
        recorder.wait_idle(Duration::from_secs(5)).await,
        "four at once"
    );
    assert_eq!(most.load(Ordering::SeqCst), 4, "never more than four");
}

#[tokio::test]
async fn the_default_queue_holds_8192_events() {
    let release = Arc::new(Notify::new());
    let record: RecordFn = {
        let release = Arc::clone(&release);
        Arc::new(move |_job: Job| {
            let release = Arc::clone(&release);
            Box::pin(async move {
                release.notified().await;
                true
            })
        })
    };
    let (_shutdown, shutdown_rx) = watch::channel(false);
    let (recorder, _task) = Recorder::spawn_with(record, RecorderOptions::default(), shutdown_rx);

    let mut accepted = 0;
    for index in 0..9_000 {
        if recorder.submit(&headers(&format!("msg_{index}")), &body()) {
            accepted += 1;
        }
    }
    // The queue, plus the four already taken (or about to be) by the task.
    assert!((8_192..=8_196).contains(&accepted), "{accepted}");
    assert_eq!(recorder.dropped(), 9_000 - accepted);
}
