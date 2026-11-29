//! Recording happens off the webhook path. The handler hands each verified event to a bounded
//! in-memory queue without waiting and answers at once; one background task records up to
//! `CONCURRENCY` events at a time (address state does not depend on the order events are
//! recorded in, and every transaction takes its row locks in the same order: fact, address,
//! domain, sender day). When the queue is full the event's fact is dropped and counted, with at
//! most one `warn` a minute; a fact lost while recording (an error, a lock or statement
//! timeout, the time limit) is counted too; the count is in `GET /v1/health/sending`. A panic while recording
//! is contained and the task carries on. On shutdown the task keeps recording for up to
//! `DRAIN_TIME`, then stops.

use super::Intel;
use axum::http::HeaderMap;
use bytes::Bytes;
use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use time::OffsetDateTime;
use tokio::{
    sync::{mpsc, watch},
    task::{JoinHandle, JoinSet},
    time::Instant,
};

/// Events waiting to be recorded, at most.
pub const QUEUE_CAPACITY: usize = 8_192;
/// Events being recorded at the same time, at most.
pub const CONCURRENCY: usize = 4;
/// How long the task keeps recording after shutdown starts.
pub const DRAIN_TIME: Duration = Duration::from_secs(5);
/// At most one `warn` about dropped facts per this interval.
const DROP_WARN_INTERVAL: Duration = Duration::from_secs(60);

/// One verified event waiting to be recorded.
pub struct Job {
    pub svix_id: String,
    pub body: Bytes,
    pub received_at: OffsetDateTime,
}

/// What the task does with each job; normally [`Intel::record`]. Returns false when the fact
/// was lost (it is then counted as dropped).
pub type RecordFn = Arc<dyn Fn(Job) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

#[derive(Debug, Clone, Copy)]
pub struct RecorderOptions {
    pub capacity: usize,
    pub concurrency: usize,
    pub drain_time: Duration,
}

impl Default for RecorderOptions {
    fn default() -> Self {
        Self {
            capacity: QUEUE_CAPACITY,
            concurrency: CONCURRENCY,
            drain_time: DRAIN_TIME,
        }
    }
}

#[derive(Default)]
struct Stats {
    pending: AtomicUsize,
    dropped: AtomicU64,
    dropped_since_warn: AtomicU64,
    last_warn: Mutex<Option<Instant>>,
}

#[derive(Clone)]
pub struct Recorder {
    sender: mpsc::Sender<Job>,
    stats: Arc<Stats>,
}

impl Recorder {
    /// Starts the recording task. It stops when every `Recorder` is dropped, or `DRAIN_TIME`
    /// after `shutdown` turns true.
    pub fn spawn(intel: Arc<Intel>, shutdown: watch::Receiver<bool>) -> (Self, JoinHandle<()>) {
        let record: RecordFn = Arc::new(move |job: Job| {
            let intel = Arc::clone(&intel);
            Box::pin(async move { intel.record(&job.svix_id, &job.body, job.received_at).await })
        });
        Self::spawn_with(record, RecorderOptions::default(), shutdown)
    }

    /// Like [`Recorder::spawn`] with another record step and limits (for tests).
    pub fn spawn_with(
        record: RecordFn,
        options: RecorderOptions,
        shutdown: watch::Receiver<bool>,
    ) -> (Self, JoinHandle<()>) {
        let (sender, receiver) = mpsc::channel(options.capacity.max(1));
        let stats = Arc::new(Stats::default());
        let handle = tokio::spawn(run(record, receiver, Arc::clone(&stats), options, shutdown));
        (Self { sender, stats }, handle)
    }

    /// Queues a verified event for recording. Never waits; returns false when it was dropped.
    pub fn submit(&self, headers: &HeaderMap, body: &Bytes) -> bool {
        let Some(svix_id) = headers.get("svix-id").and_then(|value| value.to_str().ok()) else {
            tracing::warn!("cannot record email intelligence facts without svix-id");
            return false;
        };
        let job = Job {
            svix_id: svix_id.to_string(),
            body: body.clone(),
            received_at: OffsetDateTime::now_utc(),
        };

        self.stats.pending.fetch_add(1, Ordering::SeqCst);
        if self.sender.try_send(job).is_ok() {
            return true;
        }
        self.stats.pending.fetch_sub(1, Ordering::SeqCst);
        self.stats.dropped.fetch_add(1, Ordering::SeqCst);
        let since_warn = self.stats.dropped_since_warn.fetch_add(1, Ordering::SeqCst) + 1;

        let mut last_warn = match self.stats.last_warn.lock() {
            Ok(last_warn) => last_warn,
            Err(poisoned) => poisoned.into_inner(),
        };
        if last_warn.is_none_or(|at| at.elapsed() >= DROP_WARN_INTERVAL) {
            *last_warn = Some(Instant::now());
            self.stats.dropped_since_warn.store(0, Ordering::SeqCst);
            tracing::warn!(
                dropped = since_warn,
                dropped_total = self.stats.dropped.load(Ordering::SeqCst),
                capacity = self.sender.max_capacity(),
                "email intelligence queue full; facts dropped (routing is unaffected)"
            );
        }
        false
    }

    /// Events queued or being recorded.
    pub fn pending(&self) -> usize {
        self.stats.pending.load(Ordering::SeqCst)
    }

    /// Events whose fact was dropped: the queue was full, or recording failed (a database
    /// error, a lock or statement timeout, the time limit, a panic).
    pub fn dropped(&self) -> u64 {
        self.stats.dropped.load(Ordering::SeqCst)
    }

    /// Waits until nothing is pending, up to `limit`. Returns whether it got there.
    pub async fn wait_idle(&self, limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        while self.pending() > 0 {
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        true
    }
}

async fn run(
    record: RecordFn,
    mut receiver: mpsc::Receiver<Job>,
    stats: Arc<Stats>,
    options: RecorderOptions,
    mut shutdown: watch::Receiver<bool>,
) {
    let concurrency = options.concurrency.max(1);
    // Each event is recorded in a task of its own, so a panic is contained to that event.
    let mut in_flight = JoinSet::new();
    let mut drain_until: Option<Instant> = None;
    let mut queue_closed = false;

    loop {
        if queue_closed && in_flight.is_empty() {
            break;
        }

        tokio::select! {
            // Shutdown is noticed before anything else; then the drain time bounds everything,
            // including events already in flight.
            biased;
            changed = shutdown.changed(), if drain_until.is_none() => {
                if changed.is_err() || *shutdown.borrow() {
                    drain_until = Some(Instant::now() + options.drain_time);
                }
            }
            _ = tokio::time::sleep_until(drain_until.unwrap_or_else(Instant::now)), if drain_until.is_some() => {
                stop_warning(&stats);
                break;
            }
            Some(outcome) = in_flight.join_next(), if !in_flight.is_empty() => {
                stats.pending.fetch_sub(1, Ordering::SeqCst);
                match outcome {
                    Ok(true) => {}
                    // Lost while recording (already logged): counted like a full queue's drop.
                    Ok(false) => {
                        stats.dropped.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(error) => {
                        stats.dropped.fetch_add(1, Ordering::SeqCst);
                        tracing::error!(%error, "recording an email intelligence fact panicked; carrying on");
                    }
                }
            }
            job = receiver.recv(), if !queue_closed && in_flight.len() < concurrency => match job {
                Some(job) => {
                    in_flight.spawn(record(job));
                }
                None => queue_closed = true,
            },
        }
    }
    // Leaving the loop drops `in_flight`, which aborts what is still running (only at the end
    // of the drain time).
}

fn stop_warning(stats: &Stats) {
    let left = stats.pending.load(Ordering::SeqCst);
    if left > 0 {
        tracing::warn!(left, "stopped recording email intelligence at shutdown");
    }
}
