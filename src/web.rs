use crate::{
    alert_mail::ALERT_EMAIL_TAG,
    config::Config,
    db::{Db, EnqueueOutcome},
    error::AppError,
    intel::{self, Intel, recorder::Recorder},
    resend::{parse_event_for_routing_with, verify_webhook_signature},
    router::RouteMatcher,
};
use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use tower_http::{timeout::TimeoutLayer, trace::TraceLayer};

/// Shared between the server, the maintenance task and the start of intelligence (`main`).
pub type IntelSlot = Arc<IntelState>;

/// Email intelligence and the queue to its recording task, set once when intelligence comes
/// on: at start, or later when a failed start step succeeds on retry (see `main`).
#[derive(Default)]
pub struct IntelState {
    on: OnceLock<(Arc<Intel>, Recorder)>,
    /// Webhooks answered while intelligence was configured but not on, so left unrecorded.
    /// Counted and taken under this lock, and `on` is set under it, so each webhook is either
    /// recorded or counted.
    routed_before: Mutex<u64>,
}

impl IntelState {
    pub fn get(&self) -> Option<&(Arc<Intel>, Recorder)> {
        self.on.get()
    }

    /// Turns intelligence on. Returns how many webhooks were routed before it was, and so
    /// have no fact.
    pub fn turn_on(&self, intel: Arc<Intel>, recorder: Recorder) -> u64 {
        let mut routed_before = self
            .routed_before
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let _ = self.on.set((intel, recorder));
        std::mem::take(&mut *routed_before)
    }

    /// Takes the count of webhooks routed while intelligence was not on, when the router stops
    /// trying to turn it on (shutdown, a different key). Counting goes on from zero.
    pub fn take_routed_before(&self) -> u64 {
        std::mem::take(
            &mut *self
                .routed_before
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// Hands a webhook to the recorder if intelligence came on meanwhile, else counts it.
    fn record_or_count(&self, headers: &HeaderMap, body: &Bytes) {
        let mut routed_before = self
            .routed_before
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match self.on.get() {
            Some((_, recorder)) => {
                recorder.submit(headers, body);
            }
            None => *routed_before += 1,
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db: Db,
    pub routes: Arc<RouteMatcher>,
    /// Empty unless intelligence is on.
    pub intel_slot: IntelSlot,
}

impl AppState {
    pub fn new(config: Arc<Config>, db: Db) -> Self {
        let routes = Arc::new(RouteMatcher::new(config.destinations.clone()));
        Self {
            config,
            db,
            routes,
            intel_slot: IntelSlot::default(),
        }
    }

    pub fn with_intel(self, intel: Option<(Arc<Intel>, Recorder)>) -> Self {
        if let Some((intel, recorder)) = intel {
            self.intel_slot.turn_on(intel, recorder);
        }
        self
    }

    /// Shares `slot`, which may be set after the router started.
    pub fn with_intel_slot(mut self, slot: IntelSlot) -> Self {
        self.intel_slot = slot;
        self
    }

    pub fn intel(&self) -> Option<&Arc<Intel>> {
        self.intel_slot.get().map(|(intel, _)| intel)
    }

    pub fn recorder(&self) -> Option<&Recorder> {
        self.intel_slot.get().map(|(_, recorder)| recorder)
    }

    /// Hands an answered webhook to the recording queue without waiting. While intelligence
    /// is configured but not on yet (its start steps are retrying), counts it instead; `main`
    /// logs the count when intelligence comes on, so the gap in the facts is visible. Nothing
    /// is kept for later.
    fn record(&self, headers: &HeaderMap, body: &Bytes) {
        if let Some(recorder) = self.recorder() {
            recorder.submit(headers, body);
        } else if self.config.intel.is_some() {
            self.intel_slot.record_or_count(headers, body);
        }
    }
}

pub fn app(state: AppState) -> Router {
    let mut router = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/webhooks/resend", post(resend_webhook));
    // Mounted when intelligence is configured; until it is on they answer 404, as when absent.
    if state.config.intel.is_some() || state.intel().is_some() {
        router = router.merge(intel::http::routes(&state));
    }

    router
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            std::time::Duration::from_secs(30),
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn healthz() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn readyz(State(state): State<AppState>) -> Result<StatusCode, AppError> {
    state.db.ping().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn resend_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, AppError> {
    verify_webhook_signature(
        &state.config.resend_webhook_secret,
        state.config.resend_signature_tolerance_secs,
        &headers,
        &body,
    )?;

    // Route first, exactly as without intelligence. Then hand the event to the recording
    // queue without waiting: recording never delays or fails the answer.
    let status = route_webhook(&state, &headers, &body).await?;
    state.record(&headers, &body);

    Ok(status)
}

async fn route_webhook(
    state: &AppState,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<StatusCode, AppError> {
    let alert_email = state
        .config
        .intel
        .as_ref()
        .and_then(|intel| intel.alert_email.as_ref());
    let event = parse_event_for_routing_with(body, alert_email)?;
    if event.own_alert_mail {
        return keep_alert_mail_event(state, headers, body, &event).await;
    }
    let destinations = state.routes.match_destinations(&event);

    if destinations.is_empty() {
        tracing::info!(
            resend_event_id = event.event_id.as_deref(),
            resend_event_type = event.event_type.as_deref(),
            from_domain = event.from_domain.as_deref(),
            to_domains = ?event.to_domains,
            "dropping unmatched resend webhook"
        );
        return Ok(StatusCode::NO_CONTENT);
    }

    let matched_destination_names = destinations
        .iter()
        .map(|destination| destination.name.as_str())
        .collect::<Vec<_>>();
    let enqueue_outcome = state
        .db
        .enqueue_event(
            headers,
            body,
            &event,
            &destinations,
            state.config.retry_window(),
        )
        .await?;

    match enqueue_outcome {
        EnqueueOutcome::Inserted(event_row_id) => {
            tracing::info!(
                event_row_id = %event_row_id,
                resend_event_id = event.event_id.as_deref(),
                resend_event_type = event.event_type.as_deref(),
                from_domain = event.from_domain.as_deref(),
                matched_destinations = ?matched_destination_names,
                "accepted resend webhook for delivery"
            );
        }
        EnqueueOutcome::Duplicate => {
            tracing::info!(
                resend_event_id = event.event_id.as_deref(),
                resend_event_type = event.event_type.as_deref(),
                from_domain = event.from_domain.as_deref(),
                "duplicate resend webhook ignored"
            );
        }
    }

    Ok(StatusCode::ACCEPTED)
}

/// The router's own alert mail: stored as received (raw body included, so deduplicated and
/// deleted with event retention like any other event) with no delivery, never forwarded. A
/// bounce, suppression or complaint logs one `warn` with a fixed message and the tag only, so a
/// dead operator address is noticed without logging it.
async fn keep_alert_mail_event(
    state: &AppState,
    headers: &HeaderMap,
    body: &Bytes,
    event: &crate::resend::ResendEventForRouting,
) -> Result<StatusCode, AppError> {
    let (tag_name, tag_value) = ALERT_EMAIL_TAG;
    let tag = format!("{tag_name}={tag_value}");
    let outcome = state
        .db
        .enqueue_event(headers, body, event, &[], state.config.retry_window())
        .await?;
    if let EnqueueOutcome::Inserted(event_row_id) = outcome {
        tracing::info!(
            event_row_id = %event_row_id,
            resend_event_type = event.event_type.as_deref(),
            tag,
            "kept the router's own alert mail event; it is not forwarded"
        );
        match event.event_type.as_deref() {
            // A suppression is what later alert mails to a hard-bounced address come back as.
            Some("email.bounced" | "email.suppressed") => tracing::warn!(
                tag,
                "the router's alert mail bounced: an ALERT_EMAIL_TO address may not receive alerts"
            ),
            Some("email.complained") => tracing::warn!(
                tag,
                "the router's alert mail was reported as spam by an ALERT_EMAIL_TO recipient"
            ),
            _ => {}
        }
    }
    Ok(StatusCode::ACCEPTED)
}
