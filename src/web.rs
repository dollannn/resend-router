use crate::{
    config::Config,
    db::{Db, EnqueueOutcome},
    error::AppError,
    intel::{self, Intel, recorder::Recorder},
    resend::{parse_event_for_routing, verify_webhook_signature},
    router::RouteMatcher,
};
use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use std::sync::{Arc, OnceLock};
use tower_http::{timeout::TimeoutLayer, trace::TraceLayer};

/// Email intelligence and the queue to its recording task, set once when intelligence comes
/// on: at start, or later when a failed start step succeeds on retry (see `main`).
pub type IntelSlot = Arc<OnceLock<(Arc<Intel>, Recorder)>>;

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
        if let Some(intel) = intel {
            let _ = self.intel_slot.set(intel);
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
    if let Some(recorder) = state.recorder() {
        recorder.submit(&headers, &body);
    }

    Ok(status)
}

async fn route_webhook(
    state: &AppState,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<StatusCode, AppError> {
    let event = parse_event_for_routing(body)?;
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
