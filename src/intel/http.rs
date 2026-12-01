//! `/v1/check` and `/v1/health/sending`. Mounted only when intelligence is enabled.

use super::{Intel, check, health, verdict::Purpose};
use crate::{error::AppError, web::AppState};
use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{Request, State},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
};
use serde::Deserialize;
use std::{sync::Arc, time::Instant};
use time::OffsetDateTime;
use tower_http::limit::RequestBodyLimitLayer;

#[derive(Deserialize)]
struct CheckRequest {
    address: String,
    purpose: Purpose,
}

/// Leaves out the address.
impl std::fmt::Debug for CheckRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CheckRequest")
            .field("purpose", &self.purpose)
            .finish_non_exhaustive()
    }
}

/// Larger request bodies on `/v1/*` are refused with `413` before they are read.
pub const MAX_REQUEST_BODY_BYTES: usize = 4 * 1024;

/// The authenticated client's name, put in the request by [`require_client`].
#[derive(Debug, Clone)]
struct Client(String);

/// Authentication and the rate limit run as a route layer, before any handler extracts (and
/// so buffers) the body; the body limit sits inside it.
pub fn routes(state: &AppState) -> Router<AppState> {
    Router::new()
        .route("/v1/check", post(check_address))
        .route("/v1/health/sending", get(sending_health))
        .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BODY_BYTES))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_client,
        ))
}

async fn require_client(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Result<Response, AppError> {
    let intel = intel(&state)?;
    let client = intel
        .clients
        .authenticate(request.headers())
        .ok_or(AppError::Unauthorized)?
        .to_string();
    if !intel.clients.allow(&client) {
        tracing::warn!(client, "intel client rate limited");
        return Err(AppError::RateLimited(client));
    }
    request.extensions_mut().insert(Client(client));
    Ok(next.run(request).await)
}

fn intel(state: &AppState) -> Result<&Arc<Intel>, AppError> {
    state
        .intel
        .as_ref()
        .ok_or_else(|| AppError::bad_request("email intelligence is not enabled"))
}

async fn check_address(
    State(state): State<AppState>,
    Extension(Client(client)): Extension<Client>,
    body: Bytes,
) -> Result<Json<check::CheckResponse>, AppError> {
    let intel = intel(&state)?;
    // The parse error is not passed on: it could quote the request body.
    let request = serde_json::from_slice::<CheckRequest>(&body).map_err(|_| {
        AppError::bad_request(
            "expected {\"address\": string, \"purpose\": \"signup\" | \"user_sent\" | \"system\"}",
        )
    })?;

    let started = Instant::now();
    let outcome = check::check(intel, &client, &request.address, request.purpose).await;
    let reasons = outcome
        .response
        .reasons
        .iter()
        .map(|reason| reason.as_str())
        .collect::<Vec<_>>();

    tracing::info!(
        client = %client,
        purpose = request.purpose.as_str(),
        verdict = outcome.response.verdict.as_str(),
        reasons = ?reasons,
        domain = %outcome.response.domain.name,
        dns = outcome.dns,
        degraded = outcome.degraded,
        duration_ms = started.elapsed().as_millis() as u64,
        "intel check"
    );

    Ok(Json(outcome.response))
}

async fn sending_health(
    State(state): State<AppState>,
    Extension(Client(client)): Extension<Client>,
) -> Result<Json<health::SendingHealth>, AppError> {
    let intel = intel(&state)?;
    let recording = state
        .recorder
        .as_ref()
        .map(|recorder| health::RecordingStats {
            dropped_since_start: recorder.dropped(),
            pending: recorder.pending(),
        })
        .unwrap_or_default();
    let report = health::sending_health(&intel.pool, OffsetDateTime::now_utc(), recording).await?;
    tracing::info!(
        client = %client,
        sender_domains = report.sender_domains.len(),
        "sending health read"
    );
    Ok(Json(report))
}
