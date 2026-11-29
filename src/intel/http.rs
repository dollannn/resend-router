//! `/v1/check` and `/v1/health/sending`. Mounted only when intelligence is enabled.

use super::{Intel, check, health, verdict::Purpose};
use crate::{error::AppError, web::AppState};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::HeaderMap,
    routing::{get, post},
};
use serde::Deserialize;
use std::{sync::Arc, time::Instant};
use time::OffsetDateTime;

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

/// Larger request bodies on `/v1/*` are refused with `413`.
pub const MAX_REQUEST_BODY_BYTES: usize = 4 * 1024;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/check", post(check_address))
        .route("/v1/health/sending", get(sending_health))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
}

fn authorize<'a>(intel: &'a Intel, headers: &HeaderMap) -> Result<&'a str, AppError> {
    let client = intel
        .clients
        .authenticate(headers)
        .ok_or(AppError::Unauthorized)?;
    if !intel.clients.allow(client) {
        tracing::warn!(client, "intel client rate limited");
        return Err(AppError::RateLimited(client.to_string()));
    }
    Ok(client)
}

fn intel(state: &AppState) -> Result<&Arc<Intel>, AppError> {
    state
        .intel
        .as_ref()
        .ok_or_else(|| AppError::bad_request("email intelligence is not enabled"))
}

async fn check_address(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<check::CheckResponse>, AppError> {
    let intel = intel(&state)?;
    let client = authorize(intel, &headers)?;
    // The parse error is not passed on: it could quote the request body.
    let request = serde_json::from_slice::<CheckRequest>(&body).map_err(|_| {
        AppError::bad_request(
            "expected {\"address\": string, \"purpose\": \"signup\" | \"user_sent\" | \"system\"}",
        )
    })?;

    let started = Instant::now();
    let outcome = check::check(intel, &request.address, request.purpose).await;
    let reasons = outcome
        .response
        .reasons
        .iter()
        .map(|reason| reason.as_str())
        .collect::<Vec<_>>();

    tracing::info!(
        client,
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
    headers: HeaderMap,
) -> Result<Json<health::SendingHealth>, AppError> {
    let intel = intel(&state)?;
    let client = authorize(intel, &headers)?;
    let report = health::sending_health(&intel.pool, OffsetDateTime::now_utc()).await?;
    tracing::info!(
        client,
        sender_domains = report.sender_domains.len(),
        "sending health read"
    );
    Ok(Json(report))
}
