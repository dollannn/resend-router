use crate::error::{AppError, AppResult};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, env, net::SocketAddr, time::Duration as StdDuration};
use time::Duration;
use url::Url;

const THREE_DAYS_SECS: u64 = 3 * 24 * 60 * 60;

#[derive(Debug, Clone)]
pub struct Config {
    pub database_url: String,
    pub database_max_connections: u32,
    pub server_bind: SocketAddr,
    pub resend_webhook_secret: String,
    pub resend_signature_tolerance_secs: i64,
    pub router_signing_secret: String,
    pub destinations: Vec<DestinationConfig>,
    pub delivery_worker_count: usize,
    pub delivery_claim_limit: i64,
    pub delivery_timeout_secs: u64,
    pub retry_window_secs: u64,
    pub warn_after_attempts: i32,
    pub stale_delivery_lock_secs: i64,
    pub worker_drain_timeout_secs: u64,
    /// Email intelligence. `None` (the default) when `INTEL_HASH_KEY` is not set.
    pub intel: Option<IntelConfig>,
    /// Delete routed events this many days after their deliveries finished. `None` keeps them.
    pub event_retention_days: Option<u32>,
}

/// Configuration for recording facts, `/v1/check` and sending health.
#[derive(Clone)]
pub struct IntelConfig {
    pub hash_key: Vec<u8>,
    pub clients: Vec<IntelClientConfig>,
    pub alert_webhook_url: Option<String>,
    pub check_rate_limit_per_minute: u32,
    pub database_max_connections: u32,
}

impl std::fmt::Debug for IntelConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IntelConfig")
            .field("hash_key", &"<redacted>")
            .field("clients", &self.clients)
            .field("alert_webhook_url", &self.alert_webhook_url)
            .field(
                "check_rate_limit_per_minute",
                &self.check_rate_limit_per_minute,
            )
            .field("database_max_connections", &self.database_max_connections)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntelClientConfig {
    pub name: String,
    pub token_sha256: [u8; 32],
}

#[derive(Debug, Deserialize)]
struct RawIntelClient {
    name: String,
    token_sha256: String,
}

const MIN_INTEL_HASH_KEY_LEN: usize = 32;

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct DestinationConfig {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub from_domains: Vec<String>,
    #[serde(default)]
    pub to_domains: Vec<String>,
    #[serde(default)]
    pub event_types: Vec<String>,
    #[serde(default)]
    pub catch_all: bool,
}

impl Config {
    pub fn from_env() -> AppResult<Self> {
        let database_url = required_env("DATABASE_URL")?;
        let database_max_connections = parse_env("DATABASE_MAX_CONNECTIONS", 5_u32)?;
        let server_bind = parse_bind_addr()?;
        let resend_webhook_secret = required_env("RESEND_WEBHOOK_SECRET")?;
        let resend_signature_tolerance_secs =
            parse_env("RESEND_SIGNATURE_TOLERANCE_SECS", 300_i64)?;
        let router_signing_secret = required_env("ROUTER_SIGNING_SECRET")?;
        let destinations = parse_destinations()?;
        let delivery_worker_count = parse_env("DELIVERY_WORKERS", 2_usize)?;
        let delivery_claim_limit = parse_env("DELIVERY_CLAIM_LIMIT", 5_i64)?;
        let delivery_timeout_secs = parse_env("DELIVERY_TIMEOUT_SECS", 20_u64)?;
        let retry_window_secs = parse_env("RETRY_WINDOW_SECS", THREE_DAYS_SECS)?;
        let warn_after_attempts = parse_env("WARN_AFTER_ATTEMPTS", 10_i32)?;
        let stale_delivery_lock_secs = parse_env("STALE_DELIVERY_LOCK_SECS", 5 * 60_i64)?;
        let worker_drain_timeout_secs = parse_env("WORKER_DRAIN_TIMEOUT_SECS", 30_u64)?;
        let intel = parse_intel_config()?;
        let event_retention_days = match optional_env("EVENT_RETENTION_DAYS") {
            Some(value) => Some(value.parse::<u32>().map_err(|error| {
                AppError::config(format!("invalid EVENT_RETENTION_DAYS: {error}"))
            })?),
            None => None,
        };

        let config = Self {
            database_url,
            database_max_connections,
            server_bind,
            resend_webhook_secret,
            resend_signature_tolerance_secs,
            router_signing_secret,
            destinations,
            delivery_worker_count,
            delivery_claim_limit,
            delivery_timeout_secs,
            retry_window_secs,
            warn_after_attempts,
            stale_delivery_lock_secs,
            worker_drain_timeout_secs,
            intel,
            event_retention_days,
        };

        config.validate()?;
        Ok(config)
    }

    pub fn retry_window(&self) -> Duration {
        Duration::seconds(self.retry_window_secs as i64)
    }

    pub fn delivery_timeout(&self) -> StdDuration {
        StdDuration::from_secs(self.delivery_timeout_secs)
    }

    pub fn worker_drain_timeout(&self) -> StdDuration {
        StdDuration::from_secs(self.worker_drain_timeout_secs)
    }

    pub fn destination_url(&self, destination_name: &str) -> Option<&str> {
        self.destinations
            .iter()
            .find(|destination| destination.name == destination_name)
            .map(|destination| destination.url.as_str())
    }

    fn validate(&self) -> AppResult<()> {
        if self.destinations.is_empty() {
            return Err(AppError::config(
                "DESTINATIONS_JSON must contain at least one destination",
            ));
        }

        if self.router_signing_secret.len() < 32 {
            return Err(AppError::config(
                "ROUTER_SIGNING_SECRET should be at least 32 characters",
            ));
        }

        if self.delivery_worker_count == 0 {
            return Err(AppError::config(
                "DELIVERY_WORKERS must be greater than zero",
            ));
        }

        if self.database_max_connections == 0 {
            return Err(AppError::config(
                "DATABASE_MAX_CONNECTIONS must be greater than zero",
            ));
        }

        if self.delivery_claim_limit <= 0 {
            return Err(AppError::config(
                "DELIVERY_CLAIM_LIMIT must be greater than zero",
            ));
        }

        if self.delivery_claim_limit > 100 {
            return Err(AppError::config(
                "DELIVERY_CLAIM_LIMIT must be 100 or lower",
            ));
        }

        if self.delivery_timeout_secs == 0 {
            return Err(AppError::config(
                "DELIVERY_TIMEOUT_SECS must be greater than zero",
            ));
        }

        if self.retry_window_secs == 0 {
            return Err(AppError::config(
                "RETRY_WINDOW_SECS must be greater than zero",
            ));
        }

        if self.resend_signature_tolerance_secs <= 0 {
            return Err(AppError::config(
                "RESEND_SIGNATURE_TOLERANCE_SECS must be positive",
            ));
        }

        if self.warn_after_attempts <= 0 {
            return Err(AppError::config("WARN_AFTER_ATTEMPTS must be positive"));
        }

        if self.stale_delivery_lock_secs <= 0 {
            return Err(AppError::config(
                "STALE_DELIVERY_LOCK_SECS must be positive",
            ));
        }

        if self.stale_delivery_lock_secs <= self.delivery_timeout_secs as i64 + 5 {
            return Err(AppError::config(
                "STALE_DELIVERY_LOCK_SECS must be at least DELIVERY_TIMEOUT_SECS + 5",
            ));
        }

        if self.worker_drain_timeout_secs == 0 {
            return Err(AppError::config(
                "WORKER_DRAIN_TIMEOUT_SECS must be positive",
            ));
        }

        if self.event_retention_days == Some(0) {
            return Err(AppError::config(
                "EVENT_RETENTION_DAYS must be greater than zero",
            ));
        }

        if let Some(intel) = &self.intel {
            intel.validate()?;
        }

        let mut names = HashSet::new();
        for destination in &self.destinations {
            destination.validate()?;
            if !names.insert(destination.name.clone()) {
                return Err(AppError::config(format!(
                    "duplicate destination name `{}`",
                    destination.name
                )));
            }
        }

        Ok(())
    }
}

impl IntelConfig {
    fn validate(&self) -> AppResult<()> {
        if self.hash_key.len() < MIN_INTEL_HASH_KEY_LEN {
            return Err(AppError::config(format!(
                "INTEL_HASH_KEY should be at least {MIN_INTEL_HASH_KEY_LEN} characters"
            )));
        }

        if self.check_rate_limit_per_minute == 0 {
            return Err(AppError::config(
                "INTEL_CHECK_RATE_LIMIT_PER_MINUTE must be greater than zero",
            ));
        }

        if self.database_max_connections == 0 {
            return Err(AppError::config(
                "INTEL_DATABASE_MAX_CONNECTIONS must be greater than zero",
            ));
        }

        if let Some(url) = &self.alert_webhook_url {
            validate_http_url("ALERT_WEBHOOK_URL", url)?;
        }

        Ok(())
    }
}

fn is_valid_name(name: &str) -> bool {
    !name.trim().is_empty()
        && name.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
}

fn validate_http_url(label: &str, raw: &str) -> AppResult<()> {
    let url =
        Url::parse(raw).map_err(|error| AppError::config(format!("invalid {label}: {error}")))?;
    match url.scheme() {
        "http" | "https" => Ok(()),
        scheme => Err(AppError::config(format!(
            "{label} uses unsupported url scheme `{scheme}`"
        ))),
    }
}

/// Parses `INTEL_CLIENTS_JSON`: `[{"name": "...", "token_sha256": "<64 hex>"}]`.
pub fn parse_intel_clients(raw: &str) -> AppResult<Vec<IntelClientConfig>> {
    let raw_clients = serde_json::from_str::<Vec<RawIntelClient>>(raw)
        .map_err(|error| AppError::config(format!("invalid INTEL_CLIENTS_JSON: {error}")))?;
    let mut names = HashSet::new();
    let mut clients = Vec::with_capacity(raw_clients.len());

    for client in raw_clients {
        if !is_valid_name(&client.name) {
            return Err(AppError::config(format!(
                "intel client `{}` name may only contain ASCII letters, numbers, dots, dashes, and underscores",
                client.name
            )));
        }

        if !names.insert(client.name.clone()) {
            return Err(AppError::config(format!(
                "duplicate intel client name `{}`",
                client.name
            )));
        }

        let token_sha256 = decode_sha256_hex(&client.token_sha256).ok_or_else(|| {
            AppError::config(format!(
                "intel client `{}` token_sha256 must be 64 hex characters",
                client.name
            ))
        })?;
        clients.push(IntelClientConfig {
            name: client.name,
            token_sha256,
        });
    }

    Ok(clients)
}

fn decode_sha256_hex(input: &str) -> Option<[u8; 32]> {
    let input = input.trim();
    if input.len() != 64 {
        return None;
    }

    let mut output = [0_u8; 32];
    for (index, chunk) in input.as_bytes().chunks(2).enumerate() {
        let pair = std::str::from_utf8(chunk).ok()?;
        output[index] = u8::from_str_radix(pair, 16).ok()?;
    }

    Some(output)
}

fn parse_intel_config() -> AppResult<Option<IntelConfig>> {
    let hash_key = env::var("INTEL_HASH_KEY")
        .ok()
        .filter(|value| !value.is_empty());
    let clients_raw = optional_env("INTEL_CLIENTS_JSON");
    let alert_webhook_url = optional_env("ALERT_WEBHOOK_URL");

    let Some(hash_key) = hash_key else {
        if clients_raw.is_some() || alert_webhook_url.is_some() {
            return Err(AppError::config(
                "INTEL_CLIENTS_JSON and ALERT_WEBHOOK_URL require INTEL_HASH_KEY",
            ));
        }
        return Ok(None);
    };

    let clients = match clients_raw {
        Some(raw) => parse_intel_clients(&raw)?,
        None => Vec::new(),
    };

    Ok(Some(IntelConfig {
        hash_key: hash_key.into_bytes(),
        clients,
        alert_webhook_url,
        check_rate_limit_per_minute: parse_env("INTEL_CHECK_RATE_LIMIT_PER_MINUTE", 600_u32)?,
        database_max_connections: parse_env("INTEL_DATABASE_MAX_CONNECTIONS", 3_u32)?,
    }))
}

impl DestinationConfig {
    fn validate(&self) -> AppResult<()> {
        if self.name.trim().is_empty() {
            return Err(AppError::config("destination name cannot be empty"));
        }

        if !is_valid_name(&self.name) {
            return Err(AppError::config(format!(
                "destination `{}` name may only contain ASCII letters, numbers, dots, dashes, and underscores",
                self.name
            )));
        }

        let url = Url::parse(&self.url).map_err(|error| {
            AppError::config(format!(
                "destination `{}` has invalid url: {error}",
                self.name
            ))
        })?;
        match url.scheme() {
            "http" | "https" => {}
            scheme => {
                return Err(AppError::config(format!(
                    "destination `{}` uses unsupported url scheme `{scheme}`",
                    self.name
                )));
            }
        }

        let has_criteria = self.catch_all
            || !self.from_domains.is_empty()
            || !self.to_domains.is_empty()
            || !self.event_types.is_empty();
        if !has_criteria {
            return Err(AppError::config(format!(
                "destination `{}` needs at least one match criterion or catch_all=true",
                self.name
            )));
        }

        validate_domains(&self.name, "from_domains", &self.from_domains)?;
        validate_domains(&self.name, "to_domains", &self.to_domains)?;

        if self
            .event_types
            .iter()
            .any(|event_type| event_type.trim().is_empty())
        {
            return Err(AppError::config(format!(
                "destination `{}` has an empty event type",
                self.name
            )));
        }

        Ok(())
    }
}

fn validate_domains(destination_name: &str, field: &str, domains: &[String]) -> AppResult<()> {
    for domain in domains {
        if domain
            .trim()
            .trim_start_matches('@')
            .trim_end_matches('.')
            .is_empty()
        {
            return Err(AppError::config(format!(
                "destination `{destination_name}` has an empty {field} entry"
            )));
        }
    }

    Ok(())
}

fn required_env(key: &str) -> AppResult<String> {
    env::var(key).map_err(|_| AppError::config(format!("missing required env var {key}")))
}

fn optional_env(key: &str) -> Option<String> {
    env::var(key).ok().filter(|value| !value.trim().is_empty())
}

fn parse_env<T>(key: &str, default: T) -> AppResult<T>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    match optional_env(key) {
        Some(value) => value
            .parse::<T>()
            .map_err(|error| AppError::config(format!("invalid {key}: {error}"))),
        None => Ok(default),
    }
}

fn parse_bind_addr() -> AppResult<SocketAddr> {
    if let Some(bind) = optional_env("SERVER_BIND") {
        return bind
            .parse::<SocketAddr>()
            .map_err(|error| AppError::config(format!("invalid SERVER_BIND: {error}")));
    }

    let port = optional_env("PORT").unwrap_or_else(|| "3000".to_string());
    format!("0.0.0.0:{port}")
        .parse::<SocketAddr>()
        .map_err(|error| AppError::config(format!("invalid PORT: {error}")))
}

fn parse_destinations() -> AppResult<Vec<DestinationConfig>> {
    let raw = optional_env("DESTINATIONS_JSON")
        .or_else(|| optional_env("ROUTES_JSON"))
        .ok_or_else(|| AppError::config("missing DESTINATIONS_JSON"))?;

    serde_json::from_str::<Vec<DestinationConfig>>(&raw)
        .map_err(|error| AppError::config(format!("invalid DESTINATIONS_JSON: {error}")))
}

#[cfg(test)]
mod tests {
    use super::{DestinationConfig, parse_intel_clients};

    #[test]
    fn parses_intel_clients() {
        let clients = parse_intel_clients(
            r#"[{"name": "stable", "token_sha256": "9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08"}]"#,
        )
        .unwrap();

        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].name, "stable");
        assert_eq!(clients[0].token_sha256[0], 0x9f);
        assert_eq!(clients[0].token_sha256[31], 0x08);
    }

    #[test]
    fn rejects_bad_intel_clients() {
        assert!(parse_intel_clients(r#"[{"name": "a", "token_sha256": "abc"}]"#).is_err());
        assert!(
            parse_intel_clients(
                r#"[{"name": "a b", "token_sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}]"#
            )
            .is_err()
        );
        assert!(
            parse_intel_clients(
                r#"[{"name": "a", "token_sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"},
                    {"name": "a", "token_sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}]"#
            )
            .is_err()
        );
    }

    #[test]
    fn destination_requires_criteria() {
        let destination = DestinationConfig {
            name: "empty".to_string(),
            url: "https://example.com/webhook".to_string(),
            from_domains: vec![],
            to_domains: vec![],
            event_types: vec![],
            catch_all: false,
        };

        assert!(destination.validate().is_err());
    }
}
