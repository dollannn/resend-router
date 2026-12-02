use crate::error::{AppError, AppResult};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    env,
    net::SocketAddr,
    time::Duration as StdDuration,
};
use time::Duration;
use url::Url;

const THREE_DAYS_SECS: u64 = 3 * 24 * 60 * 60;

#[derive(Clone)]
pub struct Config {
    pub database_url: String,
    pub database_max_connections: u32,
    pub server_bind: SocketAddr,
    pub resend_webhook_secret: String,
    pub resend_signature_tolerance_secs: i64,
    pub router_signing_secret: String,
    pub destinations: Vec<DestinationConfig>,
    /// The secrets of destinations that name their own (`signing_secret_env`); every other
    /// destination is signed with `router_signing_secret`.
    pub destination_secrets: DestinationSecrets,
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
    /// Sending-health alerts by email through Resend's API: `ALERT_EMAIL_TO`,
    /// `ALERT_EMAIL_FROM` and `ALERT_RESEND_API_KEY`, all three or none.
    pub alert_email: Option<AlertEmailConfig>,
    pub check_rate_limit_per_minute: u32,
    pub database_max_connections: u32,
}

/// Resend's send-email endpoint.
pub const RESEND_EMAILS_URL: &str = "https://api.resend.com/emails";
/// Resend takes at most 50 recipients per email.
pub const MAX_ALERT_EMAIL_RECIPIENTS: usize = 50;

/// Where and how alert mails are sent. `Debug` shows only the number of recipients.
#[derive(Clone, PartialEq, Eq)]
pub struct AlertEmailConfig {
    /// Plain addresses, at least one.
    pub to: Vec<String>,
    /// `sender@domain` or `Name <sender@domain>`, on a domain verified at Resend.
    pub from: String,
    pub api_key: String,
    /// [`RESEND_EMAILS_URL`]; tests point it at a mock.
    pub api_url: String,
    /// `ALERT_EMAIL_TEST`: a marker; one test mail is sent for each marker not yet recorded.
    pub test_marker: Option<String>,
}

/// The longest `ALERT_EMAIL_TEST` marker.
pub const MAX_ALERT_TEST_MARKER_LEN: usize = 40;

impl std::fmt::Debug for AlertEmailConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AlertEmailConfig")
            .field("to", &format!("<{} redacted>", self.to.len()))
            .field("from", &"<redacted>")
            .field("api_key", &"<redacted>")
            .field("api_url", &self.api_url)
            .field("test_marker", &self.test_marker)
            .finish()
    }
}

/// A wrong optional setting, or an unknown key in a destination: logged once at `error` naming
/// the variable (never its value); the feature it controls starts off or with its default, and
/// an unknown key is ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigProblem {
    pub variable: &'static str,
    pub problem: String,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Config")
            .field("database_url", &"<redacted>")
            .field("database_max_connections", &self.database_max_connections)
            .field("server_bind", &self.server_bind)
            .field("resend_webhook_secret", &"<redacted>")
            .field(
                "resend_signature_tolerance_secs",
                &self.resend_signature_tolerance_secs,
            )
            .field("router_signing_secret", &"<redacted>")
            .field("destinations", &self.destinations)
            .field("destination_secrets", &self.destination_secrets)
            .field("delivery_worker_count", &self.delivery_worker_count)
            .field("delivery_claim_limit", &self.delivery_claim_limit)
            .field("delivery_timeout_secs", &self.delivery_timeout_secs)
            .field("retry_window_secs", &self.retry_window_secs)
            .field("warn_after_attempts", &self.warn_after_attempts)
            .field("stale_delivery_lock_secs", &self.stale_delivery_lock_secs)
            .field("worker_drain_timeout_secs", &self.worker_drain_timeout_secs)
            .field("intel", &self.intel)
            .field("event_retention_days", &self.event_retention_days)
            .finish()
    }
}

impl std::fmt::Debug for IntelConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IntelConfig")
            .field("hash_key", &"<redacted>")
            .field("clients", &self.clients)
            .field(
                "alert_webhook_url",
                &self.alert_webhook_url.as_ref().map(|_| "<redacted>"),
            )
            .field("alert_email", &self.alert_email)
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
/// The recorder (up to four events at once), the maintenance task and the checks share the
/// intelligence pool.
pub const DEFAULT_INTEL_DATABASE_MAX_CONNECTIONS: u32 = 6;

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
    /// The name of the environment variable that holds this destination's own signing secret.
    /// Absent: the destination is signed with `ROUTER_SIGNING_SECRET`, as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_secret_env: Option<String>,
}

/// Signing secrets by destination name. `Debug` shows the names only.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct DestinationSecrets(HashMap<String, String>);

impl DestinationSecrets {
    pub fn insert(&mut self, destination: &str, secret: String) {
        self.0.insert(destination.to_string(), secret);
    }

    pub fn get(&self, destination: &str) -> Option<&str> {
        self.0.get(destination).map(String::as_str)
    }

    /// Destinations with a secret of their own, sorted.
    pub fn destinations(&self) -> Vec<&str> {
        let mut names = self.0.keys().map(String::as_str).collect::<Vec<_>>();
        names.sort_unstable();
        names
    }
}

impl std::fmt::Debug for DestinationSecrets {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_map()
            .entries(
                self.destinations()
                    .into_iter()
                    .map(|name| (name, "<redacted>")),
            )
            .finish()
    }
}

const MIN_SIGNING_SECRET_LEN: usize = 32;
/// A destination's secret variable is named `<UPPERCASE>_SIGNING_SECRET`. That keeps out the
/// router's own secrets, `PATH`, `RAILWAY_*`, `PG*` and a secret pasted into the field.
const SIGNING_SECRET_SUFFIX: &str = "_SIGNING_SECRET";
const MAX_SIGNING_SECRET_NAME_LEN: usize = 128;
/// The keys a destination may have; any other is logged at start (and ignored).
const DESTINATION_KEYS: [&str; 7] = [
    "name",
    "url",
    "from_domains",
    "to_domains",
    "event_types",
    "catch_all",
    "signing_secret_env",
];

/// Reads variables by name; `Config::from_env` uses the process environment, tests a map.
pub type Lookup<'a> = &'a dyn Fn(&str) -> Option<String>;

impl Config {
    /// The variables the router needed before email intelligence stop startup when they are
    /// wrong, as before. The new optional ones never do: their problems are returned instead.
    pub fn from_env() -> AppResult<(Self, Vec<ConfigProblem>)> {
        Self::from_lookup(&|key| env::var(key).ok())
    }

    pub fn from_lookup(vars: Lookup<'_>) -> AppResult<(Self, Vec<ConfigProblem>)> {
        let database_url = required_env(vars, "DATABASE_URL")?;
        let database_max_connections = parse_env(vars, "DATABASE_MAX_CONNECTIONS", 5_u32)?;
        let server_bind = parse_bind_addr(vars)?;
        let resend_webhook_secret = required_env(vars, "RESEND_WEBHOOK_SECRET")?;
        let resend_signature_tolerance_secs =
            parse_env(vars, "RESEND_SIGNATURE_TOLERANCE_SECS", 300_i64)?;
        let router_signing_secret = required_env(vars, "ROUTER_SIGNING_SECRET")?;
        let mut problems = Vec::new();
        let destinations = parse_destinations(vars, &mut problems)?;
        let destination_secrets = destination_secrets(vars, &destinations)?;
        let delivery_worker_count = parse_env(vars, "DELIVERY_WORKERS", 2_usize)?;
        let delivery_claim_limit = parse_env(vars, "DELIVERY_CLAIM_LIMIT", 5_i64)?;
        let delivery_timeout_secs = parse_env(vars, "DELIVERY_TIMEOUT_SECS", 20_u64)?;
        let retry_window_secs = parse_env(vars, "RETRY_WINDOW_SECS", THREE_DAYS_SECS)?;
        let warn_after_attempts = parse_env(vars, "WARN_AFTER_ATTEMPTS", 10_i32)?;
        let stale_delivery_lock_secs = parse_env(vars, "STALE_DELIVERY_LOCK_SECS", 5 * 60_i64)?;
        let worker_drain_timeout_secs = parse_env(vars, "WORKER_DRAIN_TIMEOUT_SECS", 30_u64)?;

        let intel = parse_intel_config(vars, &mut problems);
        let event_retention_days = parse_event_retention(vars, &mut problems);

        let config = Self {
            database_url,
            database_max_connections,
            server_bind,
            resend_webhook_secret,
            resend_signature_tolerance_secs,
            router_signing_secret,
            destinations,
            destination_secrets,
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
        Ok((config, problems))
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

    /// The secret a delivery to `destination_name` is signed with: the destination's own, or
    /// the shared `ROUTER_SIGNING_SECRET` (also for a destination no longer configured).
    pub fn signing_secret_for(&self, destination_name: &str) -> &str {
        self.destination_secrets
            .get(destination_name)
            .unwrap_or(&self.router_signing_secret)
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

fn is_valid_name(name: &str) -> bool {
    !name.trim().is_empty()
        && name.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
}

fn is_http_url(raw: &str) -> bool {
    Url::parse(raw).is_ok_and(|url| matches!(url.scheme(), "http" | "https"))
}

/// Parses `INTEL_CLIENTS_JSON`: `[{"name": "...", "token_sha256": "<64 hex>"}]`. Error messages
/// never quote the value (it holds token digests and names).
pub fn parse_intel_clients(raw: &str) -> Result<Vec<IntelClientConfig>, String> {
    let raw_clients = serde_json::from_str::<Vec<RawIntelClient>>(raw).map_err(|error| {
        format!(
            "is not a JSON list of {{\"name\", \"token_sha256\"}} (line {}, column {})",
            error.line(),
            error.column()
        )
    })?;
    let mut names = HashSet::new();
    let mut clients = Vec::with_capacity(raw_clients.len());

    for (index, client) in raw_clients.into_iter().enumerate() {
        if !is_valid_name(&client.name) {
            return Err(format!(
                "entry {index}: name may only contain ASCII letters, numbers, dots, dashes, and underscores"
            ));
        }

        if !names.insert(client.name.clone()) {
            return Err(format!("entry {index}: duplicate name"));
        }

        let token_sha256 = decode_sha256_hex(&client.token_sha256)
            .ok_or_else(|| format!("entry {index}: token_sha256 must be 64 hex characters"))?;
        clients.push(IntelClientConfig {
            name: client.name,
            token_sha256,
        });
    }

    Ok(clients)
}

/// Surrounding whitespace is trimmed, like the key's.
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

fn problem(problems: &mut Vec<ConfigProblem>, variable: &'static str, text: &str) {
    problems.push(ConfigProblem {
        variable,
        problem: text.to_string(),
    });
}

fn parse_intel_config(vars: Lookup<'_>, problems: &mut Vec<ConfigProblem>) -> Option<IntelConfig> {
    let hash_key = vars("INTEL_HASH_KEY");
    let clients_raw = optional_env(vars, "INTEL_CLIENTS_JSON");
    let alert_raw = optional_env(vars, "ALERT_WEBHOOK_URL");
    let alert_email_raw = ALERT_EMAIL_VARIABLES.map(|variable| optional_env(vars, variable));
    let alert_test_raw = optional_env(vars, "ALERT_EMAIL_TEST");

    let off_without_key = |problems: &mut Vec<ConfigProblem>| {
        if clients_raw.is_some() {
            problem(
                problems,
                "INTEL_CLIENTS_JSON",
                "is set but INTEL_HASH_KEY is not usable; ignored",
            );
        }
        if alert_raw.is_some() {
            problem(
                problems,
                "ALERT_WEBHOOK_URL",
                "is set but INTEL_HASH_KEY is not usable; ignored",
            );
        }
        for (variable, raw) in ALERT_EMAIL_VARIABLES.iter().zip(&alert_email_raw) {
            if raw.is_some() {
                problem(
                    problems,
                    variable,
                    "is set but INTEL_HASH_KEY is not usable; ignored",
                );
            }
        }
        if alert_test_raw.is_some() {
            problem(
                problems,
                "ALERT_EMAIL_TEST",
                "is set but INTEL_HASH_KEY is not usable; ignored",
            );
        }
    };

    // A value piped in on standard input ends in a newline: surrounding whitespace is not part
    // of the key, and the length rule applies after trimming.
    let hash_key = match hash_key.map(|key| key.trim().to_string()) {
        None => {
            off_without_key(problems);
            return None;
        }
        Some(key) if key.is_empty() => {
            problem(
                problems,
                "INTEL_HASH_KEY",
                "is blank; email intelligence is off",
            );
            off_without_key(problems);
            return None;
        }
        Some(key) if key.len() < MIN_INTEL_HASH_KEY_LEN => {
            problem(
                problems,
                "INTEL_HASH_KEY",
                &format!(
                    "is shorter than {MIN_INTEL_HASH_KEY_LEN} characters; email intelligence is off"
                ),
            );
            off_without_key(problems);
            return None;
        }
        Some(key) => key,
    };

    let clients = match clients_raw.as_deref().map(parse_intel_clients) {
        None => Vec::new(),
        Some(Ok(clients)) => clients,
        Some(Err(message)) => {
            problem(
                problems,
                "INTEL_CLIENTS_JSON",
                &format!("{message}; no client can use /v1"),
            );
            Vec::new()
        }
    };

    let alert_webhook_url = match alert_raw {
        Some(url) if is_http_url(&url) => Some(url),
        Some(_) => {
            problem(
                problems,
                "ALERT_WEBHOOK_URL",
                "is not an http or https URL; alerts are only logged",
            );
            None
        }
        None => None,
    };
    let mut alert_email = parse_alert_email(&alert_email_raw, problems);
    let test_marker = match alert_test_raw.as_deref().map(parse_alert_test_marker) {
        None => None,
        Some(Ok(marker)) => Some(marker),
        Some(Err(message)) => {
            problem(
                problems,
                "ALERT_EMAIL_TEST",
                &format!("{message}; no test mail is sent"),
            );
            None
        }
    };
    match (&mut alert_email, test_marker) {
        (Some(email), marker) => email.test_marker = marker,
        // A partial or wrong set already has its own problem.
        (None, Some(_)) if alert_email_raw.iter().all(Option::is_none) => problem(
            problems,
            "ALERT_EMAIL_TEST",
            "is set but ALERT_EMAIL_TO, ALERT_EMAIL_FROM and ALERT_RESEND_API_KEY are not; no test mail is sent",
        ),
        (None, _) => {}
    }

    Some(IntelConfig {
        hash_key: hash_key.into_bytes(),
        clients,
        alert_webhook_url,
        alert_email,
        check_rate_limit_per_minute: positive_or_default(
            vars,
            problems,
            "INTEL_CHECK_RATE_LIMIT_PER_MINUTE",
            600,
        ),
        database_max_connections: positive_or_default(
            vars,
            problems,
            "INTEL_DATABASE_MAX_CONNECTIONS",
            DEFAULT_INTEL_DATABASE_MAX_CONNECTIONS,
        ),
    })
}

/// The alert-email variables, in the order their problems are reported.
const ALERT_EMAIL_VARIABLES: [&str; 3] =
    ["ALERT_EMAIL_TO", "ALERT_EMAIL_FROM", "ALERT_RESEND_API_KEY"];

/// All three alert-email variables or none. A partial set yields one problem naming the first
/// missing variable; each wrong value one problem naming its variable. Either way the feature
/// is off. Messages never quote a value.
fn parse_alert_email(
    raw: &[Option<String>; 3],
    problems: &mut Vec<ConfigProblem>,
) -> Option<AlertEmailConfig> {
    if raw.iter().all(Option::is_none) {
        return None;
    }
    let missing = ALERT_EMAIL_VARIABLES
        .iter()
        .zip(raw)
        .filter(|(_, value)| value.is_none())
        .map(|(variable, _)| *variable)
        .collect::<Vec<_>>();
    if let Some((first, others)) = missing.split_first() {
        let also = if others.is_empty() {
            String::new()
        } else {
            format!(" (nor {})", others.join(", "))
        };
        problem(
            problems,
            first,
            &format!(
                "is not set{also}; ALERT_EMAIL_TO, ALERT_EMAIL_FROM and ALERT_RESEND_API_KEY go together, so alerts are not emailed"
            ),
        );
        return None;
    }

    let [Some(to), Some(from), Some(api_key)] = raw else {
        return None;
    };
    let to = parse_alert_recipients(to);
    let from = parse_alert_sender(from);
    let api_key = parse_resend_api_key(api_key);
    for (variable, result) in ALERT_EMAIL_VARIABLES.iter().zip([
        to.as_ref().err(),
        from.as_ref().err(),
        api_key.as_ref().err(),
    ]) {
        if let Some(message) = result {
            problem(
                problems,
                variable,
                &format!("{message}; alerts are not emailed"),
            );
        }
    }

    Some(AlertEmailConfig {
        to: to.ok()?,
        from: from.ok()?,
        api_key: api_key.ok()?,
        api_url: RESEND_EMAILS_URL.to_string(),
        test_marker: None,
    })
}

/// `ALERT_EMAIL_TEST`: trimmed; ASCII letters, digits, `-` and `.`, 1 to 40 characters.
pub fn parse_alert_test_marker(raw: &str) -> Result<String, String> {
    let marker = raw.trim();
    let valid = (1..=MAX_ALERT_TEST_MARKER_LEN).contains(&marker.len())
        && marker
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.');
    if valid {
        Ok(marker.to_string())
    } else {
        Err(format!(
            "may hold only letters, digits, - and ., at most {MAX_ALERT_TEST_MARKER_LEN} characters"
        ))
    }
}

/// `ALERT_EMAIL_TO`: plain addresses separated by commas (empty entries are skipped).
pub fn parse_alert_recipients(raw: &str) -> Result<Vec<String>, String> {
    let addresses = raw
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    if addresses.is_empty() {
        return Err("holds no address".to_string());
    }
    if addresses.len() > MAX_ALERT_EMAIL_RECIPIENTS {
        return Err(format!(
            "lists more than {MAX_ALERT_EMAIL_RECIPIENTS} addresses (Resend's limit)"
        ));
    }
    if let Some(index) = addresses
        .iter()
        .position(|address| !is_plain_address(address))
    {
        return Err(format!(
            "entry {index} is not a plain address such as name@example.com (no display name)"
        ));
    }
    Ok(addresses)
}

/// `ALERT_EMAIL_FROM`: `sender@domain` or `Name <sender@domain>`. Returned trimmed, with one
/// space between the name and the address.
pub fn parse_alert_sender(raw: &str) -> Result<String, String> {
    const SHAPE: &str = "is not sender@your-domain or Name <sender@your-domain>";
    let value = raw.trim();
    let Some(inner) = value.strip_suffix('>') else {
        return if is_plain_address(value) {
            Ok(value.to_string())
        } else {
            Err(SHAPE.to_string())
        };
    };
    let Some((name, address)) = inner.rsplit_once('<') else {
        return Err(SHAPE.to_string());
    };
    let name = name.trim();
    if name.is_empty() || !is_plain_address(address) {
        return Err(SHAPE.to_string());
    }
    if name.chars().count() > 100
        || name
            .chars()
            .any(|character| character.is_control() || "\"<>,;\\@".contains(character))
    {
        return Err(
            "has a display name longer than 100 characters or with a quote, angle bracket, comma, semicolon, backslash, @ or control character".to_string(),
        );
    }
    Ok(format!("{name} <{address}>"))
}

/// `ALERT_RESEND_API_KEY`: trimmed; Resend's keys start with `re_`.
pub fn parse_resend_api_key(raw: &str) -> Result<String, String> {
    let key = raw.trim();
    if !key.starts_with("re_") || key.len() < 10 || key.len() > 200 {
        return Err("does not look like a Resend API key (re_ followed by the key)".to_string());
    }
    if !key.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err("has a character a Resend API key does not have".to_string());
    }
    Ok(key.to_string())
}

/// `local@domain` with an ASCII local part free of spaces, quotes, brackets and separators,
/// and a domain of at least two DNS labels (an internationalised domain in its `xn--` form).
fn is_plain_address(address: &str) -> bool {
    let Some((local, domain)) = address.rsplit_once('@') else {
        return false;
    };
    let local_ok = (1..=64).contains(&local.len())
        && local
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !b"@<>()[]\\,;:\"".contains(&byte));
    let labels = domain.split('.').collect::<Vec<_>>();
    let domain_ok = domain.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        });
    local_ok && domain_ok
}

fn positive_or_default(
    vars: Lookup<'_>,
    problems: &mut Vec<ConfigProblem>,
    variable: &'static str,
    default: u32,
) -> u32 {
    match optional_env(vars, variable).map(|value| value.trim().parse::<u32>()) {
        None => default,
        Some(Ok(value)) if value > 0 => value,
        Some(_) => {
            problem(
                problems,
                variable,
                &format!("is not a whole number greater than zero; using {default}"),
            );
            default
        }
    }
}

fn parse_event_retention(vars: Lookup<'_>, problems: &mut Vec<ConfigProblem>) -> Option<u32> {
    match optional_env(vars, "EVENT_RETENTION_DAYS").map(|value| value.trim().parse::<u32>()) {
        None => None,
        Some(Ok(days)) if days > 0 => Some(days),
        Some(_) => {
            problem(
                problems,
                "EVENT_RETENTION_DAYS",
                "is not a whole number of days greater than zero; event retention is off",
            );
            None
        }
    }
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

fn required_env(vars: Lookup<'_>, key: &str) -> AppResult<String> {
    vars(key).ok_or_else(|| AppError::config(format!("missing required env var {key}")))
}

fn optional_env(vars: Lookup<'_>, key: &str) -> Option<String> {
    vars(key).filter(|value| !value.trim().is_empty())
}

fn parse_env<T>(vars: Lookup<'_>, key: &str, default: T) -> AppResult<T>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    match optional_env(vars, key) {
        Some(value) => value
            .parse::<T>()
            .map_err(|error| AppError::config(format!("invalid {key}: {error}"))),
        None => Ok(default),
    }
}

fn parse_bind_addr(vars: Lookup<'_>) -> AppResult<SocketAddr> {
    if let Some(bind) = optional_env(vars, "SERVER_BIND") {
        return bind
            .parse::<SocketAddr>()
            .map_err(|error| AppError::config(format!("invalid SERVER_BIND: {error}")));
    }

    let port = optional_env(vars, "PORT").unwrap_or_else(|| "3000".to_string());
    format!("0.0.0.0:{port}")
        .parse::<SocketAddr>()
        .map_err(|error| AppError::config(format!("invalid PORT: {error}")))
}

fn is_signing_secret_name(name: &str) -> bool {
    name.len() <= MAX_SIGNING_SECRET_NAME_LEN
        && name.len() > SIGNING_SECRET_SUFFIX.len()
        && name.ends_with(SIGNING_SECRET_SUFFIX)
        && name
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_uppercase())
        && name.chars().all(|character| {
            character.is_ascii_uppercase() || character.is_ascii_digit() || character == '_'
        })
}

/// Reads the secret of every destination that names one. A wrong name, or a variable that is
/// missing, blank, shorter than 32 characters or padded with whitespace, stops startup like a
/// wrong `ROUTER_SIGNING_SECRET`. Messages name the destination, and the variable only when
/// its name follows the rule (a name that does not could be a pasted secret); never the value
/// or its length.
fn destination_secrets(
    vars: Lookup<'_>,
    destinations: &[DestinationConfig],
) -> AppResult<DestinationSecrets> {
    let mut secrets = DestinationSecrets::default();
    for destination in destinations {
        let Some(variable) = &destination.signing_secret_env else {
            continue;
        };
        if !is_signing_secret_name(variable) {
            return Err(AppError::config(format!(
                "destination `{}`: signing_secret_env must be an uppercase variable name ending in {SIGNING_SECRET_SUFFIX}, such as COMPACT{SIGNING_SECRET_SUFFIX} (the value given is not shown)",
                destination.name
            )));
        }
        if variable == "ROUTER_SIGNING_SECRET" {
            return Err(AppError::config(format!(
                "destination `{}`: signing_secret_env names ROUTER_SIGNING_SECRET, the shared secret; leave signing_secret_env out for that",
                destination.name
            )));
        }
        let Some(secret) = optional_env(vars, variable) else {
            return Err(AppError::config(format!(
                "destination `{}`: its signing secret variable {variable} is not set",
                destination.name
            )));
        };
        if secret.trim() != secret {
            return Err(AppError::config(format!(
                "destination `{}`: its signing secret {variable} has whitespace around it; remove it (the receiver's copy would differ)",
                destination.name
            )));
        }
        if secret.len() < MIN_SIGNING_SECRET_LEN {
            return Err(AppError::config(format!(
                "destination `{}`: its signing secret {variable} should be at least {MIN_SIGNING_SECRET_LEN} characters",
                destination.name
            )));
        }
        secrets.insert(&destination.name, secret);
    }
    Ok(secrets)
}

/// One problem for every key a destination has that the router does not know. Not fatal: a
/// rollback from a later build with more fields must still start. A key is shown only if it
/// looks like a field name.
fn unknown_destination_keys(variable: &'static str, raw: &str, problems: &mut Vec<ConfigProblem>) {
    let Ok(entries) = serde_json::from_str::<Vec<serde_json::Value>>(raw) else {
        return;
    };
    for (index, entry) in entries.iter().enumerate() {
        let Some(fields) = entry.as_object() else {
            continue;
        };
        let destination = fields
            .get("name")
            .and_then(serde_json::Value::as_str)
            .filter(|name| is_valid_name(name))
            .map_or_else(
                || format!("entry {index}"),
                |name| format!("destination `{name}`"),
            );
        for key in fields.keys() {
            if DESTINATION_KEYS.contains(&key.as_str()) {
                continue;
            }
            let looks_like_a_field = key.len() <= 64
                && !key.is_empty()
                && key
                    .chars()
                    .all(|character| character.is_ascii_lowercase() || character == '_');
            let shown = if looks_like_a_field {
                format!("`{key}`")
            } else {
                "(not shown: it does not look like a field name)".to_string()
            };
            problems.push(ConfigProblem {
                variable,
                problem: format!(
                    "{destination} has an unknown key {shown}; it is ignored (a misspelt signing_secret_env leaves the destination on the shared secret)"
                ),
            });
        }
    }
}

fn parse_destinations(
    vars: Lookup<'_>,
    problems: &mut Vec<ConfigProblem>,
) -> AppResult<Vec<DestinationConfig>> {
    let (variable, raw) = match optional_env(vars, "DESTINATIONS_JSON") {
        Some(raw) => ("DESTINATIONS_JSON", raw),
        None => (
            "ROUTES_JSON",
            optional_env(vars, "ROUTES_JSON")
                .ok_or_else(|| AppError::config("missing DESTINATIONS_JSON"))?,
        ),
    };

    let destinations = serde_json::from_str::<Vec<DestinationConfig>>(&raw)
        .map_err(|error| AppError::config(format!("invalid DESTINATIONS_JSON: {error}")))?;
    unknown_destination_keys(variable, &raw, problems);
    Ok(destinations)
}

#[cfg(test)]
mod tests {
    use super::{
        DestinationConfig, parse_alert_recipients, parse_alert_sender, parse_alert_test_marker,
        parse_intel_clients, parse_resend_api_key,
    };

    #[test]
    fn parses_alert_email_values() {
        assert_eq!(
            parse_alert_recipients(" ops@stable.se,  oncall@sub.compact.se ,").unwrap(),
            ["ops@stable.se", "oncall@sub.compact.se"]
        );
        assert_eq!(
            parse_alert_recipients("first.last+tag@xn--bcher-kva.example").unwrap(),
            ["first.last+tag@xn--bcher-kva.example"]
        );
        for wrong in [
            "",
            " , ",
            "ops",
            "ops@localhost",
            "Ops <ops@stable.se>",
            "ops@stable.se oncall@stable.se",
            "ops@stable..se",
            "ops@-stable.se",
            "ops@bücher.example",
            "\"ops\"@stable.se",
        ] {
            assert!(parse_alert_recipients(wrong).is_err(), "{wrong}");
        }
        let fifty = vec!["ops@stable.se"; 50].join(",");
        assert_eq!(parse_alert_recipients(&fifty).unwrap().len(), 50);
        assert!(parse_alert_recipients(&format!("{fifty},ops@stable.se")).is_err());

        assert_eq!(
            parse_alert_sender(" alerts@stable.se ").unwrap(),
            "alerts@stable.se"
        );
        assert_eq!(
            parse_alert_sender("  Stable Alerts   <alerts@stable.se>").unwrap(),
            "Stable Alerts <alerts@stable.se>"
        );
        for wrong in [
            "<alerts@stable.se>",
            "Stable <alerts@stable.se",
            "Stable alerts@stable.se>",
            "Stable, Inc <alerts@stable.se>",
            "\"Stable\" <alerts@stable.se>",
            "Stable <x> <alerts@stable.se>",
            "Stable\r\nBcc: x <alerts@stable.se>",
            "ops@stable.se <alerts@stable.se>",
        ] {
            assert!(parse_alert_sender(wrong).is_err(), "{wrong:?}");
        }

        assert_eq!(
            parse_resend_api_key(" re_123456789abc\n").unwrap(),
            "re_123456789abc"
        );
        assert_eq!(
            parse_alert_test_marker(" 2026-12-03\n").unwrap(),
            "2026-12-03"
        );
        assert_eq!(parse_alert_test_marker("v1.setup-B").unwrap(), "v1.setup-B");
        assert!(parse_alert_test_marker(&"a".repeat(40)).is_ok());
        for wrong in ["", "a".repeat(41).as_str(), "2026 12 03", "x_y", "é", "a/b"] {
            assert!(parse_alert_test_marker(wrong).is_err(), "{wrong}");
        }

        for wrong in [
            "re_",
            "re_short",
            "whsec_0123456789abcdef",
            "re_0123 456789",
        ] {
            assert!(parse_resend_api_key(wrong).is_err(), "{wrong}");
        }
    }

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
            signing_secret_env: None,
        };

        assert!(destination.validate().is_err());
    }
}
