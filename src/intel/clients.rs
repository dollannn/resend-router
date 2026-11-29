//! Bearer-token clients of `/v1/*`. Only SHA-256 digests of tokens are configured; tokens are
//! compared as digests in constant time. A small fixed-window rate limit applies per client.

use crate::config::IntelClientConfig;
use axum::http::{HeaderMap, header};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Mutex, time::Instant};
use subtle::{Choice, ConstantTimeEq};

const RATE_WINDOW_SECS: u64 = 60;

pub struct ClientRegistry {
    clients: Vec<IntelClientConfig>,
    limit_per_minute: u32,
    windows: Mutex<HashMap<String, Window>>,
}

#[derive(Debug, Clone, Copy)]
struct Window {
    started: Instant,
    count: u32,
}

impl ClientRegistry {
    pub fn new(clients: Vec<IntelClientConfig>, limit_per_minute: u32) -> Self {
        Self {
            clients,
            limit_per_minute,
            windows: Mutex::new(HashMap::new()),
        }
    }

    /// The client name for a valid `Authorization: Bearer <token>` header.
    pub fn authenticate(&self, headers: &HeaderMap) -> Option<&str> {
        let token = bearer_token(headers)?;
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();

        let mut found: Option<&str> = None;
        for client in &self.clients {
            let matches: Choice = client.token_sha256.as_slice().ct_eq(digest.as_slice());
            if bool::from(matches) && found.is_none() {
                found = Some(client.name.as_str());
            }
        }
        found
    }

    /// True when the client may make another request in the current minute.
    pub fn allow(&self, client: &str) -> bool {
        self.allow_at(client, Instant::now())
    }

    fn allow_at(&self, client: &str, now: Instant) -> bool {
        let mut windows = match self.windows.lock() {
            Ok(windows) => windows,
            Err(poisoned) => poisoned.into_inner(),
        };
        let window = windows.entry(client.to_string()).or_insert(Window {
            started: now,
            count: 0,
        });

        if now.duration_since(window.started).as_secs() >= RATE_WINDOW_SECS {
            *window = Window {
                started: now,
                count: 0,
            };
        }

        if window.count >= self.limit_per_minute {
            return false;
        }
        window.count += 1;
        true
    }
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = value.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

#[cfg(test)]
mod tests {
    use super::ClientRegistry;
    use crate::config::IntelClientConfig;
    use axum::http::{HeaderMap, HeaderValue, header};
    use sha2::{Digest, Sha256};
    use std::time::{Duration, Instant};

    fn registry(limit: u32) -> ClientRegistry {
        ClientRegistry::new(
            vec![
                IntelClientConfig {
                    name: "stable".to_string(),
                    token_sha256: Sha256::digest(b"made-up-token-one").into(),
                },
                IntelClientConfig {
                    name: "compact".to_string(),
                    token_sha256: Sha256::digest(b"made-up-token-two").into(),
                },
            ],
            limit,
        )
    }

    fn headers(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        headers
    }

    #[test]
    fn authenticates_by_token_digest() {
        let registry = registry(10);

        assert_eq!(
            registry.authenticate(&headers("Bearer made-up-token-one")),
            Some("stable")
        );
        assert_eq!(
            registry.authenticate(&headers("bearer made-up-token-two")),
            Some("compact")
        );
        assert_eq!(registry.authenticate(&headers("Bearer wrong")), None);
        assert_eq!(
            registry.authenticate(&headers("Basic made-up-token-one")),
            None
        );
        assert_eq!(registry.authenticate(&headers("Bearer ")), None);
        assert_eq!(registry.authenticate(&HeaderMap::new()), None);
    }

    #[test]
    fn limits_requests_per_client_and_minute() {
        let registry = registry(2);
        let start = Instant::now();

        assert!(registry.allow_at("stable", start));
        assert!(registry.allow_at("stable", start));
        assert!(!registry.allow_at("stable", start));
        assert!(registry.allow_at("compact", start));
        assert!(registry.allow_at("stable", start + Duration::from_secs(61)));
    }
}
