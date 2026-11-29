//! Round 5, item 3: a destination may name its own signing secret. Configuration only; the
//! deliveries themselves are in `routing_unchanged.rs`. All secrets are made up here.

use resend_router::config::Config;
use std::collections::HashMap;

const SHARED: &str = "made-up-router-signing-secret-0123456789";
const OWN: &str = "made-up-own-destination-secret-abcdefghij";

fn vars(destinations: &str, extra: &[(&str, &str)]) -> HashMap<String, String> {
    let mut vars = HashMap::from([
        (
            "DATABASE_URL".to_string(),
            "postgres://made-up:made-up@127.0.0.1:1/none".to_string(),
        ),
        (
            "RESEND_WEBHOOK_SECRET".to_string(),
            "whsec_bWFkZS11cC1rZXk=".to_string(),
        ),
        ("ROUTER_SIGNING_SECRET".to_string(), SHARED.to_string()),
        ("DESTINATIONS_JSON".to_string(), destinations.to_string()),
    ]);
    for (key, value) in extra {
        vars.insert(key.to_string(), value.to_string());
    }
    vars
}

fn load(destinations: &str, extra: &[(&str, &str)]) -> Result<Config, String> {
    let vars = vars(destinations, extra);
    Config::from_lookup(&|key| vars.get(key).cloned())
        .map(|(config, _)| config)
        .map_err(|error| error.to_string())
}

const TWO: &str = r#"[
    {"name": "playpark", "url": "https://playpark.example/hook", "from_domains": ["playpark.example"]},
    {"name": "compact", "url": "https://compact.example/hook", "from_domains": ["compact.example"],
     "signing_secret_env": "COMPACT_SIGNING_SECRET"}
]"#;

#[test]
fn a_destination_without_its_own_secret_is_signed_with_the_shared_one() {
    let config = load(TWO, &[("COMPACT_SIGNING_SECRET", OWN)]).unwrap();

    assert_eq!(config.signing_secret_for("playpark"), SHARED);
    assert_eq!(config.signing_secret_for("compact"), OWN);
    // A destination no longer configured (a job queued before it was removed): shared.
    assert_eq!(config.signing_secret_for("removed"), SHARED);
    assert_eq!(config.destination_secrets.destinations(), ["compact"]);

    // `null` is the same as absent.
    let config = load(
        r#"[{"name": "playpark", "url": "https://playpark.example/hook",
             "from_domains": ["playpark.example"], "signing_secret_env": null}]"#,
        &[],
    )
    .unwrap();
    assert_eq!(config.signing_secret_for("playpark"), SHARED);
    assert!(config.destination_secrets.destinations().is_empty());
}

/// Destinations, extra variables, and what the error must say.
type Case = (
    &'static str,
    Vec<(&'static str, &'static str)>,
    &'static str,
);

#[test]
fn a_missing_short_or_misnamed_secret_stops_startup_without_saying_the_value() {
    let short = "made-up-short";
    let cases: [Case; 4] = [
        (TWO, vec![], "COMPACT_SIGNING_SECRET is not set"),
        (
            TWO,
            vec![("COMPACT_SIGNING_SECRET", "   ")],
            "COMPACT_SIGNING_SECRET is not set",
        ),
        (
            TWO,
            vec![("COMPACT_SIGNING_SECRET", short)],
            "COMPACT_SIGNING_SECRET should be at least 32 characters",
        ),
        (
            r#"[{"name": "compact", "url": "https://compact.example/hook",
                 "from_domains": ["compact.example"], "signing_secret_env": "COMPACT SECRET"}]"#,
            vec![("COMPACT SECRET", OWN)],
            "must be the name of an environment variable",
        ),
    ];

    for (destinations, extra, expected) in cases {
        let error = load(destinations, &extra).unwrap_err();
        assert!(error.contains("destination `compact`"), "{error}");
        assert!(error.contains(expected), "{error}");
        for (_, value) in &extra {
            if !value.trim().is_empty() {
                assert!(!error.contains(value), "the value leaked: {error}");
            }
        }
        assert!(
            !error.contains(&short.len().to_string()),
            "the length leaked: {error}"
        );
    }

    // Blank names and the router's own secrets are refused.
    for variable in [
        "",
        "1STARTS_WITH_A_DIGIT",
        "DATABASE_URL",
        "RESEND_WEBHOOK_SECRET",
        "INTEL_HASH_KEY",
    ] {
        let destinations = format!(
            r#"[{{"name": "compact", "url": "https://compact.example/hook",
                 "from_domains": ["compact.example"], "signing_secret_env": "{variable}"}}]"#
        );
        let error = load(&destinations, &[("INTEL_HASH_KEY", OWN)]).unwrap_err();
        assert!(
            error.contains("destination `compact`"),
            "{variable}: {error}"
        );
    }
}

#[test]
fn debug_output_never_shows_a_destination_secret() {
    let config = load(TWO, &[("COMPACT_SIGNING_SECRET", OWN)]).unwrap();
    let debug = format!("{config:?}");

    assert!(!debug.contains(OWN), "{debug}");
    assert!(!debug.contains(SHARED), "{debug}");
    assert!(
        debug.contains(r#"destination_secrets: {"compact": "<redacted>"}"#),
        "{debug}"
    );
    // The variable's name is configuration, not a secret.
    assert!(debug.contains("COMPACT_SIGNING_SECRET"), "{debug}");
}
