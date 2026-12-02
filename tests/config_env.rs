//! Round 3, S8 and S11: configuration built from real environment variables. A wrong optional
//! variable never stops startup; it yields one problem naming the variable, never its value,
//! and the feature it controls is off (or at its default). One test in its own binary, so
//! changing the process environment cannot race other tests.

use resend_router::config::{Config, ConfigProblem};

const REQUIRED: [(&str, &str); 4] = [
    (
        "DATABASE_URL",
        "postgres://made-up:made-up@127.0.0.1:1/none",
    ),
    ("RESEND_WEBHOOK_SECRET", "whsec_bWFkZS11cC1rZXk="),
    (
        "ROUTER_SIGNING_SECRET",
        "made-up-router-signing-secret-0123456789",
    ),
    (
        "DESTINATIONS_JSON",
        r#"[{"name":"main","url":"https://made-up.example/hook","from_domains":["made-up.example"]}]"#,
    ),
];
const OPTIONAL: [&str; 11] = [
    "INTEL_HASH_KEY",
    "INTEL_CLIENTS_JSON",
    "ALERT_WEBHOOK_URL",
    "ALERT_EMAIL_TO",
    "ALERT_EMAIL_FROM",
    "ALERT_RESEND_API_KEY",
    "ALERT_EMAIL_TEST",
    "INTEL_CHECK_RATE_LIMIT_PER_MINUTE",
    "INTEL_DATABASE_MAX_CONNECTIONS",
    "EVENT_RETENTION_DAYS",
    "ROUTES_JSON",
];
const KEY: &str = "made-up-intel-hash-key-0123456789abcdef";
const EMAIL_TO: &str = "made-up-ops@made-up.example, made-up-oncall@made-up.example";
const EMAIL_FROM: &str = "  Made-up Router   <made-up-alerts@made-up.example> ";
const RESEND_KEY: &str = "re_made_up_0123456789abcdef";
const CLIENTS: &str = r#"[{"name":"made-up-client","token_sha256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}]"#;

fn load(extra: &[(&str, &str)]) -> (Config, Vec<ConfigProblem>) {
    // SAFETY: this binary has a single test, so nothing else reads the environment meanwhile.
    unsafe {
        for key in OPTIONAL {
            std::env::remove_var(key);
        }
        for (key, value) in REQUIRED.iter().chain(extra) {
            std::env::set_var(key, value);
        }
    }
    Config::from_env().expect("optional variables never stop startup")
}

/// Extra variables, the variable the problem must name, and what must happen.
type Case = (Vec<(&'static str, &'static str)>, &'static str, Expect);

#[derive(Debug)]
enum Expect {
    IntelOff,
    IntelOnWithoutClients,
    IntelOnWithoutAlerts,
    IntelOnWithoutAlertEmail,
    AlertEmailWithoutTest,
    RetentionOff,
    RateLimitDefault,
    PoolDefault,
}

#[test]
fn optional_variables_never_stop_startup() {
    // Nothing set: nothing new.
    let (config, problems) = load(&[]);
    assert!(problems.is_empty(), "{problems:?}");
    assert!(config.intel.is_none());
    assert!(config.event_retention_days.is_none());

    // Everything set right.
    let (config, problems) = load(&[
        ("INTEL_HASH_KEY", KEY),
        ("INTEL_CLIENTS_JSON", CLIENTS),
        ("ALERT_WEBHOOK_URL", "https://made-up.example/alerts"),
        ("ALERT_EMAIL_TO", EMAIL_TO),
        ("ALERT_EMAIL_FROM", EMAIL_FROM),
        ("ALERT_RESEND_API_KEY", RESEND_KEY),
        ("ALERT_EMAIL_TEST", " 2026-12-03 "),
        ("EVENT_RETENTION_DAYS", "30"),
    ]);
    assert!(problems.is_empty(), "{problems:?}");
    let intel = config.intel.as_ref().unwrap();
    assert_eq!(intel.clients.len(), 1);
    assert!(intel.alert_webhook_url.is_some());
    let email = intel.alert_email.as_ref().unwrap();
    assert_eq!(
        email.to,
        [
            "made-up-ops@made-up.example",
            "made-up-oncall@made-up.example"
        ]
    );
    assert_eq!(
        email.from,
        "Made-up Router <made-up-alerts@made-up.example>"
    );
    assert_eq!(email.api_key, RESEND_KEY);
    assert_eq!(email.api_url, "https://api.resend.com/emails");
    assert_eq!(email.test_marker.as_deref(), Some("2026-12-03"));
    assert_eq!(config.event_retention_days, Some(30));
    let debug = format!("{config:?}");
    for secret in [
        KEY,
        RESEND_KEY,
        "made-up-ops",
        "made-up-oncall",
        "made-up-alerts",
        "Made-up Router",
        "made-up.example/alerts",
        "made-up-router-signing-secret",
        "bWFkZS11cC1rZXk",
        "made-up:made-up",
    ] {
        assert!(!debug.contains(secret), "Debug prints {secret}");
    }

    let cases: Vec<Case> = vec![
        (
            vec![("INTEL_HASH_KEY", "short-made-up-key")],
            "INTEL_HASH_KEY",
            Expect::IntelOff,
        ),
        (
            vec![("INTEL_HASH_KEY", "   ")],
            "INTEL_HASH_KEY",
            Expect::IntelOff,
        ),
        (
            vec![
                ("INTEL_HASH_KEY", KEY),
                ("INTEL_CLIENTS_JSON", "[{made-up-broken"),
            ],
            "INTEL_CLIENTS_JSON",
            Expect::IntelOnWithoutClients,
        ),
        (
            vec![
                ("INTEL_HASH_KEY", KEY),
                (
                    "INTEL_CLIENTS_JSON",
                    r#"[{"name":"made-up-client","token_sha256":"made-up-not-hex"}]"#,
                ),
            ],
            "INTEL_CLIENTS_JSON",
            Expect::IntelOnWithoutClients,
        ),
        (
            vec![("INTEL_CLIENTS_JSON", CLIENTS)],
            "INTEL_CLIENTS_JSON",
            Expect::IntelOff,
        ),
        (
            vec![("ALERT_WEBHOOK_URL", "https://made-up.example/alerts")],
            "ALERT_WEBHOOK_URL",
            Expect::IntelOff,
        ),
        (
            vec![
                ("INTEL_HASH_KEY", KEY),
                ("ALERT_WEBHOOK_URL", "ftp://made-up.example/alerts"),
            ],
            "ALERT_WEBHOOK_URL",
            Expect::IntelOnWithoutAlerts,
        ),
        (
            vec![
                ("INTEL_HASH_KEY", KEY),
                ("ALERT_WEBHOOK_URL", "made-up nonsense"),
            ],
            "ALERT_WEBHOOK_URL",
            Expect::IntelOnWithoutAlerts,
        ),
        // Alerts by email: all three or none, each value checked, the key required.
        (
            vec![("INTEL_HASH_KEY", KEY), ("ALERT_EMAIL_TO", EMAIL_TO)],
            "ALERT_EMAIL_FROM",
            Expect::IntelOnWithoutAlertEmail,
        ),
        (
            vec![
                ("INTEL_HASH_KEY", KEY),
                ("ALERT_EMAIL_TO", EMAIL_TO),
                ("ALERT_EMAIL_FROM", EMAIL_FROM),
            ],
            "ALERT_RESEND_API_KEY",
            Expect::IntelOnWithoutAlertEmail,
        ),
        (
            vec![
                ("INTEL_HASH_KEY", KEY),
                ("ALERT_RESEND_API_KEY", RESEND_KEY),
            ],
            "ALERT_EMAIL_TO",
            Expect::IntelOnWithoutAlertEmail,
        ),
        (
            vec![
                ("INTEL_HASH_KEY", KEY),
                ("ALERT_EMAIL_TO", "made-up nonsense"),
                ("ALERT_EMAIL_FROM", EMAIL_FROM),
                ("ALERT_RESEND_API_KEY", RESEND_KEY),
            ],
            "ALERT_EMAIL_TO",
            Expect::IntelOnWithoutAlertEmail,
        ),
        (
            vec![
                ("INTEL_HASH_KEY", KEY),
                (
                    "ALERT_EMAIL_TO",
                    "Made-up Ops <made-up-ops@made-up.example>",
                ),
                ("ALERT_EMAIL_FROM", EMAIL_FROM),
                ("ALERT_RESEND_API_KEY", RESEND_KEY),
            ],
            "ALERT_EMAIL_TO",
            Expect::IntelOnWithoutAlertEmail,
        ),
        (
            vec![
                ("INTEL_HASH_KEY", KEY),
                ("ALERT_EMAIL_TO", EMAIL_TO),
                ("ALERT_EMAIL_FROM", "made-up-alerts.example"),
                ("ALERT_RESEND_API_KEY", RESEND_KEY),
            ],
            "ALERT_EMAIL_FROM",
            Expect::IntelOnWithoutAlertEmail,
        ),
        (
            vec![
                ("INTEL_HASH_KEY", KEY),
                ("ALERT_EMAIL_TO", EMAIL_TO),
                ("ALERT_EMAIL_FROM", "<made-up-alerts@made-up.example>"),
                ("ALERT_RESEND_API_KEY", RESEND_KEY),
            ],
            "ALERT_EMAIL_FROM",
            Expect::IntelOnWithoutAlertEmail,
        ),
        (
            vec![
                ("INTEL_HASH_KEY", KEY),
                ("ALERT_EMAIL_TO", EMAIL_TO),
                ("ALERT_EMAIL_FROM", EMAIL_FROM),
                // The webhook secret pasted by mistake.
                ("ALERT_RESEND_API_KEY", "whsec_bWFkZS11cC1rZXk="),
            ],
            "ALERT_RESEND_API_KEY",
            Expect::IntelOnWithoutAlertEmail,
        ),
        (
            vec![("ALERT_RESEND_API_KEY", RESEND_KEY)],
            "ALERT_RESEND_API_KEY",
            Expect::IntelOff,
        ),
        // The test-mail marker: checked, and useless without the three.
        (
            vec![
                ("INTEL_HASH_KEY", KEY),
                ("ALERT_EMAIL_TO", EMAIL_TO),
                ("ALERT_EMAIL_FROM", EMAIL_FROM),
                ("ALERT_RESEND_API_KEY", RESEND_KEY),
                ("ALERT_EMAIL_TEST", "made up/2026"),
            ],
            "ALERT_EMAIL_TEST",
            Expect::AlertEmailWithoutTest,
        ),
        (
            vec![("INTEL_HASH_KEY", KEY), ("ALERT_EMAIL_TEST", "2026-12-03")],
            "ALERT_EMAIL_TEST",
            Expect::IntelOnWithoutAlertEmail,
        ),
        (
            vec![("ALERT_EMAIL_TEST", "2026-12-03")],
            "ALERT_EMAIL_TEST",
            Expect::IntelOff,
        ),
        (
            vec![("EVENT_RETENTION_DAYS", "thirty-made-up")],
            "EVENT_RETENTION_DAYS",
            Expect::RetentionOff,
        ),
        (
            vec![("EVENT_RETENTION_DAYS", "0")],
            "EVENT_RETENTION_DAYS",
            Expect::RetentionOff,
        ),
        (
            vec![
                ("INTEL_HASH_KEY", KEY),
                ("INTEL_CHECK_RATE_LIMIT_PER_MINUTE", "made-up-lots"),
            ],
            "INTEL_CHECK_RATE_LIMIT_PER_MINUTE",
            Expect::RateLimitDefault,
        ),
        (
            vec![
                ("INTEL_HASH_KEY", KEY),
                ("INTEL_DATABASE_MAX_CONNECTIONS", "0"),
            ],
            "INTEL_DATABASE_MAX_CONNECTIONS",
            Expect::PoolDefault,
        ),
    ];

    for (extra, variable, expect) in cases {
        let (config, problems) = load(&extra);
        assert_eq!(problems.len(), 1, "{variable}: {problems:?}");
        assert_eq!(problems[0].variable, variable);
        for (_, value) in &extra {
            if value.trim().len() > 3 {
                assert!(
                    !problems[0].problem.contains(value.trim()),
                    "{variable}: the problem quotes the value"
                );
            }
        }
        assert!(
            !problems[0].problem.contains("made-up"),
            "{variable}: {}",
            problems[0].problem
        );

        match expect {
            Expect::IntelOff => assert!(config.intel.is_none(), "{variable}"),
            Expect::IntelOnWithoutClients => {
                assert!(config.intel.as_ref().unwrap().clients.is_empty())
            }
            Expect::IntelOnWithoutAlerts => {
                assert!(config.intel.as_ref().unwrap().alert_webhook_url.is_none())
            }
            Expect::IntelOnWithoutAlertEmail => {
                assert!(config.intel.as_ref().unwrap().alert_email.is_none())
            }
            Expect::AlertEmailWithoutTest => {
                let email = config.intel.as_ref().unwrap().alert_email.as_ref().unwrap();
                assert!(email.test_marker.is_none())
            }
            Expect::RetentionOff => assert!(config.event_retention_days.is_none()),
            Expect::RateLimitDefault => assert_eq!(
                config.intel.as_ref().unwrap().check_rate_limit_per_minute,
                600
            ),
            Expect::PoolDefault => {
                assert_eq!(config.intel.as_ref().unwrap().database_max_connections, 6)
            }
        }
    }

    // N8: surrounding whitespace (a value piped in ends in a newline) is trimmed from the key
    // and the token digests before use, and the length rule applies after trimming.
    let padded_key = format!("  {KEY}\n");
    let padded_clients = CLIENTS.replace(
        "\"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\"",
        "\" 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\\n\"",
    );
    assert_ne!(padded_clients, CLIENTS);
    let (config, problems) = load(&[
        ("INTEL_HASH_KEY", &padded_key),
        ("INTEL_CLIENTS_JSON", &padded_clients),
    ]);
    assert!(problems.is_empty(), "{problems:?}");
    let intel = config.intel.as_ref().unwrap();
    assert_eq!(intel.hash_key, KEY.as_bytes(), "the key is trimmed");
    assert_eq!(intel.clients.len(), 1, "the digest is trimmed");
    assert_eq!(intel.clients[0].token_sha256[0], 0x9f);

    // 31 characters padded with whitespace to more than 32 is still too short.
    let short_padded = format!("   {}  \n", &KEY[..31]);
    assert!(short_padded.len() >= 32);
    let (config, problems) = load(&[("INTEL_HASH_KEY", &short_padded)]);
    assert!(config.intel.is_none());
    assert_eq!(problems.len(), 1);
    assert_eq!(problems[0].variable, "INTEL_HASH_KEY");
    assert!(problems[0].problem.contains("shorter than 32"));

    // The variables the router needed before still stop startup.
    // SAFETY: as above.
    unsafe { std::env::remove_var("DATABASE_URL") };
    assert!(Config::from_env().is_err());
}
