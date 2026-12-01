//! Operator subcommands of the same binary. They run inside the service, with its variables
//! (for example through `railway ssh`); without a subcommand the binary starts the router as
//! before.
//!
//! ```text
//! resend-router forget-address --reason <text>          the address is read from standard input
//! resend-router forget-bounces --from <RFC 3339> --to <RFC 3339> --reason <text> [--dry-run]
//!                              [--allow-long-range]
//! ```
//!
//! The address is never taken from the command line, so it lands in no shell history or
//! process list; nothing printed or logged holds it or its digest.

use crate::{
    config::Config,
    intel::{
        address::{AddressHasher, NormalizedAddress, parse_address},
        forget::{self, ForgetCounts, Reason},
        keycheck::{self, KeyCheck},
        schema,
    },
};
use sqlx::postgres::PgPoolOptions;
use std::{
    io::{BufRead, IsTerminal, Read, Write},
    ops::Range,
    time::Duration,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

/// Exit codes.
pub const EXIT_OK: i32 = 0;
pub const EXIT_FAILED: i32 = 1;
pub const EXIT_USAGE: i32 = 2;

/// `forget-bounces` refuses a longer range unless `--allow-long-range` is given.
pub const MAX_RANGE: time::Duration = time::Duration::days(7);

/// Standard input longer than this is refused (an address is at most 254 bytes).
const MAX_STDIN_BYTES: u64 = 1024;

pub const USAGE: &str = "\
usage:
  resend-router                      start the router
  resend-router forget-address --reason <text>
      forget one address, read from standard input (never from the command line)
  resend-router forget-bounces --from <RFC 3339> --to <RFC 3339> --reason <text> [--dry-run]
                               [--allow-long-range]
      forget the hard bounces and suppressions that happened in [from, to); a range over
      7 days needs --allow-long-range
The reason is kept in the audit row; it must not contain an address or a digest.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    ForgetAddress {
        reason: Reason,
    },
    ForgetBounces {
        range: Range<OffsetDateTime>,
        reason: Reason,
        dry_run: bool,
    },
    Help,
}

/// Parses the arguments after the program name. Error messages never quote an argument: a
/// mistyped command could hold an address.
pub fn parse(args: &[String]) -> Result<Command, String> {
    let Some((command, rest)) = args.split_first() else {
        return Err("no subcommand".to_string());
    };
    let mut reason = None;
    let mut from = None;
    let mut to = None;
    let mut dry_run = false;
    let mut allow_long_range = false;

    let mut rest = rest.iter();
    while let Some(argument) = rest.next() {
        let (name, inline) = match argument.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value.to_string())),
            _ => (argument.as_str(), None),
        };
        // A value is never another option: `--reason --dry-run` must not become a real run
        // with the reason "--dry-run".
        let mut value = |name: &str| match inline.clone().or_else(|| rest.next().cloned()) {
            Some(value) if value.starts_with("--") => {
                Err(format!("{name} needs a value, not another option"))
            }
            Some(value) => Ok(value),
            None => Err(format!("{name} needs a value")),
        };
        match name {
            "--reason" => reason = Some(value("--reason")?),
            "--from" => from = Some(value("--from")?),
            "--to" => to = Some(value("--to")?),
            "--dry-run" if inline.is_none() => dry_run = true,
            "--allow-long-range" if inline.is_none() => allow_long_range = true,
            _ if name.starts_with("--") => {
                return Err("unknown option".to_string());
            }
            _ => {
                return Err(
                    "unexpected argument (an address is read from standard input, never from the command line)"
                        .to_string(),
                );
            }
        }
    }

    let reason = || {
        reason
            .as_deref()
            .ok_or_else(|| "--reason is required".to_string())
            .and_then(Reason::parse)
    };
    match command.as_str() {
        "help" | "--help" | "-h" => Ok(Command::Help),
        "forget-address" => {
            if from.is_some() || to.is_some() || dry_run || allow_long_range {
                return Err("forget-address takes only --reason".to_string());
            }
            Ok(Command::ForgetAddress { reason: reason()? })
        }
        "forget-bounces" => {
            let time = |value: Option<String>, name: &str| {
                let value = value.ok_or_else(|| format!("{name} is required"))?;
                OffsetDateTime::parse(&value, &Rfc3339)
                    .map_err(|_| format!("{name} is not an RFC 3339 time (2026-11-28T10:00:00Z)"))
            };
            let range = time(from, "--from")?..time(to, "--to")?;
            if range.start >= range.end {
                return Err("--from must be before --to".to_string());
            }
            // There is no undo: a typo in the year must not forget a year.
            if range.end - range.start > MAX_RANGE && !allow_long_range {
                return Err(format!(
                    "the range is longer than {} days; check --from and --to, and add --allow-long-range if it is meant",
                    MAX_RANGE.whole_days()
                ));
            }
            Ok(Command::ForgetBounces {
                range,
                reason: reason()?,
                dry_run,
            })
        }
        _ => Err("unknown subcommand".to_string()),
    }
}

/// Reads one address from standard input: a single line typed at a terminal, or the whole
/// (short) input otherwise, which must hold exactly one non-empty line.
fn read_address() -> Result<NormalizedAddress, String> {
    let stdin = std::io::stdin();
    let mut input = String::new();
    if stdin.is_terminal() {
        eprint!(
            "Type the address to forget and press Enter. Your terminal shows what you type; the router does not print or log it: "
        );
        let _ = std::io::stderr().flush();
        stdin
            .lock()
            .take(MAX_STDIN_BYTES + 1)
            .read_line(&mut input)
            .map_err(|_| "could not read standard input".to_string())?;
    } else {
        stdin
            .lock()
            .take(MAX_STDIN_BYTES + 1)
            .read_to_string(&mut input)
            .map_err(|_| "could not read standard input".to_string())?;
    }
    if input.len() as u64 > MAX_STDIN_BYTES {
        return Err("standard input is too long for one address".to_string());
    }
    let mut lines = input.lines().map(str::trim).filter(|line| !line.is_empty());
    match (lines.next(), lines.next()) {
        (Some(line), None) => parse_address(line)
            .ok_or_else(|| "standard input does not hold a valid address".to_string()),
        (None, _) => Err("standard input is empty; give the address there".to_string()),
        (Some(_), Some(_)) => Err("standard input must hold exactly one address".to_string()),
    }
}

/// Runs a subcommand and returns the process exit code.
pub async fn run(args: &[String]) -> i32 {
    let command = match parse(args) {
        Ok(Command::Help) => {
            println!("{USAGE}");
            return EXIT_OK;
        }
        Ok(command) => command,
        Err(message) => {
            eprintln!("resend-router: {message}\n\n{USAGE}");
            return EXIT_USAGE;
        }
    };
    // Read the address before anything else, so a mistake there costs no connection.
    let address = match &command {
        Command::ForgetAddress { .. } => match read_address() {
            Ok(address) => Some(address),
            Err(message) => {
                eprintln!("resend-router: {message}");
                return EXIT_USAGE;
            }
        },
        _ => None,
    };

    match execute(command, address).await {
        Ok(summary) => {
            println!("{summary}");
            EXIT_OK
        }
        Err(message) => {
            eprintln!("resend-router: {message}");
            EXIT_FAILED
        }
    }
}

async fn execute(command: Command, address: Option<NormalizedAddress>) -> Result<String, String> {
    let (config, _) = Config::from_env().map_err(|error| error.to_string())?;
    let Some(intel) = &config.intel else {
        return Err(
            "email intelligence is not configured (INTEL_HASH_KEY): there is nothing to forget"
                .to_string(),
        );
    };
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&config.database_url)
        .await
        .map_err(|error| format!("cannot connect to the database: {error}"))?;
    // The key first, reading only: with another key every digest would miss and the forget
    // would "hold nothing", and with another key, or none stored, nothing at all may change,
    // the schema included.
    match keycheck::compare(&pool, &intel.hash_key)
        .await
        .map_err(|error| format!("cannot read the hash key's check value: {error}"))?
    {
        KeyCheck::Matches => {}
        KeyCheck::Mismatch => {
            pool.close().await;
            return Err(
                "INTEL_HASH_KEY in this session is not the key the stored data was made with (its check value differs); nothing was changed"
                    .to_string(),
            );
        }
        KeyCheck::Missing | KeyCheck::Recorded => {
            pool.close().await;
            return Err(
                "no check value of INTEL_HASH_KEY is stored yet: start the service with intelligence on once first; nothing was changed"
                    .to_string(),
            );
        }
    }
    schema::apply_within(&pool, schema::SchemaLimits::default())
        .await
        .map_err(|error| format!("cannot prepare the intelligence schema: {error}"))?;
    let now = OffsetDateTime::now_utc();

    let result = match command {
        Command::ForgetAddress { reason } => {
            let address = address.ok_or("no address")?;
            let hasher = AddressHasher::new(&intel.hash_key);
            let counts = forget::forget_address(&pool, &hasher, &address, &reason, now)
                .await
                .map_err(|error| error.to_string())?;
            log("forget-address", &reason, None, false, &counts);
            Ok(summary_of_address(&counts))
        }
        Command::ForgetBounces {
            range,
            reason,
            dry_run,
        } => {
            let counts = forget::forget_bounces(&pool, range.clone(), &reason, dry_run, now)
                .await
                .map_err(|error| error.to_string())?;
            log("forget-bounces", &reason, Some(&range), dry_run, &counts);
            Ok(summary_of_bounces(&counts, dry_run))
        }
        Command::Help => Ok(USAGE.to_string()),
    };
    pool.close().await;
    result
}

fn log(
    action: &str,
    reason: &Reason,
    range: Option<&Range<OffsetDateTime>>,
    dry_run: bool,
    counts: &ForgetCounts,
) {
    let format = |at: OffsetDateTime| at.format(&Rfc3339).unwrap_or_default();
    tracing::warn!(
        action,
        reason = reason.as_str(),
        from = range.map(|range| format(range.start)),
        to = range.map(|range| format(range.end)),
        dry_run,
        facts = counts.facts,
        addresses = counts.addresses,
        addresses_cleared = counts.addresses_cleared,
        domains = counts.domains,
        domains_changed = counts.domains_changed,
        "operator forgot learned email intelligence"
    );
}

fn summary_of_address(counts: &ForgetCounts) -> String {
    if counts.addresses == 0 && counts.facts == 0 {
        return "The router held nothing about this address. Audit row written.".to_string();
    }
    format!(
        "Forgot the address: {} address row deleted ({} refused before), {} facts unlinked, {} domain recomputed ({} changed). Audit row written.",
        counts.addresses,
        if counts.addresses_cleared > 0 {
            "it was"
        } else {
            "it was not"
        },
        counts.facts,
        counts.domains,
        counts.domains_changed
    )
}

fn summary_of_bounces(counts: &ForgetCounts, dry_run: bool) -> String {
    let lead = if dry_run {
        "Dry run, nothing changed. Would forget"
    } else {
        "Forgot"
    };
    let tail = if dry_run {
        "No audit row."
    } else {
        "Audit row written."
    };
    format!(
        "{lead}: {} facts, {} addresses corrected ({} no longer refused), {} domains recomputed ({} change state). {tail}",
        counts.facts,
        counts.addresses,
        counts.addresses_cleared,
        counts.domains,
        counts.domains_changed
    )
}

#[cfg(test)]
mod tests {
    use super::{Command, parse};
    use time::macros::datetime;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|argument| argument.to_string()).collect()
    }

    #[test]
    fn parses_the_subcommands() {
        assert!(matches!(
            parse(&args(&[
                "forget-address",
                "--reason",
                "asked by the person"
            ])),
            Ok(Command::ForgetAddress { .. })
        ));
        match parse(&args(&[
            "forget-bounces",
            "--from=2026-11-28T10:00:00Z",
            "--to",
            "2026-11-28T14:00:00+00:00",
            "--reason",
            "provider outage",
            "--dry-run",
        ])) {
            Ok(Command::ForgetBounces { range, dry_run, .. }) => {
                assert_eq!(
                    range,
                    datetime!(2026-11-28 10:00 UTC)..datetime!(2026-11-28 14:00 UTC)
                );
                assert!(dry_run);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(parse(&args(&["--help"])), Ok(Command::Help));
    }

    #[test]
    fn an_option_is_never_taken_as_a_value() {
        // Round 6, M2: this used to run for real with the reason "--dry-run".
        for list in [
            &[
                "forget-bounces",
                "--from",
                "2026-11-28T10:00:00Z",
                "--to",
                "2026-11-28T14:00:00Z",
                "--reason",
                "--dry-run",
            ][..],
            &["forget-address", "--reason", "--dry-run"],
            &["forget-address", "--reason=--dry-run"],
            &[
                "forget-bounces",
                "--from",
                "--to",
                "2026-11-28T14:00:00Z",
                "--reason",
                "x",
            ],
        ] {
            let error = parse(&args(list)).unwrap_err();
            assert!(error.contains("not another option"), "{list:?}: {error}");
        }

        // Round 7: the closing quote placed late puts the option inside the reason.
        for reason in [
            "ticket 123 --dry-run",
            "--dry-run ticket 123",
            "outage--allow-long-range",
            "ticket 123 --x",
        ] {
            for list in [
                vec!["forget-address", "--reason", reason],
                vec![
                    "forget-bounces",
                    "--from",
                    "2026-11-28T10:00:00Z",
                    "--to",
                    "2026-11-28T14:00:00Z",
                    "--reason",
                    reason,
                ],
            ] {
                let error = parse(&args(&list)).unwrap_err();
                assert!(
                    error.contains("must not contain an option")
                        || error.contains("not another option"),
                    "{reason}: {error}"
                );
                assert!(
                    !error.contains("ticket"),
                    "the reason was repeated: {error}"
                );
                assert!(
                    !error.contains("outage"),
                    "the reason was repeated: {error}"
                );
            }
        }
        // A dash, a double dash before a digit or a space, is fine.
        for reason in ["ticket 123 - outage", "range 10--14 UTC", "a -- b"] {
            assert!(
                matches!(
                    parse(&args(&["forget-address", "--reason", reason])),
                    Ok(Command::ForgetAddress { .. })
                ),
                "{reason}"
            );
        }
    }

    #[test]
    fn refuses_an_address_on_the_command_line_without_repeating_it() {
        for list in [
            &["forget-address", "someone@example.com", "--reason", "x"][..],
            &["forget-address", "--reason", "x", "someone@example.com"],
            &[
                "forget-address",
                "--address=someone@example.com",
                "--reason",
                "x",
            ],
            &["forget-address", "--reason", "someone@example.com"],
        ] {
            let error = parse(&args(list)).unwrap_err();
            assert!(!error.contains("someone"), "{error}");
        }
    }

    #[test]
    fn refuses_bad_ranges_and_reasons() {
        let bounces = |from: &str, to: &str, reason: &str| {
            parse(&args(&[
                "forget-bounces",
                "--from",
                from,
                "--to",
                to,
                "--reason",
                reason,
            ]))
        };
        assert!(bounces("2026-11-28T14:00:00Z", "2026-11-28T10:00:00Z", "x").is_err());
        assert!(bounces("2026-11-28T10:00:00Z", "2026-11-28T10:00:00Z", "x").is_err());
        assert!(bounces("yesterday", "2026-11-28T10:00:00Z", "x").is_err());
        assert!(bounces("2026-11-28T10:00:00Z", "2026-11-28T14:00:00Z", "   ").is_err());
        let digest = "ab".repeat(16);
        assert!(bounces("2026-11-28T10:00:00Z", "2026-11-28T14:00:00Z", &digest).is_err());
        assert!(
            bounces(
                "2026-11-28T10:00:00Z",
                "2026-11-28T14:00:00Z",
                &"x".repeat(501)
            )
            .is_err()
        );
        // Over 7 days only when meant.
        let long = |extra: &[&str]| {
            let mut list = vec![
                "forget-bounces",
                "--from",
                "2025-11-28T10:00:00Z",
                "--to",
                "2026-11-28T14:00:00Z",
                "--reason",
                "outage",
            ];
            list.extend_from_slice(extra);
            parse(&args(&list))
        };
        assert!(long(&[]).unwrap_err().contains("--allow-long-range"));
        assert!(matches!(
            long(&["--allow-long-range"]),
            Ok(Command::ForgetBounces { .. })
        ));
        assert!(bounces("2026-11-21T10:00:00Z", "2026-11-28T10:00:00Z", "x").is_ok());
        assert!(bounces("2026-11-21T10:00:00Z", "2026-11-28T10:00:01Z", "x").is_err());
        assert!(parse(&args(&["forget-everything"])).is_err());
        assert!(
            parse(&args(&["forget-address"])).is_err(),
            "reason required"
        );
    }
}
