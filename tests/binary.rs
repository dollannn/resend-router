//! The built binary itself: the default start, operator subcommands, and what each does with
//! a wrong key or a busy port. Made-up secrets only.

mod common;

use common::TestDb;
use sha2::{Digest, Sha256};
use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

const OTHER_KEY: &str = "made-up-other-intel-hash-key-0123456789";

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// The service's variables, against `db`'s schema (or a database nobody listens on).
struct Env {
    database_url: String,
    bind: String,
    hash_key: Option<String>,
}

impl Env {
    fn for_db(db: &TestDb) -> Self {
        let base = std::env::var("TEST_DATABASE_URL").unwrap();
        let separator = if base.contains('?') { '&' } else { '?' };
        Self {
            database_url: format!("{base}{separator}options[search_path]={}", db.schema),
            bind: format!("127.0.0.1:{}", free_port()),
            hash_key: Some(std::str::from_utf8(common::HASH_KEY).unwrap().to_string()),
        }
    }

    fn unreachable() -> Self {
        Self {
            database_url: format!("postgres://made-up:made-up@127.0.0.1:{}/none", free_port()),
            bind: format!("127.0.0.1:{}", free_port()),
            hash_key: Some(std::str::from_utf8(common::HASH_KEY).unwrap().to_string()),
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_resend-router"));
        command
            .args(args)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("RUST_LOG", "info")
            .env("NO_COLOR", "1")
            .env("DATABASE_URL", &self.database_url)
            .env("SERVER_BIND", &self.bind)
            .env("RESEND_WEBHOOK_SECRET", common::resend_secret())
            .env("ROUTER_SIGNING_SECRET", common::ROUTER_SECRET)
            .env(
                "DESTINATIONS_JSON",
                r#"[{"name":"routed","url":"http://127.0.0.1:9/unused","from_domains":["routed.example"]}]"#,
            )
            .env(
                "INTEL_CLIENTS_JSON",
                format!(
                    r#"[{{"name":"{}","token_sha256":"{}"}}]"#,
                    common::CLIENT_NAME,
                    resend_router::intel::address::to_hex(&Sha256::digest(
                        common::CLIENT_TOKEN.as_bytes()
                    ))
                ),
            );
        if let Some(key) = &self.hash_key {
            command.env("INTEL_HASH_KEY", key);
        }
        command
    }

    /// Runs a subcommand to its end. Returns the exit code and stdout + stderr.
    fn run(&self, args: &[&str], stdin: &str) -> (Option<i32>, String) {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).to_string()
                + &String::from_utf8_lossy(&output.stderr),
        )
    }
}

/// A started router and the lines it has logged so far.
struct Server {
    child: Child,
    lines: mpsc::Receiver<String>,
    seen: Vec<String>,
}

impl Server {
    fn start(env: &Env) -> Self {
        let mut child = env
            .command(&[])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (sender, lines) = mpsc::channel();
        for stream in [
            Box::new(child.stdout.take().unwrap()) as Box<dyn std::io::Read + Send>,
            Box::new(child.stderr.take().unwrap()),
        ] {
            let sender = sender.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(stream).lines().map_while(Result::ok) {
                    let _ = sender.send(line);
                }
            });
        }
        Self {
            child,
            lines,
            seen: Vec::new(),
        }
    }

    /// Waits for a logged line containing `text`, up to `limit`.
    fn wait_for(&mut self, text: &str, limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        if self.seen.iter().any(|line| line.contains(text)) {
            return true;
        }
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    let found = line.contains(text);
                    self.seen.push(line);
                    if found {
                        return true;
                    }
                }
                Err(_) => return false,
            }
        }
        false
    }

    fn log(&self) -> String {
        self.seen.join("\n")
    }

    fn stop(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn get(url: &str) -> u16 {
    reqwest::Client::new()
        .get(url)
        .send()
        .await
        .map(|response| response.status().as_u16())
        .unwrap_or(0)
}

#[tokio::test]
async fn a_start_with_a_different_hash_key_turns_intelligence_off_and_still_serves() {
    let db = TestDb::new().await.with_intel_schema().await;
    resend_router::intel::keycheck::verify_or_record(&db.pool, common::HASH_KEY)
        .await
        .unwrap();
    let mut env = Env::for_db(&db);
    env.hash_key = Some(OTHER_KEY.to_string());

    let mut server = Server::start(&env);
    assert!(
        server.wait_for("resend-router listening", Duration::from_secs(30)),
        "{}",
        server.log()
    );
    assert!(
        server
            .log()
            .contains("INTEL_HASH_KEY is not the key the stored intelligence data was made with"),
        "{}",
        server.log()
    );
    assert_eq!(
        server
            .log()
            .matches("INTEL_HASH_KEY is not the key")
            .count(),
        1,
        "one error line"
    );
    assert!(!server.log().contains(OTHER_KEY));
    assert_eq!(get(&format!("http://{}/healthz", env.bind)).await, 204);
    // Intelligence is off: its routes are not mounted.
    assert_eq!(
        get(&format!("http://{}/v1/health/sending", env.bind)).await,
        404
    );
    server.stop();

    // With the right key it is on.
    let env = Env::for_db(&db);
    let mut server = Server::start(&env);
    assert!(server.wait_for("resend-router listening", Duration::from_secs(30)));
    assert!(!server.log().contains("INTEL_HASH_KEY is not the key"));
    assert!(
        server.log().contains("email intelligence enabled"),
        "{}",
        server.log()
    );
    server.stop();

    db.cleanup().await;
}

#[tokio::test]
async fn an_operator_command_with_a_different_hash_key_refuses_and_changes_nothing() {
    let db = TestDb::new().await.with_intel_schema().await;
    let mut env = Env::for_db(&db);

    // No check value stored yet: an operator command does not record one.
    let (code, output) = env.run(
        &["forget-address", "--reason", "asked"],
        "someone@customer.example\n",
    );
    assert_eq!(code, Some(1), "{output}");
    assert!(
        output.contains("no check value of INTEL_HASH_KEY is stored yet"),
        "{output}"
    );
    assert_eq!(db.count("SELECT count(*) FROM intel_key_check").await, 0);

    resend_router::intel::keycheck::verify_or_record(&db.pool, common::HASH_KEY)
        .await
        .unwrap();
    env.hash_key = Some(OTHER_KEY.to_string());
    for (args, stdin) in [
        (
            &["forget-address", "--reason", "asked"][..],
            "someone@customer.example\n",
        ),
        (
            &[
                "forget-bounces",
                "--from",
                "2026-11-28T10:00:00Z",
                "--to",
                "2026-11-28T14:00:00Z",
                "--reason",
                "outage",
            ],
            "",
        ),
    ] {
        let (code, output) = env.run(args, stdin);
        assert_eq!(code, Some(1), "{output}");
        assert!(
            output.contains("INTEL_HASH_KEY in this session is not the key"),
            "{output}"
        );
        assert!(!output.contains(OTHER_KEY));
        assert!(!output.contains("someone@"));
    }
    assert_eq!(db.count("SELECT count(*) FROM intel_audit").await, 0);

    db.cleanup().await;
}

#[tokio::test]
async fn an_unknown_subcommand_exits_2_without_touching_a_database_or_listening() {
    let env = Env::unreachable();
    let started = Instant::now();
    let (code, output) = env.run(&["forget-everything", "someone@customer.example"], "");
    assert_eq!(code, Some(2), "{output}");
    assert!(output.contains("unknown subcommand") || output.contains("unexpected argument"));
    assert!(!output.contains("someone@"), "{output}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "no connection attempt"
    );
    assert!(
        std::net::TcpStream::connect(&env.bind).is_err(),
        "nothing listens on the service's address"
    );
}

#[tokio::test]
async fn a_start_with_no_arguments_serves_healthz() {
    let db = TestDb::new().await;
    let mut env = Env::for_db(&db);
    env.hash_key = None;
    let mut server = Server::start(&env);
    assert!(
        server.wait_for("resend-router listening", Duration::from_secs(30)),
        "{}",
        server.log()
    );
    assert_eq!(get(&format!("http://{}/healthz", env.bind)).await, 204);
    assert_eq!(get(&format!("http://{}/readyz", env.bind)).await, 204);
    server.stop();
    db.cleanup().await;
}

/// Round 6, S3: a second router started where one already runs stops at the port, before any
/// worker can claim a queued delivery.
#[tokio::test]
async fn a_second_router_on_a_taken_port_claims_nothing() {
    let db = TestDb::new().await;
    // A queued delivery, due now.
    sqlx::raw_sql(
        r#"
        INSERT INTO webhook_events (id, source_svix_id, source_svix_timestamp, received_at,
                                    raw_body, headers, matched_destination_count)
        VALUES ('00000000-0000-0000-0000-000000000001', 'msg_queued', '1800000000', now(),
                '{}', '{}', 1);
        INSERT INTO delivery_jobs (id, event_id, destination_name, destination_url, status,
                                   next_attempt_at, deadline_at)
        VALUES ('00000000-0000-0000-0000-000000000002', '00000000-0000-0000-0000-000000000001',
                'routed', 'http://127.0.0.1:9/unused', 'queued', now(), now() + interval '1 hour');
        "#,
    )
    .execute(&db.pool)
    .await
    .unwrap();
    // The running router holds the port.
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut env = Env::for_db(&db);
    env.bind = held.local_addr().unwrap().to_string();

    let started = Instant::now();
    let (code, output) = env.run(&[], "");
    assert_ne!(code, Some(0), "{output}");
    assert!(
        output.to_lowercase().contains("address already in use")
            || output.to_lowercase().contains("addrinuse"),
        "{output}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    let status = sqlx::query_scalar::<_, String>("SELECT status FROM delivery_jobs")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(status, "queued", "nothing was claimed");
    assert_eq!(
        db.count("SELECT count(*) FROM delivery_jobs WHERE locked_by IS NOT NULL")
            .await,
        0
    );
    drop(held);
    db.cleanup().await;
}

/// The address on standard input: exactly one line, at most 1 KiB, never repeated.
#[tokio::test]
async fn standard_input_must_hold_exactly_one_short_address() {
    let env = Env::unreachable();
    let long = format!("{}@customer.example\n", "x".repeat(1100));
    for (stdin, expected) in [
        (
            "first@customer.example\nsecond@customer.example\n",
            "exactly one address",
        ),
        (long.as_str(), "too long"),
        ("", "empty"),
        ("\n  \n", "empty"),
        ("not an address\n", "does not hold a valid address"),
    ] {
        let (code, output) = env.run(&["forget-address", "--reason", "asked"], stdin);
        assert_eq!(code, Some(2), "{output}");
        assert!(output.contains(expected), "{expected}: {output}");
        assert!(!output.contains("@customer.example"), "{output}");
        assert!(!output.contains("not an address"), "{output}");
    }
}

/// Round 7, item 6: an operator command compares the key before anything else: with another
/// key, or none stored, it changes nothing at all, the schema included.
#[tokio::test]
async fn an_operator_command_changes_no_schema_without_the_right_key() {
    let forget_bounces = [
        "forget-bounces",
        "--from",
        "2026-11-28T10:00:00Z",
        "--to",
        "2026-11-28T14:00:00Z",
        "--reason",
        "outage",
    ];
    let intel_tables = |db: &TestDb| {
        let pool = db.pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT table_name::text FROM information_schema.tables WHERE table_schema = current_schema() AND table_name LIKE 'intel%' ORDER BY 1",
            )
            .fetch_all(&pool)
            .await
            .unwrap()
        }
    };

    // No intelligence tables at all: none stored, and none created.
    let db = TestDb::new().await;
    let env = Env::for_db(&db);
    let (code, output) = env.run(&forget_bounces, "");
    assert_eq!(code, Some(1), "{output}");
    assert!(
        output.contains("no check value of INTEL_HASH_KEY is stored yet"),
        "{output}"
    );
    assert!(
        intel_tables(&db).await.is_empty(),
        "{:?}",
        intel_tables(&db).await
    );
    db.cleanup().await;

    // A database whose last step is not recorded yet, with another key: the step is not
    // applied (nor recorded), and nothing else changes.
    let db = TestDb::new().await.with_intel_schema().await;
    resend_router::intel::keycheck::verify_or_record(&db.pool, common::HASH_KEY)
        .await
        .unwrap();
    sqlx::query("DELETE FROM intel_schema_version WHERE version = 3")
        .execute(&db.pool)
        .await
        .unwrap();
    let mut env = Env::for_db(&db);
    env.hash_key = Some(OTHER_KEY.to_string());
    let (code, output) = env.run(&forget_bounces, "");
    assert_eq!(code, Some(1), "{output}");
    assert!(output.contains("not the key"), "{output}");
    assert_eq!(
        db.count("SELECT max(version)::bigint FROM intel_schema_version")
            .await,
        2,
        "no step applied"
    );
    assert_eq!(db.count("SELECT count(*) FROM intel_audit").await, 0);
    db.cleanup().await;
}
