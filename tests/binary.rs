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
    /// More variables for this start.
    extra: Vec<(&'static str, String)>,
}

impl Env {
    fn for_db(db: &TestDb) -> Self {
        let base = std::env::var("TEST_DATABASE_URL").unwrap();
        let separator = if base.contains('?') { '&' } else { '?' };
        Self {
            database_url: format!("{base}{separator}options[search_path]={}", db.schema),
            bind: format!("127.0.0.1:{}", free_port()),
            hash_key: Some(std::str::from_utf8(common::HASH_KEY).unwrap().to_string()),
            extra: Vec::new(),
        }
    }

    fn unreachable() -> Self {
        Self {
            database_url: format!("postgres://made-up:made-up@127.0.0.1:{}/none", free_port()),
            bind: format!("127.0.0.1:{}", free_port()),
            hash_key: Some(std::str::from_utf8(common::HASH_KEY).unwrap().to_string()),
            extra: Vec::new(),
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
        command.envs(self.extra.iter().map(|(key, value)| (key, value)));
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

    /// Sends SIGTERM, as a deploy does; the router then shuts down gracefully.
    fn terminate(&self) {
        let status = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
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

/// Alerts by email: a half-configured set (no API key) logs one `error` naming the missing
/// variable, never a value; the router starts and serves, with intelligence on and alert mail
/// off (`alert_email=false` on the start-up line).
#[tokio::test]
async fn a_half_configured_alert_email_is_logged_and_the_router_still_serves() {
    let db = TestDb::new().await;
    let mut env = Env::for_db(&db);
    env.extra = vec![
        (
            "ALERT_EMAIL_TO",
            "made-up-operator@made-up.example".to_string(),
        ),
        (
            "ALERT_EMAIL_FROM",
            "Made-up <made-up-sender@made-up.example>".to_string(),
        ),
    ];
    let mut server = Server::start(&env);
    assert!(
        server.wait_for("resend-router listening", Duration::from_secs(30)),
        "{}",
        server.log()
    );
    assert!(
        server.wait_for("email intelligence enabled", Duration::from_secs(10)),
        "{}",
        server.log()
    );
    assert_eq!(get(&format!("http://{}/healthz", env.bind)).await, 204);

    let log = server.log();
    let started = log
        .lines()
        .find(|line| line.contains("email intelligence enabled"))
        .unwrap();
    assert!(started.contains("alert_email=false"), "{started}");
    let problems = log
        .lines()
        .filter(|line| line.contains("configuration problem ignored"))
        .collect::<Vec<_>>();
    assert_eq!(problems.len(), 1, "{log}");
    assert!(problems[0].contains("ERROR"), "{}", problems[0]);
    assert!(
        problems[0].contains("variable=\"ALERT_RESEND_API_KEY\""),
        "{}",
        problems[0]
    );
    for value in ["made-up-operator", "made-up-sender", "Made-up <"] {
        assert!(!log.contains(value), "the log shows {value}");
    }
    server.stop();
    db.cleanup().await;
}

/// Alerts by email, all three set (no ALERT_EMAIL_TEST, so nothing contacts Resend): the
/// start-up line says `alert_email=true`, there is no configuration problem, the router serves,
/// and neither the key nor an address is logged.
#[tokio::test]
async fn a_start_with_alert_email_configured_says_so_and_serves() {
    let db = TestDb::new().await;
    let mut env = Env::for_db(&db);
    env.extra = vec![
        (
            "ALERT_EMAIL_TO",
            "made-up-operator@made-up.example, made-up-oncall@made-up.example".to_string(),
        ),
        (
            "ALERT_EMAIL_FROM",
            "Made-up <made-up-sender@made-up.example>".to_string(),
        ),
        (
            "ALERT_RESEND_API_KEY",
            "re_made_up_binary_key_0123456789".to_string(),
        ),
    ];
    let mut server = Server::start(&env);
    assert!(
        server.wait_for("resend-router listening", Duration::from_secs(30)),
        "{}",
        server.log()
    );
    assert!(
        server.wait_for("email intelligence enabled", Duration::from_secs(10)),
        "{}",
        server.log()
    );
    assert_eq!(get(&format!("http://{}/healthz", env.bind)).await, 204);
    assert!(
        server.wait_for("maintenance task started", Duration::from_secs(10)),
        "{}",
        server.log()
    );

    let log = server.log();
    let started = log
        .lines()
        .find(|line| line.contains("email intelligence enabled"))
        .unwrap();
    assert!(started.contains("alert_email=true"), "{started}");
    assert!(!log.contains("configuration problem ignored"), "{log}");
    for value in [
        "made-up-operator",
        "made-up-oncall",
        "made-up-sender",
        "re_made_up_binary_key",
    ] {
        assert!(!log.contains(value), "the log shows {value}");
    }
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
    // The running router holds the port. The second start has a hash key and the database no
    // `intel_*` table: had it touched the database before the port (the old order), it would
    // have created them; claiming a job is a race it could lose, the schema is not.
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut env = Env::for_db(&db);
    assert!(env.hash_key.is_some());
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
    assert_eq!(
        db.count(
            "SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name LIKE 'intel%'"
        )
        .await,
        0,
        "the second start never reached the database"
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
    sqlx::query("DELETE FROM intel_schema_version WHERE version = 4")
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
        3,
        "no step applied"
    );
    assert_eq!(db.count("SELECT count(*) FROM intel_audit").await, 0);
    db.cleanup().await;
}

/// A TCP proxy to the test Postgres that drops the intelligence pool's connections (their
/// startup message carries its `statement_timeout`) while `blocked` is set; the routing pool's
/// connections always pass. The router must connect with `sslmode=disable`, so the startup
/// message is the first thing it sends.
async fn spawn_intel_blocking_proxy(
    target: (String, u16),
    blocked: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let (blocked, target) = (std::sync::Arc::clone(&blocked), target.clone());
            tokio::spawn(async move {
                let mut length = [0_u8; 4];
                if client.read_exact(&mut length).await.is_err() {
                    return;
                }
                let length = u32::from_be_bytes(length) as usize;
                if !(8..=16_384).contains(&length) {
                    return;
                }
                let mut rest = vec![0_u8; length - 4];
                if client.read_exact(&mut rest).await.is_err() {
                    return;
                }
                let intel = rest
                    .windows(b"statement_timeout".len())
                    .any(|window| window == b"statement_timeout");
                if intel && blocked.load(std::sync::atomic::Ordering::SeqCst) {
                    return; // dropped: the connection is refused
                }
                let Ok(mut server) =
                    tokio::net::TcpStream::connect((target.0.as_str(), target.1)).await
                else {
                    return;
                };
                if server
                    .write_all(&(length as u32).to_be_bytes())
                    .await
                    .is_err()
                    || server.write_all(&rest).await.is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
        }
    });
    port
}

/// Posts a signed, unmatched `email.delivered` webhook; returns the status.
async fn post_unmatched_webhook(bind: &str, svix_id: &str) -> u16 {
    let body = common::event_body(
        "email.delivered",
        "Other <hello@other.example>",
        "someone@customer.example",
        None,
    );
    let timestamp = time::OffsetDateTime::now_utc().unix_timestamp().to_string();
    reqwest::Client::new()
        .post(format!("http://{bind}/webhooks/resend"))
        .header("content-type", "application/json")
        .header("svix-id", svix_id)
        .header("svix-timestamp", &timestamp)
        .header(
            "svix-signature",
            common::svix_signature(svix_id, &timestamp, &body),
        )
        .body(body)
        .send()
        .await
        .map(|response| response.status().as_u16())
        .unwrap_or(0)
}

/// An environment whose database refuses the intelligence pool's connections while `blocked`
/// is true (routing's own connections pass).
async fn env_with_blocked_intel(
    db: &TestDb,
) -> (Env, std::sync::Arc<std::sync::atomic::AtomicBool>) {
    let base = url::Url::parse(&std::env::var("TEST_DATABASE_URL").unwrap()).unwrap();
    let target = (
        base.host_str().unwrap().to_string(),
        base.port().unwrap_or(5432),
    );
    let blocked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let proxy_port = spawn_intel_blocking_proxy(target, std::sync::Arc::clone(&blocked)).await;
    let mut proxied = base.clone();
    proxied.set_host(Some("127.0.0.1")).unwrap();
    proxied.set_port(Some(proxy_port)).unwrap();
    proxied
        .query_pairs_mut()
        .append_pair("sslmode", "disable")
        .append_pair("options[search_path]", &db.schema);
    let mut env = Env::for_db(db);
    env.database_url = proxied.to_string();
    (env, blocked)
}

async fn get_with_token(url: &str) -> u16 {
    reqwest::Client::new()
        .get(url)
        .bearer_auth(common::CLIENT_TOKEN)
        .send()
        .await
        .map(|response| response.status().as_u16())
        .unwrap_or(0)
}

/// Round 7, item 4: the database refuses the intelligence pool's first connections, then
/// accepts. Routing serves throughout; intelligence comes on by itself and records. Round 8:
/// the webhooks routed before it came on are counted, said once in the log. (Several
/// threads: `Server::wait_for` blocks its thread while the proxy must keep serving.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn intelligence_comes_on_when_its_database_comes_back() {
    let db = TestDb::new().await;
    let (env, blocked) = env_with_blocked_intel(&db).await;

    let mut server = Server::start(&env);
    assert!(
        server.wait_for("resend-router listening", Duration::from_secs(30)),
        "{}",
        server.log()
    );
    assert!(
        server
            .log()
            .contains("email intelligence could not start; routing is unaffected, retrying"),
        "{}",
        server.log()
    );
    let healthz = format!("http://{}/healthz", env.bind);
    let sending = format!("http://{}/v1/health/sending", env.bind);
    assert_eq!(get(&healthz).await, 204);
    assert_eq!(get_with_token(&sending).await, 404, "not on yet");
    // It keeps trying.
    assert!(
        server.wait_for(
            "email intelligence still could not start",
            Duration::from_secs(10)
        ),
        "{}",
        server.log()
    );

    // Routed while intelligence is not on: answered as usual, counted, not recorded.
    for svix_id in ["msg_before_ready_1", "msg_before_ready_2"] {
        assert_eq!(
            post_unmatched_webhook(&env.bind, svix_id).await,
            204,
            "unmatched, so not routed"
        );
    }

    blocked.store(false, std::sync::atomic::Ordering::SeqCst);
    let started = Instant::now();
    loop {
        assert_eq!(get(&healthz).await, 204, "routing serves throughout");
        if get_with_token(&sending).await == 200 {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "never came on: {}",
            server.log()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(server.wait_for(
        "email intelligence started after retrying; 2 webhooks routed before intelligence was ready",
        Duration::from_secs(1)
    ), "{}", server.log());
    assert_eq!(
        server
            .log()
            .matches("webhooks routed before intelligence was ready")
            .count(),
        1,
        "said once"
    );

    // A fact arriving now is recorded; the two before left none.
    assert_eq!(
        post_unmatched_webhook(&env.bind, "msg_after_retry").await,
        204,
        "unmatched, so not routed"
    );
    let started = Instant::now();
    while db.count("SELECT count(*) FROM intel_facts").await == 0 {
        assert!(started.elapsed() < Duration::from_secs(5), "never recorded");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(db.count("SELECT count(*) FROM intel_facts").await, 1);

    server.stop();
    db.cleanup().await;
}

/// Fix round: when intelligence never comes on, the count is still said once, at the exit:
/// at shutdown while it is retrying, and when a retry finds a different key (final).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_count_is_logged_when_intelligence_never_comes_on() {
    let db = TestDb::new().await.with_intel_schema().await;
    resend_router::intel::keycheck::verify_or_record(&db.pool, common::HASH_KEY)
        .await
        .unwrap();
    let (mut env, blocked) = env_with_blocked_intel(&db).await;
    env.hash_key = Some(OTHER_KEY.to_string());
    let suffix = "webhooks routed before intelligence was ready";

    // Shutdown while it is still retrying.
    let mut server = Server::start(&env);
    assert!(
        server.wait_for(
            "email intelligence could not start; routing is unaffected, retrying",
            Duration::from_secs(30)
        ),
        "{}",
        server.log()
    );
    for svix_id in ["msg_shutdown_1", "msg_shutdown_2"] {
        assert_eq!(post_unmatched_webhook(&env.bind, svix_id).await, 204);
    }
    server.terminate();
    assert!(
        server.wait_for(
            &format!("shutting down before email intelligence started; 2 {suffix}"),
            Duration::from_secs(10)
        ),
        "{}",
        server.log()
    );
    assert_eq!(server.log().matches(suffix).count(), 1, "said once");
    server.stop();

    // A retry that reaches the database finds the other key: final, and said once.
    let mut server = Server::start(&env);
    assert!(
        server.wait_for(
            "email intelligence could not start; routing is unaffected, retrying",
            Duration::from_secs(30)
        ),
        "{}",
        server.log()
    );
    for svix_id in ["msg_mismatch_1", "msg_mismatch_2", "msg_mismatch_3"] {
        assert_eq!(post_unmatched_webhook(&env.bind, svix_id).await, 204);
    }
    blocked.store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(
        server.wait_for(
            &format!("email intelligence will not start; 3 {suffix}"),
            Duration::from_secs(30)
        ),
        "{}",
        server.log()
    );
    assert!(
        server.log().contains("INTEL_HASH_KEY is not the key"),
        "{}",
        server.log()
    );
    assert!(!server.log().contains(OTHER_KEY));
    // It is not retried after that, and says nothing more at shutdown.
    server.terminate();
    assert!(server.wait_for("shutdown signal received", Duration::from_secs(10)));
    assert!(!server.wait_for(
        "shutting down before email intelligence started",
        Duration::from_secs(1)
    ));
    assert_eq!(server.log().matches(suffix).count(), 1, "said once");
    server.stop();

    db.cleanup().await;
}
