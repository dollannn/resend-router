use resend_router::{
    config::Config,
    db::Db,
    delivery,
    error::AppResult,
    intel::{
        self, Intel,
        dns::{HickoryMailDns, MailDns, NoDns},
        keycheck::{self, KeyCheck},
        lists::lists,
        recorder::Recorder,
        schema,
    },
    maintenance, operator,
    web::{self, IntelSlot},
};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use std::{sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch};
use tracing_subscriber::EnvFilter;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// The intelligence pool gives up quickly rather than queueing behind a busy database.
const INTEL_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(2);
/// Limit for comparing the hash key with its stored check value at start.
const KEY_CHECK_TIME_LIMIT: Duration = Duration::from_secs(5);
/// A failed intelligence start is retried after this long, then after twice as long each
/// time, up to `INTEL_RETRY_MAX_DELAY`, with no end.
const INTEL_RETRY_FIRST_DELAY: Duration = Duration::from_secs(1);
const INTEL_RETRY_MAX_DELAY: Duration = Duration::from_secs(300);

#[tokio::main]
async fn main() -> AppResult<()> {
    init_tracing();

    // Operator subcommands (src/operator.rs). Without arguments the router starts as before.
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if !args.is_empty() {
        std::process::exit(operator::run(&args).await);
    }

    let (config, problems) = Config::from_env()?;
    for problem in &problems {
        tracing::error!(
            variable = problem.variable,
            problem = %problem.problem,
            "configuration problem ignored; the setting it names is off, at its default, or ignored"
        );
    }
    // Names only: never a secret or its length.
    tracing::info!(
        destinations = config.destinations.len(),
        own_signing_secret = ?config.destination_secrets.destinations(),
        "destinations configured; the others are signed with ROUTER_SIGNING_SECRET"
    );
    let config = Arc::new(config);
    // The port first, before the database and before any worker can claim a job: a second
    // router started by mistake (the bare binary typed into the service's container) stops
    // here, having claimed nothing.
    let listener = TcpListener::bind(config.server_bind).await?;
    let pool = PgPoolOptions::new()
        .max_connections(config.database_max_connections)
        .connect(&config.database_url)
        .await?;
    MIGRATOR.run(&pool).await?;

    let db = Db::new(pool);
    let client = reqwest::Client::builder()
        .timeout(config.delivery_timeout())
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut worker_handles = Vec::with_capacity(config.delivery_worker_count + 3);
    // Intelligence: tried once now, as before, and retried in the background if a start step
    // failed (a database blip at deploy); it comes on when they pass.
    let intel_slot = IntelSlot::default();
    if let Some(handle) = start_intel(&config, &intel_slot, shutdown_rx.clone()).await? {
        worker_handles.push(handle);
    }

    for worker_index in 0..config.delivery_worker_count {
        worker_handles.push(tokio::spawn(delivery::run_worker(
            db.clone(),
            Arc::clone(&config),
            client.clone(),
            worker_index,
            shutdown_rx.clone(),
        )));
    }

    if maintenance::is_needed(&config) {
        worker_handles.push(tokio::spawn(maintenance::run(
            db.clone(),
            Arc::clone(&config),
            Arc::clone(&intel_slot),
            client.clone(),
            shutdown_rx.clone(),
        )));
    }

    tracing::info!(bind = %config.server_bind, "resend-router listening");

    axum::serve(
        listener,
        web::app(web::AppState::new(Arc::clone(&config), db).with_intel_slot(intel_slot)),
    )
    .with_graceful_shutdown(shutdown_signal(shutdown_tx.clone()))
    .await?;

    let _ = shutdown_tx.send(true);
    for handle in worker_handles {
        match tokio::time::timeout(config.worker_drain_timeout(), handle).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => tracing::error!(%error, "delivery worker join failed"),
            Err(_) => tracing::warn!(
                timeout_secs = config.worker_drain_timeout_secs,
                "timed out waiting for delivery worker shutdown"
            ),
        }
    }

    Ok(())
}

/// What one try of intelligence's start steps (the schema step, the key check) gave.
enum Prepared {
    Ready(Arc<Intel>),
    /// The key is not the stored data's: final, never retried.
    Final,
    /// A step failed (the database, a lock, a timeout): retried.
    Retry(String),
}

/// Tries intelligence's start steps once and, if they pass, turns it on. If a step failed,
/// returns the handle of a task that retries with a growing delay and no end, logging each
/// failure at `warn`, and turns intelligence on when they pass; a key mismatch is final. The
/// router starts at once either way.
async fn start_intel(
    config: &Arc<Config>,
    slot: &IntelSlot,
    shutdown: watch::Receiver<bool>,
) -> AppResult<Option<tokio::task::JoinHandle<()>>> {
    let Some(intel_config) = &config.intel else {
        tracing::info!("email intelligence disabled (INTEL_HASH_KEY not set)");
        return Ok(None);
    };
    let pool = PgPoolOptions::new()
        .max_connections(intel_config.database_max_connections)
        .acquire_timeout(INTEL_ACQUIRE_TIMEOUT)
        .connect_lazy_with(intel::with_session_limits(
            config.database_url.parse::<PgConnectOptions>()?,
        ));

    match prepare_intel(config, &pool).await {
        // Before the server serves, so no webhook was routed without it.
        Prepared::Ready(intel) => Ok(Some(turn_on(slot, intel, shutdown).0)),
        Prepared::Final => Ok(None),
        Prepared::Retry(problem) => {
            tracing::warn!(
                problem,
                retry_in_secs = INTEL_RETRY_FIRST_DELAY.as_secs(),
                "email intelligence could not start; routing is unaffected, retrying"
            );
            let (config, slot) = (Arc::clone(config), Arc::clone(slot));
            Ok(Some(tokio::spawn(retry_intel(
                config, pool, slot, shutdown,
            ))))
        }
    }
}

async fn retry_intel(
    config: Arc<Config>,
    pool: sqlx::PgPool,
    slot: IntelSlot,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut delay = INTEL_RETRY_FIRST_DELAY;
    for attempt in 2_u32.. {
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = shutdown.changed() => break,
        }
        if *shutdown.borrow() {
            break;
        }
        match prepare_intel(&config, &pool).await {
            Prepared::Ready(intel) => {
                let (recorder, routed_before) = turn_on(&slot, intel, shutdown);
                // Once, so the gap in the recorded facts is visible. No replay.
                tracing::info!(
                    attempt,
                    routed_before,
                    "email intelligence started after retrying; {routed_before} webhooks routed before intelligence was ready"
                );
                // This task now waits for the recorder, so shutdown drains it.
                let _ = recorder.await;
                return;
            }
            Prepared::Final => {
                // Once: intelligence stays off, and these webhooks have no fact.
                let routed_before = slot.take_routed_before();
                tracing::warn!(
                    attempt,
                    routed_before,
                    "email intelligence will not start; {routed_before} webhooks routed before intelligence was ready"
                );
                return;
            }
            Prepared::Retry(problem) => {
                delay = (delay * 2).min(INTEL_RETRY_MAX_DELAY);
                tracing::warn!(
                    attempt,
                    problem,
                    retry_in_secs = delay.as_secs(),
                    "email intelligence still could not start; retrying"
                );
            }
        }
    }
    // Shutdown came first. Once, so the gap in the recorded facts is visible.
    let routed_before = slot.take_routed_before();
    tracing::warn!(
        routed_before,
        "shutting down before email intelligence started; {routed_before} webhooks routed before intelligence was ready"
    );
}

/// Starts the recorder and fills the slot. Returns the recorder's handle and the number of
/// webhooks routed before (with no fact).
fn turn_on(
    slot: &IntelSlot,
    intel: Arc<Intel>,
    shutdown: watch::Receiver<bool>,
) -> (tokio::task::JoinHandle<()>, u64) {
    // The recording task stops once the server (which holds the only queue sender) is gone,
    // or recorder::DRAIN_TIME after shutdown starts.
    let (recorder, handle) = Recorder::spawn(Arc::clone(&intel), shutdown);
    let routed_before = slot.turn_on(intel, recorder);
    (handle, routed_before)
}

async fn prepare_intel(config: &Config, pool: &sqlx::PgPool) -> Prepared {
    let Some(intel_config) = &config.intel else {
        return Prepared::Final;
    };
    match schema::apply_within(pool, schema::SchemaLimits::default()).await {
        Ok(version) => tracing::info!(version, "email intelligence schema ready"),
        Err(error) => return Prepared::Retry(format!("cannot prepare the schema: {error}")),
    }
    // A different key makes every stored digest miss without an error: refuse to run with one.
    match tokio::time::timeout(
        KEY_CHECK_TIME_LIMIT,
        keycheck::verify_or_record(pool, &intel_config.hash_key),
    )
    .await
    {
        Ok(Ok(KeyCheck::Matches)) => {}
        Ok(Ok(KeyCheck::Recorded)) => {
            tracing::info!("recorded the check value of INTEL_HASH_KEY; later starts compare it")
        }
        Ok(Ok(KeyCheck::Mismatch | KeyCheck::Missing)) => {
            tracing::error!(
                "INTEL_HASH_KEY is not the key the stored intelligence data was made with (its check value differs); intelligence is off, routing is unaffected"
            );
            return Prepared::Final;
        }
        Ok(Err(error)) => {
            return Prepared::Retry(format!(
                "cannot check INTEL_HASH_KEY against its stored check value: {error}"
            ));
        }
        Err(_) => {
            return Prepared::Retry(
                "checking INTEL_HASH_KEY against its stored check value took too long".to_string(),
            );
        }
    }
    let dns: Arc<dyn MailDns> = match HickoryMailDns::new() {
        Ok(dns) => Arc::new(dns),
        Err(error) => {
            tracing::error!(%error, "cannot create the DNS resolver; mail-record checks are off (domain_unknown)");
            Arc::new(NoDns)
        }
    };

    tracing::info!(
        clients = intel_config.clients.len(),
        alert_webhook = intel_config.alert_webhook_url.is_some(),
        alert_email = intel_config.alert_email.is_some(),
        disposable_domains = lists().disposable_count(),
        mailbox_providers = lists().provider_count(),
        "email intelligence enabled"
    );
    Prepared::Ready(Arc::new(Intel::new(intel_config, pool.clone(), dns)))
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,resend_router=debug,tower_http=info"));

    tracing_subscriber::fmt().with_env_filter(filter).init();
}

async fn shutdown_signal(shutdown_tx: watch::Sender<bool>) {
    let ctrl_c = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(%error, "failed to install Ctrl+C handler");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(error) => {
                tracing::error!(%error, "failed to install SIGTERM handler");
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    tracing::info!("shutdown signal received");
    let _ = shutdown_tx.send(true);
}
