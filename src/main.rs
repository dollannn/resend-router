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
    maintenance, operator, web,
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
    let intel = build_intel(&config).await?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut worker_handles = Vec::with_capacity(config.delivery_worker_count + 2);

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
            intel.clone(),
            client.clone(),
            shutdown_rx.clone(),
        )));
    }

    // The recording task stops once the server (which holds the only queue sender) is gone,
    // or recorder::DRAIN_TIME after shutdown starts.
    let intel_with_recorder = intel.map(|intel| {
        let (recorder, handle) = Recorder::spawn(Arc::clone(&intel), shutdown_rx.clone());
        worker_handles.push(handle);
        (intel, recorder)
    });

    tracing::info!(bind = %config.server_bind, "resend-router listening");

    axum::serve(
        listener,
        web::app(web::AppState::new(Arc::clone(&config), db).with_intel(intel_with_recorder)),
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

async fn build_intel(config: &Config) -> AppResult<Option<Arc<Intel>>> {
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
    match schema::apply_within(&pool, schema::SchemaLimits::default()).await {
        Ok(version) => tracing::info!(version, "email intelligence schema ready"),
        Err(error) => {
            tracing::error!(%error, "cannot prepare the email intelligence schema; intelligence is off");
            return Ok(None);
        }
    }
    // A different key makes every stored digest miss without an error: refuse to run with one.
    match tokio::time::timeout(
        KEY_CHECK_TIME_LIMIT,
        keycheck::verify_or_record(&pool, &intel_config.hash_key),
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
            return Ok(None);
        }
        Ok(Err(error)) => {
            tracing::error!(%error, "cannot check INTEL_HASH_KEY against its stored check value; intelligence is off");
            return Ok(None);
        }
        Err(_) => {
            tracing::error!(
                "checking INTEL_HASH_KEY against its stored check value took too long; intelligence is off"
            );
            return Ok(None);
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
        disposable_domains = lists().disposable_count(),
        mailbox_providers = lists().provider_count(),
        "email intelligence enabled"
    );

    Ok(Some(Arc::new(Intel::new(intel_config, pool, dns))))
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
