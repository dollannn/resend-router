//! The intelligence tables are created here, not by the sqlx migrator, and only when
//! intelligence is enabled. A deploy without the intelligence variables touches nothing in the
//! database, and an older build, which knows only `migrations/0001`, starts again after a
//! rollback without help (sqlx refuses to start on applied migrations it does not know).
//!
//! Steps run in order inside one transaction under an advisory lock, so overlapping instances
//! apply them once; `intel_schema_version` records the last step applied. Steps are written to be
//! idempotent all the same. A released step is never edited: changes go in a new step.

use crate::error::{AppError, AppResult};
use sqlx::{Executor, PgPool};
use std::time::Duration;

/// Advisory lock key for schema changes ("resendi1"); distinct from the sqlx migrator's.
pub const SCHEMA_LOCK_KEY: i64 = 0x7265_7365_6e64_6931;

/// Startup must not hang on the schema: these bound it. On any failure or expiry the router
/// starts with intelligence off.
#[derive(Debug, Clone, Copy)]
pub struct SchemaLimits {
    /// Postgres `lock_timeout` for the advisory lock and every lock a step takes.
    pub lock_timeout: Duration,
    /// Postgres `statement_timeout` for every statement.
    pub statement_timeout: Duration,
    /// The whole step, connecting included.
    pub total: Duration,
}

impl Default for SchemaLimits {
    fn default() -> Self {
        Self {
            lock_timeout: Duration::from_secs(5),
            statement_timeout: Duration::from_secs(8),
            total: Duration::from_secs(10),
        }
    }
}

/// [`apply`] within `limits`.
pub async fn apply_within(pool: &PgPool, limits: SchemaLimits) -> AppResult<i32> {
    match tokio::time::timeout(limits.total, apply_with(pool, limits)).await {
        Ok(result) => result,
        Err(_) => Err(AppError::config(format!(
            "preparing the intelligence schema took longer than {} s",
            limits.total.as_secs_f64()
        ))),
    }
}

/// Applies missing steps with the default limits on locks and statements (but no overall
/// limit; see [`apply_within`]).
pub async fn apply(pool: &PgPool) -> AppResult<i32> {
    apply_with(pool, SchemaLimits::default()).await
}

const STEPS: &[(i32, &str)] = &[
    (1, include_str!("schema/v1.sql")),
    (2, include_str!("schema/v2.sql")),
    (3, include_str!("schema/v3.sql")),
    (4, include_str!("schema/v4.sql")),
];

/// Applies missing steps. Returns the schema version now in place.
async fn apply_with(pool: &PgPool, limits: SchemaLimits) -> AppResult<i32> {
    let mut transaction = pool.begin().await?;
    // SET takes no bind parameters; the values are our own constants.
    // `Executor::execute` with a `&str` is a simple query (several statements allowed), like
    // `raw_sql`, whose future cannot be proven `Send` in a spawned task (the start is retried in
    // one).
    let limits_sql = format!(
        "SET LOCAL lock_timeout = '{}ms'; SET LOCAL statement_timeout = '{}ms'",
        limits.lock_timeout.as_millis(),
        limits.statement_timeout.as_millis()
    );
    (&mut *transaction).execute(limits_sql.as_str()).await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(SCHEMA_LOCK_KEY)
        .execute(&mut *transaction)
        .await?;
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS intel_schema_version (
            version integer PRIMARY KEY,
            applied_at timestamptz NOT NULL DEFAULT now()
        )
        "#,
    )
    .execute(&mut *transaction)
    .await?;

    let mut current =
        sqlx::query_scalar::<_, i32>("SELECT COALESCE(max(version), 0) FROM intel_schema_version")
            .fetch_one(&mut *transaction)
            .await?;

    for (version, sql) in STEPS {
        if *version <= current {
            continue;
        }
        (&mut *transaction).execute(*sql).await?;
        sqlx::query("INSERT INTO intel_schema_version (version) VALUES ($1)")
            .bind(version)
            .execute(&mut *transaction)
            .await?;
        current = *version;
    }

    transaction.commit().await?;
    Ok(current)
}
