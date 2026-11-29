//! The intelligence tables are created here, not by the sqlx migrator, and only when
//! intelligence is enabled. A deploy without the intelligence variables touches nothing in the
//! database, and an older build, which knows only `migrations/0001`, starts again after a
//! rollback without help (sqlx refuses to start on applied migrations it does not know).
//!
//! Steps run in order inside one transaction under an advisory lock, so overlapping instances
//! apply them once; `intel_schema_version` records the last step applied. Steps are written to be
//! idempotent all the same. A released step is never edited: changes go in a new step.

use crate::error::AppResult;
use sqlx::PgPool;

/// Advisory lock key for schema changes ("resendi1"); distinct from the sqlx migrator's.
const SCHEMA_LOCK_KEY: i64 = 0x7265_7365_6e64_6931;

const STEPS: &[(i32, &str)] = &[(1, include_str!("schema/v1.sql"))];

/// Applies missing steps. Returns the schema version now in place.
pub async fn apply(pool: &PgPool) -> AppResult<i32> {
    let mut transaction = pool.begin().await?;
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
        sqlx::raw_sql(sql).execute(&mut *transaction).await?;
        sqlx::query("INSERT INTO intel_schema_version (version) VALUES ($1)")
            .bind(version)
            .execute(&mut *transaction)
            .await?;
        current = *version;
    }

    transaction.commit().await?;
    Ok(current)
}
