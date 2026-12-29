//! Migrationen und Mindestversion eines Schemas (AD-28).

use std::time::Duration;

use sqlx::migrate::{MigrateError, Migrator};
use sqlx::postgres::{PgConnectOptions, PgPool};
use sqlx::{AssertSqlSafe, Connection as _, PgConnection};

use super::{DbError, begin};
use crate::context;

const CHECK_TIMEOUT: Duration = Duration::from_secs(2);

fn history(schema: &str) -> String {
    format!("{schema}._sqlx_migrations")
}

/// Legt die Historie ins eigene Schema, unabhängig vom `search_path` der Rolle.
#[must_use]
pub fn migrations_in(schema: &'static str, mut migrator: Migrator) -> Migrator {
    migrator.dangerous_set_table_name(history(schema));
    migrator
}

/// Führt die Migrationen aus; `options` gehört zur Eigentümerrolle, nie zum Service.
pub async fn migrate(options: &PgConnectOptions, migrator: &Migrator) -> Result<(), MigrateError> {
    let mut connection = PgConnection::connect_with(options).await?;
    migrator.run(&mut connection).await?;
    connection.close().await?;
    Ok(())
}

async fn version(pool: &PgPool, schema: &'static str) -> Result<i64, DbError> {
    let mut tx = begin(pool).await?;
    let version = sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT coalesce(max(version), 0) FROM {} WHERE success",
        history(schema)
    )))
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(version)
}

/// Prüft, ob `schema` mindestens die Version `needed` hat. Ein neueres genügt.
pub async fn check_schema(pool: &PgPool, schema: &'static str, needed: i64) -> Result<(), DbError> {
    let version = context::limit(CHECK_TIMEOUT, version(pool, schema));
    let found = match tokio::time::timeout(CHECK_TIMEOUT, version).await {
        Ok(Ok(found)) => found,
        // Es lief noch nie eine Migration.
        Ok(Err(DbError::SchemaMissing)) => 0,
        // Egal, welche Uhr zuerst abläuft: Fürs Log ist es dieselbe Ursache.
        Err(_) | Ok(Err(DbError::Deadline)) => return Err(DbError::Timeout),
        Ok(Err(error)) => return Err(error),
    };
    if found < needed {
        return Err(DbError::SchemaTooOld { found, needed });
    }
    Ok(())
}
