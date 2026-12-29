//! Zugang zu PostgreSQL, immer mit geprüftem Zertifikat und begrenzter Laufzeit.

mod access;
mod error;
mod schema;

use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions, PgSslMode};
use sqlx::{AssertSqlSafe, Postgres, Transaction};
use tokio::time::{Instant, timeout_at};

use crate::context;

pub use access::{Access, MigrateSettings, TestSettings};
pub use error::DbError;
pub use schema::{check_schema, migrate, migrations_in};

/// So lange wartet ein Aufruf höchstens auf eine freie Verbindung.
const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(2);

/// Verbindungsdaten ohne Passwort. Einen Schalter für TLS gibt es bewusst nicht.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbSettings {
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub database: String,
    pub user: String,
    /// Zertifikat der ausstellenden Stelle; ohne Angabe gelten die Stellen des Systems
    /// (und `PGSSLROOTCERT`, das sqlx selbst liest).
    pub ca_file: Option<PathBuf>,
}

const fn default_port() -> u16 {
    5432
}

#[must_use]
pub fn connect_options(settings: &DbSettings, password: &str, name: &str) -> PgConnectOptions {
    let options = PgConnectOptions::new_without_pgpass()
        .host(&settings.host)
        .port(settings.port)
        .database(&settings.database)
        .username(&settings.user)
        .password(password)
        .application_name(name)
        .ssl_mode(PgSslMode::VerifyFull);
    match &settings.ca_file {
        Some(ca) => options.ssl_root_cert(ca),
        None => options,
    }
}

/// Pool ohne sofortige Verbindung: Ein Service startet auch, wenn die Datenbank fehlt.
#[must_use]
pub fn pool(options: PgConnectOptions) -> PgPool {
    PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(ACQUIRE_TIMEOUT)
        .connect_lazy_with(options)
}

#[derive(Debug, thiserror::Error)]
pub enum BeginError {
    #[error("Zeit des Aufrufs abgelaufen")]
    Deadline,
    #[error(transparent)]
    Sql(#[from] sqlx::Error),
}

/// Um so viele Millisekunden endet eine einzelne Anweisung vor der Transaktion.
const STATEMENT_HEAD_START: i32 = 50;

/// `statement_timeout` und `transaction_timeout` in Millisekunden. Die Transaktion bekommt
/// höchstens die Restzeit, die Anweisung etwas weniger: PostgreSQL beachtet nur den
/// kürzeren Wert. 0 gibt es nie, das hieße „ohne Grenze“.
fn timeouts(deadline: Instant) -> Option<(i32, i32)> {
    let left = deadline.checked_duration_since(Instant::now())?;
    let transaction = i32::try_from(left.as_millis()).unwrap_or(i32::MAX);
    let statement = transaction - STATEMENT_HEAD_START.min(transaction / 2);
    (statement > 0 && statement < transaction).then_some((statement, transaction))
}

/// Beginnt eine Transaktion, die höchstens so lange lebt, wie der Aufruf noch Zeit hat
/// (AD-11). Auch das Warten auf eine Verbindung zählt dazu.
///
/// Eine zu lange Anweisung bricht `statement_timeout` ab (SQLSTATE 57014), die Verbindung
/// bleibt brauchbar. Dauern erst mehrere zusammen zu lange, beendet `transaction_timeout`
/// die ganze Sitzung (25P04); der Pool ersetzt die Verbindung.
pub async fn begin(pool: &PgPool) -> Result<Transaction<'static, Postgres>, BeginError> {
    let deadline = context::deadline();
    let begun = timeout_at(deadline, async {
        let mut tx = pool.begin().await?;
        // Erst jetzt gemessen, denn das Verbinden kann schon Zeit gekostet haben.
        let (statement, transaction) = timeouts(deadline).ok_or(BeginError::Deadline)?;
        // Ohne Prepared Statement: Jeder Wert belegte sonst einen Platz im Cache.
        sqlx::raw_sql(AssertSqlSafe(format!(
            "SET LOCAL statement_timeout = {statement}; \
             SET LOCAL transaction_timeout = {transaction}"
        )))
        .execute(&mut *tx)
        .await?;
        Ok(tx)
    });
    begun.await.unwrap_or(Err(BeginError::Deadline))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn always_verifies_certificate_and_host() {
        let settings: DbSettings =
            serde_json::from_str(r#"{"host":"db.test","database":"flagme","user":"iam_app"}"#)
                .unwrap();
        let options = connect_options(&settings, "x", "iam");
        assert!(matches!(options.get_ssl_mode(), PgSslMode::VerifyFull));
        assert_eq!(options.get_port(), 5432);
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_outlives_the_call() {
        let now = Instant::now();
        let ms = |left| timeouts(now + left);
        assert_eq!(ms(Duration::from_micros(5_000_999)), Some((4950, 5000)));
        assert_eq!(ms(Duration::from_millis(40)), Some((20, 40)));
        assert_eq!(ms(Duration::from_millis(2)), Some((1, 2)));
        assert_eq!(
            ms(Duration::from_secs(1 << 40)),
            Some((i32::MAX - 50, i32::MAX))
        );
        // Kürzer lässt sich nicht mehr staffeln.
        assert_eq!(ms(Duration::from_millis(1)), None);
        assert_eq!(timeouts(now), None);
    }

    #[tokio::test]
    async fn waiting_for_a_connection_ends_with_the_call() {
        // Nimmt Verbindungen an, antwortet aber nie.
        let silent = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let options = PgConnectOptions::new_without_pgpass()
            .host("127.0.0.1")
            .port(silent.local_addr().unwrap().port())
            .username("x");
        let pool = PgPoolOptions::new().connect_lazy_with(options);
        let started = Instant::now();
        let begun = context::limit(Duration::from_millis(200), begin(&pool)).await;
        assert!(matches!(begun, Err(BeginError::Deadline)));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn rejects_tls_switch() {
        let json = r#"{"host":"h","database":"d","user":"u","ssl_mode":"disable"}"#;
        assert!(serde_json::from_str::<DbSettings>(json).is_err());
    }
}
