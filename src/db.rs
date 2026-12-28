//! Zugang zu PostgreSQL, immer mit geprüftem Zertifikat.

use std::path::PathBuf;

use serde::Deserialize;
use sqlx::postgres::{PgConnectOptions, PgSslMode};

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

    #[test]
    fn rejects_tls_switch() {
        let json = r#"{"host":"h","database":"d","user":"u","ssl_mode":"disable"}"#;
        assert!(serde_json::from_str::<DbSettings>(json).is_err());
    }
}
