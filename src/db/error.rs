//! Ursachen von Datenbankfehlern, ohne Inhalte.

use super::BeginError;

/// SQLSTATE `undefined_table`: Es lief noch keine Migration.
const UNDEFINED_TABLE: &str = "42P01";
/// SQLSTATE `query_canceled`: `statement_timeout` ist abgelaufen.
const QUERY_CANCELED: &str = "57014";
/// SQLSTATE `transaction_timeout`: Mehrere Anweisungen dauerten zusammen zu lange.
const TRANSACTION_TIMEOUT: &str = "25P04";

/// Ursache ohne Host, Rolle oder Text des Servers, damit sie ins Log darf.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DbError {
    #[error("Zeitüberschreitung oder Server nicht erreichbar")]
    Timeout,
    #[error("Zeit des Aufrufs abgelaufen")]
    Deadline,
    #[error("TLS nicht möglich oder Zertifikat ungültig")]
    Tls,
    #[error("Netzwerkfehler {0:?}")]
    Network(std::io::ErrorKind),
    #[error("PostgreSQL meldet SQLSTATE {0}")]
    Database(String),
    #[error("Tabelle fehlt, Schema nicht migriert")]
    SchemaMissing,
    #[error("Schemaversion {found}, benötigt wird {needed}")]
    SchemaTooOld { found: i64, needed: i64 },
    #[error("unerwarteter Datenbankfehler")]
    Other,
}

impl DbError {
    #[must_use]
    pub fn from_sqlstate(code: Option<&str>) -> Self {
        match code {
            Some(UNDEFINED_TABLE) => Self::SchemaMissing,
            Some(QUERY_CANCELED | TRANSACTION_TIMEOUT) => Self::Deadline,
            code => Self::Database(code.unwrap_or("?").to_owned()),
        }
    }

    /// Vorübergehend: Ein späterer Versuch kann gelingen. Alles andere ist ein Defekt.
    #[must_use]
    pub fn is_outage(&self) -> bool {
        match self {
            Self::Timeout | Self::Deadline | Self::Tls | Self::Network(_) => true,
            // Verbindung, Konflikt, Ressourcen, Eingriff des Betreibers.
            Self::Database(code) => ["08", "40", "53", "57"]
                .iter()
                .any(|class| code.starts_with(class)),
            Self::SchemaMissing | Self::SchemaTooOld { .. } | Self::Other => false,
        }
    }
}

impl From<sqlx::Error> for DbError {
    fn from(error: sqlx::Error) -> Self {
        match error {
            sqlx::Error::PoolTimedOut => Self::Timeout,
            sqlx::Error::Tls(_) => Self::Tls,
            sqlx::Error::Io(e) => Self::Network(e.kind()),
            sqlx::Error::Database(e) => Self::from_sqlstate(e.code().as_deref()),
            _ => Self::Other,
        }
    }
}

impl From<BeginError> for DbError {
    fn from(error: BeginError) -> Self {
        match error {
            BeginError::Deadline => Self::Deadline,
            BeginError::Sql(error) => error.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_passing_causes_are_outages() {
        for (code, outage) in [
            (Some("57P01"), true),
            (Some("57014"), true),
            (Some("25P04"), true),
            (Some("08006"), true),
            // Fehlende Rechte, fehlende Tabelle, unbekannt.
            (Some("42501"), false),
            (Some("42P01"), false),
            (None, false),
        ] {
            assert_eq!(DbError::from_sqlstate(code).is_outage(), outage, "{code:?}");
        }
        assert_eq!(
            DbError::from_sqlstate(Some("42P01")),
            DbError::SchemaMissing
        );
    }
}
