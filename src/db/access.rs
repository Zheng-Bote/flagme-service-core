//! Datenbankzugang einer Rolle (AD-26).

use std::path::PathBuf;

use serde::Deserialize;
use sqlx::postgres::PgConnectOptions;

use super::{DbSettings, connect_options};
use crate::secrets::{Key, SecretError, Secrets};

const PASSWORD_ENTRY: &str = "db_password";

/// Laufzeit und Migration eines Service haben getrennte Rollen und getrennte Dateien.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Access {
    pub db: DbSettings,
    pub secrets_file: PathBuf,
    pub key_file: PathBuf,
}

impl Access {
    /// `service` muss die Geheimnisdatei nennen, `name` erscheint in PostgreSQL.
    pub fn connect_options(
        &self,
        service: &str,
        name: &str,
    ) -> Result<PgConnectOptions, SecretError> {
        let key = Key::read(&self.key_file)?;
        let password = Secrets::open(&self.secrets_file, key, service)?.get(PASSWORD_ENTRY)?;
        Ok(connect_options(&self.db, &password, name))
    }
}

/// Einstellungen eines Migrationsprogramms.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrateSettings {
    pub access: Access,
}

/// Zugänge beider Rollen zur Testdatenbank, nur für die SQL-Tests der Services.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestSettings {
    pub app: Access,
    pub owner: Access,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_only_the_file_of_the_service() {
        let dir = tempfile::tempdir().unwrap();
        let (key_file, secrets_file) = (dir.path().join("key"), dir.path().join("secrets"));
        Key::create(&key_file, "k1").unwrap();
        let mut secrets = Secrets::new(Key::read(&key_file).unwrap(), "api").unwrap();
        secrets.seal(PASSWORD_ENTRY, "geheim").unwrap();
        secrets.save(&secrets_file).unwrap();
        let access: Access = serde_json::from_value(serde_json::json!({
            "db": { "host": "db.test", "database": "flagme", "user": "api_app" },
            "secrets_file": secrets_file,
            "key_file": key_file,
        }))
        .unwrap();
        let options = access.connect_options("api", "flagme-api").unwrap();
        assert_eq!(options.get_username(), "api_app");
        assert_eq!(options.get_application_name(), Some("flagme-api"));
        assert!(matches!(
            access.connect_options("iam", "flagme-iam"),
            Err(SecretError::WrongService(_))
        ));
    }
}
