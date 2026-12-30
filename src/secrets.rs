//! Verschlüsselte Geheimnisse (AD-26): die Datei nach `contracts/config/README.md` und
//! einzelne Werte in der Datenbank.
//!
//! Fehler nennen Datei und Eintrag, nie Schlüssel oder Klartext.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

const FORMAT: u32 = 1;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;

#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{0}: Rechte zu offen, erlaubt sind nur 0600 oder 0400")]
    Permissions(PathBuf),
    #[error("Schlüsseldatei ungültig, erwartet wird <key_id>:<Base64 von 32 Byte>")]
    KeyFormat,
    #[error("Geheimnisdatei ungültig")]
    FileFormat,
    #[error("Formatversion {0} wird nicht unterstützt")]
    UnsupportedFormat(u32),
    #[error("Geheimnisdatei gehört nicht zum Service {0}")]
    WrongService(String),
    #[error("Geheimnis wurde mit einem anderen Schlüssel erstellt")]
    WrongKeyId,
    #[error("Name ungültig, erlaubt sind 1 bis 64 Zeichen aus a-z, 0-9, _ und -")]
    Name,
    #[error("Eintrag {0} fehlt")]
    Missing(String),
    #[error("Eintrag {0} lässt sich nicht entschlüsseln")]
    Decrypt(String),
    #[error("Verschlüsseln fehlgeschlagen")]
    Encrypt,
    #[error("Keine Zufallszahlen verfügbar")]
    Random,
}

fn io_error(path: &Path) -> impl FnOnce(std::io::Error) -> SecretError + '_ {
    move |source| SecretError::Io {
        path: path.to_owned(),
        source,
    }
}

fn check_name(name: &str) -> Result<(), SecretError> {
    let valid = (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'));
    if valid {
        Ok(())
    } else {
        Err(SecretError::Name)
    }
}

/// Liest eine Datei, die nur ihr Eigentümer lesen darf.
fn read_private(path: &Path) -> Result<Zeroizing<String>, SecretError> {
    let mut file = File::open(path).map_err(io_error(path))?;
    // Prüfung am offenen Deskriptor, damit die Datei dazwischen nicht getauscht werden kann.
    let mode = file.metadata().map_err(io_error(path))?.mode() & 0o777;
    if mode != 0o600 && mode != 0o400 {
        return Err(SecretError::Permissions(path.to_owned()));
    }
    let mut text = Zeroizing::new(String::new());
    file.read_to_string(&mut text).map_err(io_error(path))?;
    Ok(text)
}

/// Verschlüsselter Wert einer Datenbankzeile; beide Teile gehören in die Zeile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedValue {
    pub key_id: String,
    /// Nonce (24 Byte), dahinter der Chiffretext mit Tag.
    pub ciphertext: Vec<u8>,
}

/// Tabelle samt Schema und Zeile. Der Punkt im Namen der Tabelle trennt das von der AAD
/// der Geheimnisdatei, deren Namen keinen enthalten dürfen.
fn row_aad(table: &str, row: Uuid) -> Result<String, SecretError> {
    let (schema, name) = table.split_once('.').ok_or(SecretError::Name)?;
    check_name(schema)?;
    check_name(name)?;
    Ok(format!("{table}/{row}"))
}

/// Schlüssel eines Service mit seiner Kennung.
pub struct Key {
    id: String,
    cipher: XChaCha20Poly1305,
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl Key {
    pub fn read(path: &Path) -> Result<Self, SecretError> {
        Self::parse(&read_private(path)?)
    }

    fn parse(text: &str) -> Result<Self, SecretError> {
        let (id, encoded) = text
            .trim_end_matches('\n')
            .split_once(':')
            .ok_or(SecretError::KeyFormat)?;
        check_name(id).map_err(|_| SecretError::KeyFormat)?;
        let bytes = Zeroizing::new(BASE64.decode(encoded).map_err(|_| SecretError::KeyFormat)?);
        if bytes.len() != KEY_LEN {
            return Err(SecretError::KeyFormat);
        }
        let cipher =
            XChaCha20Poly1305::new_from_slice(&bytes).map_err(|_| SecretError::KeyFormat)?;
        Ok(Self {
            id: id.to_owned(),
            cipher,
        })
    }

    /// Erzeugt eine neue Schlüsseldatei; eine vorhandene wird nie überschrieben.
    pub fn create(path: &Path, id: &str) -> Result<(), SecretError> {
        check_name(id)?;
        let mut bytes = Zeroizing::new([0_u8; KEY_LEN]);
        getrandom::fill(bytes.as_mut_slice()).map_err(|_| SecretError::Random)?;
        let encoded = Zeroizing::new(BASE64.encode(bytes.as_slice()));
        let line = Zeroizing::new(format!("{id}:{}\n", encoded.as_str()));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(io_error(path))?;
        file.write_all(line.as_bytes()).map_err(io_error(path))?;
        file.sync_all().map_err(io_error(path))
    }

    /// Verschlüsselt einen Wert für die Zeile `row` von `table` (`<schema>.<tabelle>`).
    /// In einer anderen Zeile oder Tabelle lässt er sich nicht öffnen.
    pub fn seal_value(
        &self,
        table: &str,
        row: Uuid,
        plain: &[u8],
    ) -> Result<SealedValue, SecretError> {
        let aad = row_aad(table, row)?;
        let mut nonce = [0_u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| SecretError::Random)?;
        let payload = Payload {
            msg: plain,
            aad: aad.as_bytes(),
        };
        let sealed = self
            .cipher
            .encrypt(&XNonce::from(nonce), payload)
            .map_err(|_| SecretError::Encrypt)?;
        Ok(SealedValue {
            key_id: self.id.clone(),
            ciphertext: [nonce.as_slice(), &sealed].concat(),
        })
    }

    /// Gegenstück zu [`Self::seal_value`].
    pub fn open_value(
        &self,
        table: &str,
        row: Uuid,
        sealed: &SealedValue,
    ) -> Result<Zeroizing<Vec<u8>>, SecretError> {
        let aad = row_aad(table, row)?;
        if sealed.key_id != self.id {
            return Err(SecretError::WrongKeyId);
        }
        let failed = || SecretError::Decrypt(table.to_owned());
        let (nonce, msg) = sealed
            .ciphertext
            .split_at_checked(NONCE_LEN)
            .ok_or_else(failed)?;
        let nonce = XNonce::try_from(nonce).map_err(|_| failed())?;
        let payload = Payload {
            msg,
            aad: aad.as_bytes(),
        };
        self.cipher
            .decrypt(&nonce, payload)
            .map(Zeroizing::new)
            .map_err(|_| failed())
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedEntry {
    nonce: String,
    ciphertext: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretFile {
    format: u32,
    service: String,
    key_id: String,
    entries: BTreeMap<String, SealedEntry>,
}

/// Nur die Version, damit eine neuere Datei eine verständliche Meldung ergibt.
#[derive(Deserialize)]
struct FormatProbe {
    format: u32,
}

/// Geöffnete Geheimnisdatei eines Service.
#[derive(Debug)]
pub struct Secrets {
    key: Key,
    file: SecretFile,
}

impl Secrets {
    #[must_use]
    pub fn is_name(name: &str) -> bool {
        check_name(name).is_ok()
    }

    pub fn open(path: &Path, key: Key, service: &str) -> Result<Self, SecretError> {
        Self::parse(&read_private(path)?, key, service)
    }

    /// Leere Datei im Speicher, wird erst mit [`Self::save`] geschrieben.
    pub fn new(key: Key, service: &str) -> Result<Self, SecretError> {
        check_name(service)?;
        let file = SecretFile {
            format: FORMAT,
            service: service.to_owned(),
            key_id: key.id.clone(),
            entries: BTreeMap::new(),
        };
        Ok(Self { key, file })
    }

    fn parse(text: &str, key: Key, service: &str) -> Result<Self, SecretError> {
        check_name(service)?;
        let probe: FormatProbe = serde_json::from_str(text).map_err(|_| SecretError::FileFormat)?;
        if probe.format != FORMAT {
            return Err(SecretError::UnsupportedFormat(probe.format));
        }
        let file: SecretFile = serde_json::from_str(text).map_err(|_| SecretError::FileFormat)?;
        if file.service != service {
            return Err(SecretError::WrongService(service.to_owned()));
        }
        if file.key_id != key.id {
            return Err(SecretError::WrongKeyId);
        }
        Ok(Self { key, file })
    }

    fn aad(&self, entry: &str) -> String {
        format!("{}/{entry}", self.file.service)
    }

    pub fn get(&self, entry: &str) -> Result<Zeroizing<String>, SecretError> {
        check_name(entry)?;
        let sealed = self
            .file
            .entries
            .get(entry)
            .ok_or_else(|| SecretError::Missing(entry.to_owned()))?;
        let failed = || SecretError::Decrypt(entry.to_owned());
        let nonce = BASE64.decode(&sealed.nonce).map_err(|_| failed())?;
        let nonce = XNonce::try_from(nonce.as_slice()).map_err(|_| failed())?;
        let ciphertext = BASE64.decode(&sealed.ciphertext).map_err(|_| failed())?;
        let plain = self
            .key
            .cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &ciphertext,
                    aad: self.aad(entry).as_bytes(),
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| failed())?;
        let text = std::str::from_utf8(&plain).map_err(|_| failed())?;
        Ok(Zeroizing::new(text.to_owned()))
    }

    pub fn seal(&mut self, entry: &str, plain: &str) -> Result<(), SecretError> {
        check_name(entry)?;
        let mut nonce = [0_u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| SecretError::Random)?;
        let ciphertext = self
            .key
            .cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plain.as_bytes(),
                    aad: self.aad(entry).as_bytes(),
                },
            )
            .map_err(|_| SecretError::Encrypt)?;
        self.file.entries.insert(
            entry.to_owned(),
            SealedEntry {
                nonce: BASE64.encode(nonce),
                ciphertext: BASE64.encode(ciphertext),
            },
        );
        Ok(())
    }

    /// Schreibt neben das Ziel und benennt dann um, damit nie eine halbe Datei gilt.
    pub fn save(&self, path: &Path) -> Result<(), SecretError> {
        let mut json =
            serde_json::to_string_pretty(&self.file).map_err(|_| SecretError::FileFormat)?;
        json.push('\n');
        let mut name = path.file_name().unwrap_or_default().to_owned();
        name.push(format!(".{}.tmp", std::process::id()));
        let temp = path.with_file_name(name);
        let written = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)
            .and_then(|mut f| {
                f.write_all(json.as_bytes())?;
                f.sync_all()
            })
            .and_then(|()| std::fs::rename(&temp, path));
        written.map_err(|source| {
            // Aufräumen nach bestem Bemühen; gemeldet wird der eigentliche Fehler.
            let _ = std::fs::remove_file(&temp);
            SecretError::Io {
                path: path.to_owned(),
                source,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../tests/vectors/config-v1.json")).unwrap()
    }

    fn vector_key() -> Key {
        Key::parse(vectors()["key_file"].as_str().unwrap()).unwrap()
    }

    fn open_vector(edit: impl FnOnce(&mut serde_json::Value)) -> Result<Secrets, SecretError> {
        let mut file = vectors()["secret_file"].take();
        edit(&mut file);
        Secrets::parse(&file.to_string(), vector_key(), "iam")
    }

    #[test]
    fn reads_contract_vectors() {
        let secrets = open_vector(|_| {}).unwrap();
        for (name, plain) in vectors()["plaintext"].as_object().unwrap() {
            assert_eq!(secrets.get(name).unwrap().as_str(), plain.as_str().unwrap());
        }
    }

    #[test]
    fn rejects_wrong_key_with_same_id() {
        let mut secrets = open_vector(|_| {}).unwrap();
        secrets.key = Key::parse(&format!("test1:{}", BASE64.encode([9_u8; 32]))).unwrap();
        assert!(matches!(
            secrets.get("db_password"),
            Err(SecretError::Decrypt(_))
        ));
    }

    #[test]
    fn rejects_changed_ciphertext() {
        let secrets = open_vector(|f| {
            let field = &mut f["entries"]["db_password"]["ciphertext"];
            let mut bytes = BASE64.decode(field.as_str().unwrap()).unwrap();
            bytes[0] ^= 1;
            *field = BASE64.encode(bytes).into();
        })
        .unwrap();
        assert!(matches!(
            secrets.get("db_password"),
            Err(SecretError::Decrypt(_))
        ));
    }

    #[test]
    fn rejects_foreign_aad() {
        // Eintrag unter anderem Namen.
        let secrets = open_vector(|f| {
            f["entries"]["other"] = f["entries"]["db_password"].clone();
        })
        .unwrap();
        assert!(matches!(secrets.get("other"), Err(SecretError::Decrypt(_))));
        // Datei eines anderen Service umbenannt.
        let mut file = vectors()["secret_file"].take();
        file["service"] = "catalog".into();
        let secrets = Secrets::parse(&file.to_string(), vector_key(), "catalog").unwrap();
        assert!(matches!(
            secrets.get("db_password"),
            Err(SecretError::Decrypt(_))
        ));
    }

    #[test]
    fn rejects_bad_headers() {
        assert!(matches!(
            open_vector(|f| f["service"] = "catalog".into()),
            Err(SecretError::WrongService(_))
        ));
        assert!(matches!(
            open_vector(|f| f["key_id"] = "test2".into()),
            Err(SecretError::WrongKeyId)
        ));
        assert!(matches!(
            open_vector(|f| f["format"] = 2.into()),
            Err(SecretError::UnsupportedFormat(2))
        ));
        assert!(matches!(
            open_vector(|f| f["extra"] = 1.into()),
            Err(SecretError::FileFormat)
        ));
    }

    #[test]
    fn missing_entry_and_bad_names() {
        let mut secrets = open_vector(|_| {}).unwrap();
        assert!(matches!(secrets.get("nope"), Err(SecretError::Missing(_))));
        for name in ["", "a/b", "A", "ä", &"x".repeat(65)] {
            assert!(matches!(secrets.seal(name, "x"), Err(SecretError::Name)));
        }
    }

    #[test]
    fn round_trip_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let (key, file) = (dir.path().join("key"), dir.path().join("iam.secrets.json"));
        Key::create(&key, "k1").unwrap();
        assert!(Key::create(&key, "k1").is_err(), "nie überschreiben");
        let mut secrets = Secrets::new(Key::read(&key).unwrap(), "iam").unwrap();
        secrets.seal("db_password", "geheim-äöü").unwrap();
        secrets.save(&file).unwrap();
        assert!(!std::fs::read_to_string(&file).unwrap().contains("geheim"));
        assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o600);
        let read = Secrets::open(&file, Key::read(&key).unwrap(), "iam").unwrap();
        assert_eq!(read.get("db_password").unwrap().as_str(), "geheim-äöü");
    }

    #[test]
    fn rejects_open_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("key");
        Key::create(&key, "k1").unwrap();
        for mode in [0o640, 0o604, 0o644, 0o700] {
            std::fs::set_permissions(&key, PermissionsExt::from_mode(mode)).unwrap();
            assert!(matches!(Key::read(&key), Err(SecretError::Permissions(_))));
        }
        std::fs::set_permissions(&key, PermissionsExt::from_mode(0o400)).unwrap();
        assert!(Key::read(&key).is_ok());
    }

    const TABLE: &str = "iam.totp";
    const ROW: Uuid = Uuid::from_u128(1);

    fn key(id: &str, byte: u8) -> Key {
        Key::parse(&format!("{id}:{}", BASE64.encode([byte; 32]))).unwrap()
    }

    #[test]
    fn values_open_only_in_their_row() {
        let key = key("k1", 1);
        let sealed = key.seal_value(TABLE, ROW, b"geheim").unwrap();
        assert_eq!(sealed.key_id, "k1");
        assert!(!sealed.ciphertext.windows(6).any(|w| w == b"geheim"));
        let opened = key.open_value(TABLE, ROW, &sealed).unwrap();
        assert_eq!(opened.as_slice(), b"geheim");
        for (table, row) in [
            (TABLE, Uuid::from_u128(2)),
            ("iam.passkeys", ROW),
            ("geocoder.totp", ROW),
        ] {
            let foreign = key.open_value(table, row, &sealed);
            assert!(matches!(foreign, Err(SecretError::Decrypt(_))), "{table}");
        }
        // Derselbe Wert sieht jedes Mal anders aus.
        assert_ne!(key.seal_value(TABLE, ROW, b"geheim").unwrap(), sealed);
        for table in ["totp", "iam.", ".totp", "iam.a/b", "iam.a.b"] {
            let refused = key.seal_value(table, ROW, b"x");
            assert!(matches!(refused, Err(SecretError::Name)), "{table}");
        }
    }

    #[test]
    fn values_need_their_key() {
        let sealed = key("k1", 1).seal_value(TABLE, ROW, b"geheim").unwrap();
        assert!(matches!(
            key("k1", 2).open_value(TABLE, ROW, &sealed),
            Err(SecretError::Decrypt(_))
        ));
        assert!(matches!(
            key("k2", 1).open_value(TABLE, ROW, &sealed),
            Err(SecretError::WrongKeyId)
        ));
    }

    #[test]
    fn changed_values_do_not_open() {
        let key = key("k1", 1);
        let sealed = key.seal_value(TABLE, ROW, b"geheim").unwrap();
        for at in [0, NONCE_LEN, sealed.ciphertext.len() - 1] {
            let mut changed = sealed.clone();
            changed.ciphertext[at] ^= 1;
            assert!(key.open_value(TABLE, ROW, &changed).is_err(), "{at}");
        }
        for len in [0, NONCE_LEN - 1, NONCE_LEN, NONCE_LEN + 15] {
            let mut short = sealed.clone();
            short.ciphertext.truncate(len);
            let error = key.open_value(TABLE, ROW, &short).unwrap_err();
            assert_eq!(
                error.to_string(),
                "Eintrag iam.totp lässt sich nicht entschlüsseln"
            );
        }
    }

    #[test]
    fn debug_and_errors_hide_content() {
        let secrets = open_vector(|_| {}).unwrap();
        let shown = format!("{:?}", secrets.key);
        assert_eq!(shown, "Key { id: \"test1\", .. }");
        let error = Key::parse("k1:c2VjcmV0").unwrap_err().to_string();
        assert!(!error.contains("c2VjcmV0"));
    }
}
