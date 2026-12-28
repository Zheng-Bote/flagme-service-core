//! Legt Schlüssel an und versiegelt Geheimnisse (AD-26).
//!
//! Der Klartext kommt nur aus einer verdeckten Eingabe am Terminal, nie aus
//! Argumenten, Umgebung oder Dateien.

use std::path::Path;
use std::process::ExitCode;

use service_core::secrets::{Key, Secrets};
use zeroize::Zeroizing;

const USAGE: &str = "Aufruf:
  flagme-config keygen <schlüsseldatei> <key_id>
  flagme-config seal   <schlüsseldatei> <geheimnisdatei> <service> <eintrag>
  flagme-config check  <schlüsseldatei> <geheimnisdatei> <service> <eintrag>";

fn seal(key: &str, file: &str, service: &str, entry: &str) -> Result<(), String> {
    let text = |e: service_core::secrets::SecretError| e.to_string();
    let path = Path::new(file);
    let key = Key::read(Path::new(key)).map_err(text)?;
    let mut secrets = if path.try_exists().map_err(|e| e.to_string())? {
        Secrets::open(path, key, service)
    } else {
        Secrets::new(key, service)
    }
    .map_err(text)?;
    if !Secrets::is_name(entry) {
        return Err("Name des Eintrags ungültig".into());
    }
    let prompt = |label: &str| {
        rpassword::prompt_password(format!("{label} {service}/{entry}: "))
            .map(Zeroizing::new)
            .map_err(|e| format!("Eingabe nicht möglich: {e}"))
    };
    let first = prompt("Wert für")?;
    if first.is_empty() {
        return Err("Leere Eingabe, nichts geändert".into());
    }
    if *first != *prompt("Wiederholen")? {
        return Err("Eingaben verschieden, nichts geändert".into());
    }
    secrets.seal(entry, &first).map_err(text)?;
    secrets.save(path).map_err(text)
}

fn run(args: &[&str]) -> Result<(), String> {
    match args {
        ["keygen", file, id] => Key::create(Path::new(file), id).map_err(|e| e.to_string()),
        ["seal", key, file, service, entry] => seal(key, file, service, entry),
        ["check", key, file, service, entry] => Key::read(Path::new(key))
            .and_then(|key| Secrets::open(Path::new(file), key, service))
            .and_then(|secrets| secrets.get(entry))
            .map(drop)
            .map_err(|e| e.to_string()),
        _ => Err(USAGE.into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
