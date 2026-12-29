//! JSON-Logs nach stdout, von dort nimmt sie journald.
//!
//! Einträge enthalten nur IDs, Codes und Zähler (AD-44). Deshalb schreiben ohne
//! `RUST_LOG` nur die eigenen Crates; fremde Meldungen können Inhalte nennen.

use std::fmt::{Debug, Display};
use std::process::ExitCode;

use serde_json::{Map, Value};
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::{FormatTime as _, SystemTime};
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::registry::LookupSpan;

use crate::context;

const DEFAULT_FILTER: &str = "off,flagme=info,service_core=info";

/// Einmal zu Beginn von `main`.
pub fn init(service: &'static str) {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| DEFAULT_FILTER.into()),
        )
        .event_format(JsonLine { service })
        .init();
}

/// Ende von `main`: Auch der Grund eines Abbruchs ist ein Logeintrag.
pub fn exit<E: Display>(result: Result<(), E>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // `{:#}` nennt bei anyhow die ganze Kette der Ursachen.
            tracing::error!(error = %format_args!("{error:#}"), "abgebrochen");
            ExitCode::FAILURE
        }
    }
}

struct JsonLine {
    service: &'static str,
}

#[derive(Default)]
struct Fields(Map<String, Value>);

impl Fields {
    fn set(&mut self, name: &str, value: impl Into<Value>) {
        self.0.insert(name.to_owned(), value.into());
    }
}

impl Visit for Fields {
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.set(field.name(), value);
    }
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.set(field.name(), value);
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.set(field.name(), value);
    }
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.set(field.name(), value);
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        self.set(field.name(), value);
    }
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.set(field.name(), format!("{value:?}"));
    }
}

impl<S, N> FormatEvent<S, N> for JsonLine
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> std::fmt::Result {
        let mut ts = String::new();
        SystemTime.format_time(&mut Writer::new(&mut ts))?;
        let mut fields = Fields::default();
        event.record(&mut fields);
        // Zuletzt, damit kein Feld eines Eintrags sie überschreibt.
        fields.set("ts", ts);
        fields.set("level", event.metadata().level().as_str());
        fields.set("service", self.service);
        fields.set("requestId", context::request_id().map(|id| id.to_string()));
        writeln!(writer, "{}", Value::Object(fields.0))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::{Arc, Mutex, OnceLock};
    use tracing::subscriber::DefaultGuard;

    /// Fängt die Einträge des Tests auf.
    #[derive(Clone, Default)]
    pub(crate) struct Captured(Arc<Mutex<Vec<u8>>>);

    impl Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Captured {
        /// Gilt für den aktuellen Thread, bis der Rückgabewert fällt.
        pub(crate) fn start() -> (Self, DefaultGuard) {
            // Gibt es nur einen Empfänger, fragt tracing den Thread, der eine Meldung zuerst
            // auslöst. Das kann ein anderer Test sein, und sie bliebe überall abgeschaltet.
            static SECOND: OnceLock<tracing::Dispatch> = OnceLock::new();
            SECOND.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
            let captured = Self::default();
            let writer = captured.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_env_filter(DEFAULT_FILTER)
                .event_format(JsonLine { service: "test" })
                .with_writer(move || writer.clone())
                .finish();
            (captured, tracing::subscriber::set_default(subscriber))
        }

        pub(crate) fn lines(&self) -> Vec<Value> {
            let bytes = self.0.lock().unwrap().clone();
            String::from_utf8(bytes)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }
    }

    #[tokio::test]
    async fn entries_carry_the_common_fields() {
        let (captured, _guard) = Captured::start();
        let id = uuid::Uuid::from_u128(1);
        context::scope(id, context::deadline(), async {
            // Ein eigenes Feld darf die gemeinsamen nicht verdecken.
            tracing::warn!(service = "falsch", count = 3, "Zeile\n\"zwei\"");
        })
        .await;
        tracing::info!("ohne Aufruf");
        tracing::error!(target: "webauthn_rs_core", "fremde Meldung");

        let lines = captured.lines();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["service"], "test");
        assert_eq!(lines[0]["level"], "WARN");
        assert_eq!(lines[0]["requestId"], id.to_string());
        assert_eq!(lines[0]["count"], 3);
        assert_eq!(lines[0]["message"], "Zeile\n\"zwei\"");
        assert!(lines[0]["ts"].as_str().unwrap().ends_with('Z'));
        assert_eq!(lines[1]["requestId"], Value::Null);
    }

    #[test]
    fn a_failed_start_is_logged() {
        let (captured, _guard) = Captured::start();
        assert_eq!(exit::<&str>(Ok(())), ExitCode::SUCCESS);
        assert_eq!(exit(Err("kaputt")), ExitCode::FAILURE);
        assert_eq!(captured.lines()[0]["error"], "kaputt");
    }
}
