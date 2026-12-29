//! Restzeit und Request-ID des laufenden Aufrufs (AD-11).
//!
//! Beide liegen in einer `task_local`: Kein Handler muss sie durchreichen, und kein
//! Aufruf kann sie vergessen. Mit `tokio::spawn` gestartete Arbeit erbt sie nicht.

use std::time::Duration;

use tokio::time::Instant;
use uuid::Uuid;

/// Gilt, wo kein Aufruf eine Zeit vorgibt.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// Länge der Schreibweise mit Bindestrichen, der einzigen im Vertrag.
const UUID_LEN: usize = 36;

#[derive(Debug, Clone, Copy)]
struct Context {
    request_id: Option<Uuid>,
    deadline: Instant,
}

tokio::task_local! {
    static CURRENT: Context;
}

fn current() -> Option<Context> {
    CURRENT.try_with(|c| *c).ok()
}

/// Zeitpunkt in `budget`; ein Wert jenseits der Uhr gilt wie der Standardwert.
pub(crate) fn deadline_in(budget: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(budget).unwrap_or(now + DEFAULT_TIMEOUT)
}

/// Beginnt einen Aufruf mit dieser Request-ID, der bis `deadline` fertig sein muss.
/// Setzt nur die Vorgabe; abbrechen muss, wer wartet (`client`, `server`, `db`).
///
/// Nicht `async`, damit die Vorgaben auch gelten, wenn `work` ungestartet verworfen wird.
pub fn scope<F: Future>(
    request_id: Uuid,
    deadline: Instant,
    work: F,
) -> impl Future<Output = F::Output> {
    let context = Context {
        request_id: Some(request_id),
        deadline,
    };
    CURRENT.scope(context, work)
}

/// Verkürzt die Restzeit für `work` auf höchstens `budget`, verlängert sie aber nie.
/// Außerhalb eines Aufrufs gilt `budget` selbst.
pub async fn limit<F: Future>(budget: Duration, work: F) -> F::Output {
    let deadline = deadline_in(budget);
    let context = match current() {
        Some(c) => Context {
            deadline: c.deadline.min(deadline),
            ..c
        },
        None => Context {
            request_id: None,
            deadline,
        },
    };
    CURRENT.scope(context, work).await
}

/// `None` außerhalb eines Aufrufs.
#[must_use]
pub fn request_id() -> Option<Uuid> {
    current()?.request_id
}

/// Ende der Zeit des Aufrufs, außerhalb eines Aufrufs der Standardwert ab jetzt.
#[must_use]
pub fn deadline() -> Instant {
    current().map_or_else(|| deadline_in(DEFAULT_TIMEOUT), |c| c.deadline)
}

/// Übernimmt eine fremde Request-ID nur in der Schreibweise des Vertrags, damit
/// nichts anderes ins Log gelangt.
#[must_use]
pub fn parse_request_id(value: &[u8]) -> Option<Uuid> {
    (value.len() == UUID_LEN)
        .then(|| Uuid::try_parse_ascii(value).ok())
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: Uuid = Uuid::from_u128(7);

    #[tokio::test(start_paused = true)]
    async fn limits_only_shorten() {
        assert_eq!(request_id(), None);
        assert_eq!(deadline(), Instant::now() + DEFAULT_TIMEOUT);
        let end = Instant::now() + Duration::from_secs(3);
        scope(ID, end, async {
            assert_eq!((request_id(), deadline()), (Some(ID), end));
            limit(Duration::from_secs(9), async {
                assert_eq!((request_id(), deadline()), (Some(ID), end));
            })
            .await;
            limit(Duration::from_secs(1), async {
                assert_eq!(deadline(), Instant::now() + Duration::from_secs(1));
            })
            .await;
            assert_eq!(deadline(), end);
        })
        .await;
        limit(Duration::from_secs(9), async {
            assert_eq!(request_id(), None);
            assert_eq!(deadline(), Instant::now() + Duration::from_secs(9));
        })
        .await;
    }

    #[test]
    fn foreign_request_ids_must_be_plain_uuids() {
        let id = "0f8fad5b-d9cb-469f-a165-70867728950e";
        assert_eq!(
            parse_request_id(id.as_bytes()).map(|i| i.to_string()),
            Some(id.into())
        );
        for bad in ["", "abc", &id.replace('-', ""), &format!("{{{id}}}")] {
            assert_eq!(parse_request_id(bad.as_bytes()), None);
        }
    }
}
