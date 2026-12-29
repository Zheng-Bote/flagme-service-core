//! Verbindung zu einem anderen Service: gibt Restzeit und Request-ID weiter (AD-11).

use std::error::Error;
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context as Task, Poll};

use http::{HeaderValue, Request, Response};
use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;
use tokio::time::{Instant, timeout_at};
use tonic::body::Body;
use tonic::transport::{Endpoint, Uri};
use tonic::{Status, TimeoutExpired};
use tower::{Service, ServiceExt as _};

use crate::context;

pub(crate) const REQUEST_ID: &str = "x-request-id";
pub(crate) const GRPC_TIMEOUT: &str = "grpc-timeout";

/// Kanal für die erzeugten Clients.
#[derive(Debug, Clone)]
pub struct Channel {
    inner: tonic::transport::Channel,
    #[cfg(target_os = "macos")]
    service: &'static str,
}

/// Verbindung zum Socket eines Service; baut sich bei Bedarf auf und nach Abbruch neu
/// auf. `service` ist der Name des Aufrufers. Unter Linux zählt er nicht, dort erkennt
/// ihn der Empfänger am Unix-User.
#[must_use]
pub fn channel(path: PathBuf, service: &'static str) -> Channel {
    #[cfg(not(target_os = "macos"))]
    let _ = service;
    // Die Adresse ist nur Platzhalter, verbunden wird immer mit dem Socket.
    let inner = Endpoint::from_static("http://uds.invalid").connect_with_connector_lazy(
        tower::service_fn(move |_: Uri| {
            let path = path.clone();
            async move { UnixStream::connect(path).await.map(TokioIo::new) }
        }),
    );
    Channel {
        inner,
        #[cfg(target_os = "macos")]
        service,
    }
}

/// `grpc-timeout` hat höchstens acht Ziffern; abgerundet, damit der Empfänger nie
/// mehr Zeit bekommt, als der Aufrufer hat.
fn encode_timeout(deadline: Instant) -> Option<HeaderValue> {
    const MAX: u128 = 99_999_999;
    let left = deadline.checked_duration_since(Instant::now())?;
    let text = match (left.as_micros(), left.as_millis()) {
        (0, _) => return None,
        (micros @ 1..=MAX, _) => format!("{micros}u"),
        (_, millis @ 0..=MAX) => format!("{millis}m"),
        _ => format!("{}S", u128::from(left.as_secs()).min(MAX)),
    };
    HeaderValue::try_from(text).ok()
}

fn expired() -> Status {
    Status::deadline_exceeded("Zeit abgelaufen")
}

/// tonic misst dieselbe Zeit und meldet ihren Ablauf als `CANCELLED`.
fn from_transport(error: tonic::transport::Error) -> Status {
    let mut source: Option<&(dyn Error + 'static)> = Some(&error);
    while let Some(current) = source {
        if current.is::<TimeoutExpired>() {
            return expired();
        }
        source = current.source();
    }
    Status::from_error(error.into())
}

impl Service<Request<Body>> for Channel {
    type Response = Response<Body>;
    type Error = Status;
    type Future = Pin<Box<dyn Future<Output = Result<Response<Body>, Status>> + Send>>;

    /// Gewartet wird erst in `call`, wo das Zeitlimit gilt.
    fn poll_ready(&mut self, _: &mut Task<'_>) -> Poll<Result<(), Status>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, mut request: Request<Body>) -> Self::Future {
        let mut inner = self.inner.clone();
        let deadline = context::deadline();
        let headers = request.headers_mut();
        if let Some(id) = context::request_id()
            && let Ok(id) = HeaderValue::try_from(id.to_string())
        {
            headers.insert(REQUEST_ID, id);
        }
        #[cfg(target_os = "macos")]
        headers.insert(
            crate::caller::HEADER,
            HeaderValue::from_static(self.service),
        );
        Box::pin(async move {
            let answer = timeout_at(deadline, async {
                let inner = inner.ready().await.map_err(from_transport)?;
                let left = encode_timeout(deadline).ok_or_else(expired)?;
                request.headers_mut().insert(GRPC_TIMEOUT, left);
                inner.call(request).await.map_err(from_transport)
            });
            answer.await.unwrap_or_else(|_| Err(expired()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn timeouts_fit_into_eight_digits() {
        for (left, text) in [
            (Duration::from_micros(1), Some("1u")),
            (Duration::from_secs(5), Some("5000000u")),
            (Duration::from_secs(100), Some("100000m")),
            (Duration::from_secs(200_000), Some("200000S")),
            (Duration::from_nanos(999), None),
            (Duration::ZERO, None),
        ] {
            let header = encode_timeout(Instant::now() + left);
            assert_eq!(header.as_ref().map(|h| h.to_str().unwrap()), text);
        }
        let past = Instant::now();
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(encode_timeout(past), None);
    }
}
