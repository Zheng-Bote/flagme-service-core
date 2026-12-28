//! gRPC Health über Unix-Sockets.

use std::path::PathBuf;
use std::time::Duration;

use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;
use tonic::transport::{Channel, Endpoint, Uri};
use tonic_health::pb::HealthCheckRequest;
use tonic_health::pb::health_check_response::ServingStatus;
use tonic_health::pb::health_client::HealthClient;

pub use tonic_health::ServingStatus as Serving;
pub use tonic_health::server::{HealthReporter, health_reporter};

/// Obergrenze einer Health-Abfrage, damit `/health` nie hängt.
const CHECK_TIMEOUT: Duration = Duration::from_secs(2);

/// Obergrenze je Aufruf, bis Deadlines aus dem Leistungsbudget kommen (AD-11).
const CALL_TIMEOUT: Duration = Duration::from_secs(10);

/// Verbindung zu einem Service; baut sich bei Bedarf auf und nach Abbruch neu auf.
#[must_use]
pub fn uds_channel(path: PathBuf) -> Channel {
    // Die Adresse ist nur Platzhalter, verbunden wird immer mit dem Socket.
    Endpoint::from_static("http://uds.invalid")
        .timeout(CALL_TIMEOUT)
        .connect_with_connector_lazy(tower::service_fn(move |_: Uri| {
            let path = path.clone();
            async move { UnixStream::connect(path).await.map(TokioIo::new) }
        }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Healthy,
    Unhealthy,
    /// Der Service hat nicht oder nicht verwertbar geantwortet.
    Unreachable,
}

/// Fragt einen Health-Eintrag ab; `name` stammt aus `contracts::health`.
pub async fn check(channel: Channel, name: &str) -> Status {
    let mut client = HealthClient::new(channel);
    let request = HealthCheckRequest {
        service: name.to_owned(),
    };
    match tokio::time::timeout(CHECK_TIMEOUT, client.check(request)).await {
        Ok(Ok(response)) => match response.into_inner().status() {
            ServingStatus::Serving => Status::Healthy,
            ServingStatus::NotServing => Status::Unhealthy,
            ServingStatus::Unknown | ServingStatus::ServiceUnknown => Status::Unreachable,
        },
        Ok(Err(_)) | Err(_) => Status::Unreachable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;
    use tokio::runtime::Runtime;
    use tokio_stream::wrappers::UnixListenerStream;

    /// Eigene Laufzeit, damit beim Beenden auch offene Verbindungen wegfallen.
    fn serve(path: &std::path::Path) -> (HealthReporter, Runtime) {
        let _ = std::fs::remove_file(path);
        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (reporter, service) = health_reporter();
        let runtime = Runtime::new().unwrap();
        runtime.spawn(async move {
            let listener = UnixListener::from_std(listener).unwrap();
            tonic::transport::Server::builder()
                .add_service(service)
                .serve_with_incoming(UnixListenerStream::new(listener))
                .await
                .unwrap();
        });
        (reporter, runtime)
    }

    async fn eventually(channel: &Channel, expected: Status) -> Status {
        let mut last = check(channel.clone(), "db").await;
        for _ in 0..20 {
            if last == expected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            last = check(channel.clone(), "db").await;
        }
        last
    }

    #[tokio::test]
    async fn reports_status_and_reconnects() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        let channel = uds_channel(path.clone());
        assert_eq!(check(channel.clone(), "db").await, Status::Unreachable);

        let (reporter, runtime) = serve(&path);
        reporter.set_service_status("db", Serving::NotServing).await;
        assert_eq!(check(channel.clone(), "db").await, Status::Unhealthy);
        reporter.set_service_status("db", Serving::Serving).await;
        assert_eq!(check(channel.clone(), "db").await, Status::Healthy);
        assert_eq!(check(channel.clone(), "x").await, Status::Unreachable);

        runtime.shutdown_background();
        assert_eq!(
            eventually(&channel, Status::Unreachable).await,
            Status::Unreachable
        );
        let (reporter, runtime) = serve(&path);
        reporter.set_service_status("db", Serving::Serving).await;
        assert_eq!(eventually(&channel, Status::Healthy).await, Status::Healthy);
        runtime.shutdown_background();
    }

    #[tokio::test]
    async fn silent_peer_does_not_block() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        let _listener = UnixListener::bind(&path).unwrap();
        let started = std::time::Instant::now();
        assert_eq!(check(uds_channel(path), "").await, Status::Unreachable);
        assert!(started.elapsed() < Duration::from_secs(4));
    }
}
