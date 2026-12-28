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

/// Verbindung zu einem Service; baut sich bei Bedarf auf und nach Abbruch neu auf.
#[must_use]
pub fn uds_channel(path: PathBuf) -> Channel {
    // Die Adresse ist nur Platzhalter, verbunden wird immer mit dem Socket.
    Endpoint::from_static("http://uds.invalid").connect_with_connector_lazy(tower::service_fn(
        move |_: Uri| {
            let path = path.clone();
            async move { UnixStream::connect(path).await.map(TokioIo::new) }
        },
    ))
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
    use tokio_stream::wrappers::UnixListenerStream;

    async fn serve(path: &std::path::Path) -> (HealthReporter, tokio::task::JoinHandle<()>) {
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path).unwrap();
        let (reporter, service) = health_reporter();
        let task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(service)
                .serve_with_incoming(UnixListenerStream::new(listener))
                .await
                .unwrap();
        });
        (reporter, task)
    }

    #[tokio::test]
    async fn reports_status_and_reconnects() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        let channel = uds_channel(path.clone());
        assert_eq!(check(channel.clone(), "db").await, Status::Unreachable);

        let (reporter, task) = serve(&path).await;
        reporter.set_service_status("db", Serving::NotServing).await;
        assert_eq!(check(channel.clone(), "db").await, Status::Unhealthy);
        reporter.set_service_status("db", Serving::Serving).await;
        assert_eq!(check(channel.clone(), "db").await, Status::Healthy);
        assert_eq!(check(channel.clone(), "x").await, Status::Unreachable);

        task.abort();
        let _ = task.await;
        let (reporter, _task) = serve(&path).await;
        reporter.set_service_status("db", Serving::Serving).await;
        // Der erste Aufruf darf den Abbruch bemerken, danach muss die Verbindung stehen.
        let _ = check(channel.clone(), "db").await;
        assert_eq!(check(channel, "db").await, Status::Healthy);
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
