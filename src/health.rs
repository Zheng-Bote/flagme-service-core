//! gRPC Health über Unix-Sockets.

use tokio::time::timeout_at;
use tonic_health::pb::HealthCheckRequest;
use tonic_health::pb::health_check_response::ServingStatus;
use tonic_health::pb::health_client::HealthClient;

use crate::client::Channel;
use crate::context;

pub use tonic_health::ServingStatus as Serving;
pub use tonic_health::server::{HealthReporter, health_reporter};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Healthy,
    Unhealthy,
    /// Der Service hat nicht oder nicht verwertbar geantwortet.
    Unreachable,
}

/// Fragt einen Health-Eintrag ab, höchstens bis zum Ende der Restzeit; `name` stammt aus `contracts::health`.
pub async fn check(channel: Channel, name: &str) -> Status {
    let mut client = HealthClient::new(channel);
    let request = HealthCheckRequest {
        service: name.to_owned(),
    };
    // Die Client-Schicht misst nur bis zu den Headern; hier zählt die ganze Antwort.
    match timeout_at(context::deadline(), client.check(request)).await {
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
    use crate::client::channel;
    use std::time::Duration;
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
        let channel = channel(path.clone(), "api");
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
        let checked = context::limit(Duration::from_millis(300), check(channel(path, "api"), ""));
        assert_eq!(checked.await, Status::Unreachable);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    /// Header sofort, danach nichts mehr.
    #[tokio::test]
    async fn peer_stalling_after_the_headers_does_not_block() {
        use http_body_util::{BodyExt as _, Empty};
        use tonic::body::Body;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (_reporter, health) = health_reporter();
        let stall = tower::layer::layer_fn(|_| {
            tower::service_fn(|_: http::Request<Body>| async {
                let body = Empty::<bytes::Bytes>::new().with_trailers(std::future::pending());
                let mut response = http::Response::new(Body::new(body));
                response.headers_mut().insert(
                    http::header::CONTENT_TYPE,
                    http::HeaderValue::from_static("application/grpc"),
                );
                Ok::<_, std::convert::Infallible>(response)
            })
        });
        tokio::spawn(
            tonic::transport::Server::builder()
                .layer(stall)
                .add_service(health)
                .serve_with_incoming(UnixListenerStream::new(listener)),
        );
        let checked = context::limit(Duration::from_millis(300), check(channel(path, "api"), ""));
        let status = tokio::time::timeout(Duration::from_secs(2), checked).await;
        assert_eq!(status, Ok(Status::Unreachable));
    }
}
