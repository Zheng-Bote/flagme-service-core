//! Schicht vor allen gRPC-Methoden eines Service (AD-11, AD-38).
//!
//! Sie weist ab, was `access.yaml` nicht ausdrücklich erlaubt, begrenzt die Zeit,
//! macht Restzeit und Request-ID für [`context`] sichtbar und schreibt je Aufruf
//! einen Logeintrag.

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as Task, Poll};
use std::time::Duration;

use flagme_contracts::access::AccessList;
use http::{HeaderMap, Request, Response};
use serde::Deserialize;
use tokio::time::{Instant, timeout_at};
use tonic::body::Body;
use tonic::{Code, Status};
use tower::{Layer, Service};
use uuid::Uuid;

use crate::caller::{Caller, CallerError, Callers};
use crate::client::{GRPC_TIMEOUT, REQUEST_ID};
use crate::context;

/// tonic bricht nach derselben Zeit selbst ab und meldet dann `CANCELLED`. Mit diesem
/// Vorsprung kommt die Antwort immer von hier.
const HEAD_START: Duration = Duration::from_millis(5);

/// Methoden, die laufend abgefragt werden und sonst das Log füllen.
const HEALTH_PREFIX: &str = "grpc.health.v1.Health/";

/// Einstellung `default_timeout_ms`: gilt für Aufrufe ohne `grpc-timeout`.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(transparent)]
pub struct DefaultTimeout(NonZeroU32);

impl DefaultTimeout {
    fn duration(this: Option<Self>) -> Duration {
        this.map_or(context::DEFAULT_TIMEOUT, |ms| {
            Duration::from_millis(ms.0.get().into())
        })
    }
}

struct Policy {
    access: HashMap<&'static str, Vec<&'static str>>,
    callers: Callers,
    default_timeout: Duration,
}

/// Für [`tonic::transport::Server::layer`].
#[derive(Clone)]
pub struct CallLayer(Arc<Policy>);

/// Scheitert, wenn ein erlaubter Aufrufer nicht erkennbar ist; der Service startet dann nicht.
pub fn layer(
    access: AccessList,
    default_timeout: Option<DefaultTimeout>,
) -> Result<CallLayer, CallerError> {
    let access: HashMap<_, _> = access.rules().collect();
    let mut names: Vec<&'static str> = access.values().flatten().copied().collect();
    names.sort_unstable();
    names.dedup();
    Ok(CallLayer(Arc::new(Policy {
        access,
        callers: Callers::load(&names)?,
        default_timeout: DefaultTimeout::duration(default_timeout),
    })))
}

impl<S> Layer<S> for CallLayer {
    type Service = CallService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        CallService {
            policy: Arc::clone(&self.0),
            inner,
        }
    }
}

#[derive(Clone)]
pub struct CallService<S> {
    policy: Arc<Policy>,
    inner: S,
}

/// `None` auch bei unlesbarem Wert: Dann gilt der Standardwert.
fn requested_timeout(headers: &HeaderMap) -> Option<Duration> {
    let value = headers.get(GRPC_TIMEOUT)?.to_str().ok()?;
    let (digits, unit) = value.split_at_checked(value.len().checked_sub(1)?)?;
    if digits.len() > 8 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let count: u64 = digits.parse().ok()?;
    Some(match unit {
        "H" => Duration::from_secs(count * 3600),
        "M" => Duration::from_secs(count * 60),
        "S" => Duration::from_secs(count),
        "m" => Duration::from_millis(count),
        "u" => Duration::from_micros(count),
        "n" => Duration::from_nanos(count),
        _ => return None,
    })
}

/// Schreibt den Logeintrag beim Verwerfen, also auch, wenn der Aufrufer vorher aufgibt.
struct CallLog {
    /// Nur Namen aus `access.yaml`; ein fremder könnte beliebigen Text enthalten.
    method: Option<&'static str>,
    caller: Option<Caller>,
    started: Instant,
    code: Code,
}

impl CallLog {
    fn ends_with(&mut self, code: Code) {
        self.code = code;
    }
}

impl Drop for CallLog {
    fn drop(&mut self) {
        let method = self.method.unwrap_or("unbekannt");
        let caller = self.caller.map_or("unbekannt", Caller::name);
        let code = self.code;
        let ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        if code == Code::PermissionDenied {
            tracing::warn!(method, caller, ?code, ms, "Aufruf");
        } else if method.starts_with(HEALTH_PREFIX) {
            tracing::debug!(method, caller, ?code, ms, "Aufruf");
        } else {
            tracing::info!(method, caller, ?code, ms, "Aufruf");
        }
    }
}

/// Ein Fehler vor der ersten Nachricht steht in den Headern; ohne Eintrag lief der
/// Handler durch.
fn code_of(response: &Response<Body>) -> Code {
    response
        .headers()
        .get(Status::GRPC_STATUS)
        .map_or(Code::Ok, |code| Code::from_bytes(code.as_bytes()))
}

impl<S> Service<Request<Body>> for CallService<S>
where
    S: Service<Request<Body>, Response = Response<Body>> + Clone + Send + 'static,
    S::Future: Send,
    S::Error: Send,
{
    type Response = Response<Body>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Response<Body>, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Task<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: Request<Body>) -> Self::Future {
        // Sofort, nicht erst beim ersten Abfragen: tonics eigene Uhr startet danach.
        let started = Instant::now();
        let deadline = requested_timeout(request.headers()).map_or_else(
            || context::deadline_in(self.policy.default_timeout),
            |asked| context::deadline_in(asked.saturating_sub(HEAD_START)),
        );
        let request_id = request
            .headers()
            .get(REQUEST_ID)
            .and_then(|id| context::parse_request_id(id.as_bytes()))
            .unwrap_or_else(Uuid::now_v7);

        let path = request.uri().path().strip_prefix('/').unwrap_or_default();
        let rule = self.policy.access.get_key_value(path);
        let caller = self.policy.callers.identify(&request);
        let allowed = match (rule, caller) {
            (Some((_, allowed)), Some(caller)) => allowed.contains(&caller.name()),
            _ => false,
        };
        let mut log = CallLog {
            method: rule.map(|(method, _)| *method),
            caller,
            started,
            code: Code::Cancelled,
        };
        if let Some(caller) = caller {
            request.extensions_mut().insert(caller);
        }

        // Der bereite Dienst ist `self.inner`, nicht seine Kopie.
        let next = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, next);
        Box::pin(context::scope(request_id, deadline, async move {
            let refuse = |log: &mut CallLog, status: Status| {
                log.ends_with(status.code());
                Ok(status.into_http())
            };
            if !allowed {
                return refuse(&mut log, Status::permission_denied("nicht erlaubt"));
            }
            // Eine schon abgelaufene Zeit darf den Handler nicht mehr anstoßen.
            if deadline <= Instant::now() {
                return refuse(&mut log, Status::deadline_exceeded("Zeit abgelaufen"));
            }
            let Ok(result) = timeout_at(deadline, inner.call(request)).await else {
                return refuse(&mut log, Status::deadline_exceeded("Zeit abgelaufen"));
            };
            log.ends_with(result.as_ref().map_or(Code::Unknown, code_of));
            result
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{Channel, channel};
    use crate::logging::tests::Captured;
    use flagme_contracts::access;
    use flagme_contracts::webauthn::v1::webauthn_service_client::WebauthnServiceClient;
    use flagme_contracts::webauthn::v1::webauthn_service_server::{
        WebauthnService, WebauthnServiceServer,
    };
    use flagme_contracts::webauthn::v1::{
        FinishAuthenticationRequest, FinishAuthenticationResponse, FinishRegistrationRequest,
        FinishRegistrationResponse, StartAuthenticationRequest, StartAuthenticationResponse,
        StartRegistrationRequest, StartRegistrationResponse,
    };
    use std::path::Path;
    use std::sync::Mutex;
    use tokio::net::UnixListener;
    use tokio_stream::wrappers::UnixListenerStream;
    use tonic::transport::Server;
    use tonic_health::pb::HealthCheckRequest;
    use tonic_health::pb::health_client::HealthClient;

    type Seen = (Option<Uuid>, Duration, Option<Caller>);

    /// Merkt sich, was der Handler sieht. `next` ruft denselben Dienst eine Ebene tiefer.
    #[derive(Default, Clone)]
    struct Fake {
        seen: Arc<Mutex<Vec<Seen>>>,
        delay: Duration,
        next: Option<Channel>,
    }

    #[tonic::async_trait]
    impl WebauthnService for Fake {
        async fn start_authentication(
            &self,
            request: tonic::Request<StartAuthenticationRequest>,
        ) -> Result<tonic::Response<StartAuthenticationResponse>, Status> {
            let left = context::deadline() - Instant::now();
            let caller = request.extensions().get::<Caller>().copied();
            self.seen
                .lock()
                .unwrap()
                .push((context::request_id(), left, caller));
            tokio::time::sleep(self.delay).await;
            if let Some(next) = &self.next {
                return start(next).await.map(tonic::Response::new);
            }
            Ok(tonic::Response::new(StartAuthenticationResponse::default()))
        }
        async fn start_registration(
            &self,
            _: tonic::Request<StartRegistrationRequest>,
        ) -> Result<tonic::Response<StartRegistrationResponse>, Status> {
            Err(Status::internal("x"))
        }
        async fn finish_registration(
            &self,
            _: tonic::Request<FinishRegistrationRequest>,
        ) -> Result<tonic::Response<FinishRegistrationResponse>, Status> {
            Err(Status::internal("x"))
        }
        async fn finish_authentication(
            &self,
            _: tonic::Request<FinishAuthenticationRequest>,
        ) -> Result<tonic::Response<FinishAuthenticationResponse>, Status> {
            Err(Status::internal("x"))
        }
    }

    async fn start(channel: &Channel) -> Result<StartAuthenticationResponse, Status> {
        WebauthnServiceClient::new(channel.clone())
            .start_authentication(StartAuthenticationRequest {})
            .await
            .map(tonic::Response::into_inner)
    }

    fn policy(callers: Callers) -> CallLayer {
        CallLayer(Arc::new(Policy {
            access: access::WEBAUTHN.rules().collect(),
            callers,
            default_timeout: Duration::from_secs(3),
        }))
    }

    /// Dienst, für den dieser Prozess der Service `me` ist.
    fn serve(path: &Path, me: &'static str, fake: Fake) -> Channel {
        serve_with(path, policy(Callers::this_process_is(me)), me, fake)
    }

    fn serve_with(path: &Path, layer: CallLayer, me: &'static str, fake: Fake) -> Channel {
        let listener = UnixListener::bind(path).unwrap();
        let (_, health) = tonic_health::server::health_reporter();
        tokio::spawn(
            Server::builder()
                .layer(layer)
                .add_service(health)
                .add_service(WebauthnServiceServer::new(fake))
                .serve_with_incoming(UnixListenerStream::new(listener)),
        );
        channel(path.to_owned(), me)
    }

    fn dir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[tokio::test]
    async fn only_listed_methods_and_callers_pass() {
        let dir = dir();
        let (iam, api, web) = (Fake::default(), Fake::default(), Fake::default());
        let from_iam = serve(&dir.path().join("a"), "iam", iam.clone());
        let from_api = serve(&dir.path().join("b"), "api", api.clone());
        let from_web = serve(&dir.path().join("c"), "web", web.clone());

        assert!(start(&from_iam).await.is_ok());
        assert_eq!(iam.seen.lock().unwrap()[0].2, Some(Caller("iam")));
        for (channel, fake) in [(&from_api, api), (&from_web, web)] {
            let denied = start(channel).await.unwrap_err();
            assert_eq!(denied.code(), Code::PermissionDenied);
            assert!(fake.seen.lock().unwrap().is_empty(), "Handler lief");
        }

        let health = |channel: &Channel| {
            let mut client = HealthClient::new(channel.clone());
            async move { client.check(HealthCheckRequest::default()).await }
        };
        assert!(health(&from_api).await.is_ok());
        let denied = health(&from_web).await.unwrap_err();
        assert_eq!(denied.code(), Code::PermissionDenied);
        // Nicht in der Liste, obwohl der Dienst sie anbietet.
        let watch = HealthClient::new(from_iam)
            .watch(HealthCheckRequest::default())
            .await;
        assert_eq!(watch.unwrap_err().code(), Code::PermissionDenied);
    }

    /// Unter Linux zählt nur die uid, egal welchen Namen die Metadaten nennen.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_forged_name_has_no_effect() {
        let dir = dir();
        let fake = Fake::default();
        let nobody = Callers::load(&[]).unwrap();
        let channel = serve_with(&dir.path().join("s"), policy(nobody), "iam", fake.clone());
        let mut request = tonic::Request::new(StartAuthenticationRequest {});
        for name in ["x-flagme-caller", "caller", "service"] {
            request.metadata_mut().insert(name, "iam".parse().unwrap());
        }
        let denied = WebauthnServiceClient::new(channel)
            .start_authentication(request)
            .await
            .unwrap_err();
        assert_eq!(denied.code(), Code::PermissionDenied);
        assert!(fake.seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn request_id_and_remaining_time_reach_every_service() {
        let dir = dir();
        let last = Fake::default();
        let second = serve(&dir.path().join("2"), "iam", last.clone());
        let middle = Fake {
            delay: Duration::from_millis(200),
            next: Some(second),
            ..Fake::default()
        };
        let first = serve(&dir.path().join("1"), "iam", middle.clone());

        let id = Uuid::now_v7();
        let end = Instant::now() + Duration::from_secs(2);
        context::scope(id, end, start(&first)).await.unwrap();
        let (seen_id, left, _) = middle.seen.lock().unwrap()[0];
        assert_eq!(seen_id, Some(id));
        assert!(left <= Duration::from_secs(2));
        let (seen_id, left, _) = last.seen.lock().unwrap()[0];
        assert_eq!(seen_id, Some(id));
        assert!(left <= Duration::from_millis(1800), "{left:?}");
        assert!(left > Duration::from_millis(500), "{left:?}");
    }

    #[tokio::test]
    async fn without_a_context_the_defaults_apply() {
        let dir = dir();
        let fake = Fake::default();
        let channel = serve(&dir.path().join("s"), "iam", fake.clone());
        start(&channel).await.unwrap();
        let (id, left, _) = fake.seen.lock().unwrap()[0];
        assert!(id.is_some(), "neue Request-ID");
        assert!(left > Duration::from_secs(4), "Standardwert des Aufrufers");
    }

    /// Ohne unsere Client-Schicht, wie ein fremder gRPC-Client.
    async fn raw(layer: CallLayer, fake: Fake, timeout: Option<&str>) -> Code {
        let mut service = layer.layer(tower::service_fn(move |_: Request<Body>| {
            let fake = fake.clone();
            async move {
                let left = context::deadline() - Instant::now();
                let seen = (context::request_id(), left, None);
                fake.seen.lock().unwrap().push(seen);
                tokio::time::sleep(fake.delay).await;
                Ok::<_, std::convert::Infallible>(Response::new(Body::empty()))
            }
        }));
        let mut request = Request::post("/grpc.health.v1.Health/Check");
        if let Some(timeout) = timeout {
            request = request.header(GRPC_TIMEOUT, timeout);
        }
        let (a, _b) = tokio::net::UnixStream::pair().unwrap();
        let info = tonic::transport::server::Connected::connect_info(&a);
        #[cfg(target_os = "macos")]
        let request = request.header(crate::caller::HEADER, "iam");
        let request = request.extension(info).body(Body::empty()).unwrap();
        code_of(&service.call(request).await.unwrap())
    }

    #[tokio::test]
    async fn calls_without_a_readable_timeout_get_the_default() {
        for timeout in [None, Some("5"), Some("xS"), Some("+5S"), Some("123456789S")] {
            let fake = Fake::default();
            let layer = policy(Callers::this_process_is("iam"));
            assert_eq!(raw(layer, fake.clone(), timeout).await, Code::Ok);
            let left = fake.seen.lock().unwrap()[0].1;
            assert!(left <= Duration::from_secs(3), "{timeout:?}");
            assert!(left > Duration::from_secs(2), "{timeout:?}");
        }
        // Jenseits der Uhr oder nur sehr lang: kein Absturz.
        let layer = policy(Callers::this_process_is("iam"));
        assert_eq!(
            raw(layer, Fake::default(), Some("99999999H")).await,
            Code::Ok
        );
    }

    #[tokio::test]
    async fn an_expired_call_is_a_deadline_on_the_server() {
        let slow = Fake {
            delay: Duration::from_secs(9),
            ..Fake::default()
        };
        let layer = || policy(Callers::this_process_is("iam"));
        assert_eq!(
            raw(layer(), slow.clone(), Some("50m")).await,
            Code::DeadlineExceeded
        );
        assert_eq!(slow.seen.lock().unwrap().len(), 1);
        // Schon abgelaufen: Der Handler läuft gar nicht erst.
        assert_eq!(
            raw(layer(), slow.clone(), Some("1n")).await,
            Code::DeadlineExceeded
        );
        assert_eq!(slow.seen.lock().unwrap().len(), 1);
    }

    /// Über einen echten Server, wo auch tonic die Zeit misst.
    #[tokio::test]
    async fn an_expired_call_is_never_reported_as_cancelled() {
        let dir = dir();
        let slow = Fake {
            delay: Duration::from_secs(9),
            ..Fake::default()
        };
        let path = dir.path().join("s");
        let ours = serve(&path, "iam", slow);
        let plain = tonic::transport::Endpoint::from_static("http://uds.invalid")
            .connect_with_connector_lazy(tower::service_fn(move |_: http::Uri| {
                let path = path.clone();
                async move {
                    tokio::net::UnixStream::connect(path)
                        .await
                        .map(hyper_util::rt::TokioIo::new)
                }
            }));
        for _ in 0..20 {
            let end = Instant::now() + Duration::from_millis(30);
            let error = context::scope(Uuid::now_v7(), end, start(&ours)).await;
            assert_eq!(error.unwrap_err().code(), Code::DeadlineExceeded);

            // Der fremde Client wartet länger, als er angibt: Es antwortet der Server.
            let mut request = Request::post(
                "http://uds.invalid/flagme.webauthn.v1.WebauthnService/StartAuthentication",
            )
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .header(GRPC_TIMEOUT, "30m");
            if cfg!(target_os = "macos") {
                request = request.header("x-flagme-caller", "iam");
            }
            let body = Body::new(http_body_util::Full::new(bytes::Bytes::from_static(
                &[0; 5],
            )));
            let mut plain = plain.clone();
            let ready = tower::ServiceExt::ready(&mut plain).await.unwrap();
            // tonics Client misst dieselbe Angabe; seine Uhr kann knapp vorher ablaufen.
            if let Ok(response) = ready.call(request.body(body).unwrap()).await {
                assert_eq!(code_of(&response), Code::DeadlineExceeded);
            }
        }
    }

    #[tokio::test]
    async fn every_call_leaves_one_entry_without_foreign_text() {
        let (captured, _guard) = Captured::start();
        let id = Uuid::now_v7();
        let layer = policy(Callers::this_process_is("api"));
        let mut service = layer.layer(tower::service_fn(|_: Request<Body>| async {
            Ok::<_, std::convert::Infallible>(Response::new(Body::empty()))
        }));
        let mut call = |path: &str, request_id: &str| {
            let request = Request::post(path)
                .header(REQUEST_ID, request_id)
                .body(Body::empty());
            service.call(request.unwrap())
        };
        call("/geheim", &id.to_string()).await.unwrap();
        call("/grpc.health.v1.Health/Check", "geheim")
            .await
            .unwrap();
        // Der Aufrufer gibt auf, bevor der Handler startet.
        drop(call(
            "/flagme.webauthn.v1.WebauthnService/StartAuthentication",
            &id.to_string(),
        ));

        let lines = captured.lines();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0]["requestId"], id.to_string());
        assert_eq!(lines[0]["method"], "unbekannt");
        assert_eq!(lines[0]["code"], "PermissionDenied");
        assert_eq!(lines[1]["method"], "grpc.health.v1.Health/Check");
        assert_eq!(lines[1]["requestId"].as_str().unwrap().len(), 36);
        assert_eq!(lines[2]["code"], "Cancelled");
        assert_eq!(lines[2]["requestId"], id.to_string());
        assert!(!format!("{lines:?}").contains("geheim"));
    }
}
