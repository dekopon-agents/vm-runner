#![cfg_attr(test, allow(clippy::unwrap_used, clippy::disallowed_methods))]
mod auth;
mod caller;
pub mod config;
mod controller;
pub mod egress;
#[cfg(unix)]
pub mod guest;
#[cfg(unix)]
pub mod jail;
mod job_wait;
mod preconditions;
mod request_rollups;
pub mod telemetry;
mod tls;
pub(crate) const ROLLUP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);
use auth::{Authenticator, Reason};
use config::{Config, Quota};
use opentelemetry::{propagation::TextMapPropagator, trace::TraceContextExt};
use poem::{Endpoint, EndpointExt, IntoResponse, Request};
use poem_openapi::{
    ApiResponse, Object, OpenApi, OpenApiService,
    param::Path,
    payload::{Json, PlainText},
};
use request_rollups::{Origin, RequestRollups};
use tracing::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;

#[derive(Object)]
struct Identity {
    subject: String,
    quota: Quota,
}
#[derive(Object, serde::Serialize)]
pub(crate) struct Refusal {
    error: String,
    reason: Reason,
}
#[derive(ApiResponse)]
enum Whoami {
    #[oai(status = 200)]
    Ok(Json<Identity>),
    #[oai(status = 401)]
    Unauthorized(Json<Refusal>),
}
#[derive(ApiResponse)]
enum ListSessions {
    #[oai(status = 200)]
    Ok(Json<Vec<controller::ListedSession>>),
    #[oai(status = 401)]
    Unauthorized(Json<Refusal>),
    #[oai(status = 503)]
    Unavailable(PlainText<&'static str>),
}
#[derive(Object)]
struct CloseRefusal {
    error: CloseCode,
}
#[derive(poem_openapi::Enum)]
#[oai(rename_all = "snake_case")]
enum CloseCode {
    UnknownSession,
    SessionDeleteFailed,
    SessionDeleteTimeout,
}
#[derive(ApiResponse)]
enum DeleteSession {
    #[oai(status = 204)]
    Gone,
    #[oai(status = 401)]
    Unauthorized(Json<Refusal>),
    #[oai(status = 404)]
    Unknown(Json<CloseRefusal>),
    #[oai(status = 502)]
    Upstream(Json<CloseRefusal>),
    #[oai(status = 503)]
    Unavailable(PlainText<&'static str>),
    #[oai(status = 504)]
    Timeout(Json<CloseRefusal>),
}
struct Api;
#[derive(Clone)]
struct Subject(String);
struct State {
    auth: Authenticator,
    config: std::sync::Arc<Config>,
    controller: Option<std::sync::Arc<controller::Controller>>,
}
#[OpenApi]
impl Api {
    #[oai(path = "/v1/sessions", method = "post")]
    async fn create_session(
        &self,
        request: &Request,
        state: poem::web::Data<&std::sync::Arc<State>>,
        body: Json<controller::Create>,
    ) -> poem::Result<controller::Created> {
        let subject = match state.authenticate(request).await {
            Ok(subject) => subject,
            Err(refusal) => return Ok(controller::Created::Unauthorized(Json(refusal))),
        };
        let Some(controller) = state.controller.as_ref() else {
            return Ok(controller::Created::Unavailable(PlainText(
                "jails are not configured",
            )));
        };
        tracing::info_span!(target: crate::config::Category::VmLifecycle.target(), "vm_runner.session.create",
            telemetry.detail = telemetry::detail!(crate::config::Category::VmLifecycle))
        .in_scope(|| controller.create(&subject, body.0))
    }
    #[oai(path = "/v1/sessions", method = "get")]
    async fn list_sessions(
        &self,
        request: &Request,
        state: poem::web::Data<&std::sync::Arc<State>>,
    ) -> ListSessions {
        let subject = match state.authenticate(request).await {
            Ok(subject) => subject,
            Err(refusal) => return ListSessions::Unauthorized(Json(refusal)),
        };
        match &state.controller {
            Some(controller) => ListSessions::Ok(Json(controller.list(&subject))),
            None => ListSessions::Unavailable(PlainText("jails are not configured")),
        }
    }
    #[oai(path = "/v1/sessions/:id", method = "delete")]
    async fn delete_session(
        &self,
        request: &Request,
        state: poem::web::Data<&std::sync::Arc<State>>,
        id: Path<String>,
    ) -> DeleteSession {
        let subject = match state.authenticate(request).await {
            Ok(subject) => subject,
            Err(refusal) => return DeleteSession::Unauthorized(Json(refusal)),
        };
        let Some(controller) = &state.controller else {
            return DeleteSession::Unavailable(PlainText("jails are not configured"));
        };
        match controller.close(&subject, &id.0).await {
            Ok(()) => DeleteSession::Gone,
            Err(controller::CloseError::Unknown) => DeleteSession::Unknown(Json(CloseRefusal {
                error: CloseCode::UnknownSession,
            })),
            Err(controller::CloseError::Upstream) => DeleteSession::Upstream(Json(CloseRefusal {
                error: CloseCode::SessionDeleteFailed,
            })),
            Err(controller::CloseError::Timeout) => DeleteSession::Timeout(Json(CloseRefusal {
                error: CloseCode::SessionDeleteTimeout,
            })),
        }
    }
    #[oai(path = "/v1/whoami", method = "get")]
    async fn whoami(
        &self,
        request: &Request,
        state: poem::web::Data<&std::sync::Arc<State>>,
    ) -> Whoami {
        match state.authenticate(request).await {
            Ok(subject) => {
                let quota = state
                    .config
                    .quotas
                    .subjects
                    .0
                    .iter()
                    .find(|(s, _)| s == &subject)
                    .map_or(state.config.quotas.default, |(_, q)| *q);
                Whoami::Ok(Json(Identity { subject, quota }))
            }
            Err(refusal) => Whoami::Unauthorized(Json(refusal)),
        }
    }
}
impl State {
    async fn authenticate(&self, request: &Request) -> Result<String, Refusal> {
        if let Some(subject) = request.extensions().get::<Subject>() {
            return Ok(subject.0.clone());
        }
        self.auth
            .verify(request.header("Authorization"))
            .await
            .map_err(|reason| {
                tracing::Span::current().record("vm_runner.auth.reason", reason.as_str());
                Refusal {
                    error: "unauthorized".into(),
                    reason,
                }
            })
    }
}
pub(crate) struct Health(pub Option<std::sync::Arc<std::sync::atomic::AtomicBool>>);
#[derive(ApiResponse)]
enum HealthResponse {
    #[oai(status = 200)]
    Ready(
        PlainText<&'static str>,
        #[oai(header = "x-dekopon-vm-session")] Option<String>,
    ),
    #[oai(status = 503)]
    Starting(
        PlainText<&'static str>,
        #[oai(header = "x-dekopon-vm-session")] Option<String>,
    ),
}
#[OpenApi]
impl Health {
    #[oai(path = "/healthz", method = "get")]
    async fn healthz(&self, request: &Request) -> HealthResponse {
        #[cfg(unix)]
        let session = if let Some(gate) = request.data::<std::sync::Arc<jail::delivery::Gate>>() {
            if gate.waiting().await {
                return HealthResponse::Starting(
                    PlainText(preconditions::WAITING),
                    Some(gate.session.clone()),
                );
            }
            Some(gate.session.clone())
        } else {
            None
        };
        #[cfg(not(unix))]
        let session = None;
        if self
            .0
            .as_ref()
            .is_none_or(|ready| ready.load(std::sync::atomic::Ordering::Acquire))
        {
            HealthResponse::Ready(PlainText("ok"), session)
        } else {
            HealthResponse::Starting(PlainText("starting"), session)
        }
    }
}
fn service() -> OpenApiService<
    (
        Health,
        Api,
        controller::proxy::Api,
        controller::proxy::artifacts::Api,
    ),
    (),
> {
    OpenApiService::new(
        (
            Health(None),
            Api,
            controller::proxy::Api,
            controller::proxy::artifacts::Api,
        ),
        "vm-runner",
        env!("CARGO_PKG_VERSION"),
    )
}
pub fn openapi() -> String {
    #[cfg(unix)]
    {
        OpenApiService::new(
            (
                Health(None),
                Api,
                controller::proxy::Api,
                controller::proxy::artifacts::Api,
                jail::api::Api,
            ),
            "vm-runner",
            env!("CARGO_PKG_VERSION"),
        )
        .spec_yaml()
    }
    #[cfg(not(unix))]
    {
        service().spec_yaml()
    }
}
pub struct Requests {
    admission: std::sync::Arc<tokio::sync::Semaphore>,
    // Only shutdown waits on this: a cancelled reap future leaves its blocking worker alive.
    reaper_drain: std::sync::Arc<tokio::sync::Semaphore>,
    controller: Option<std::sync::Arc<controller::Controller>>,
    rollups: std::sync::Arc<std::sync::Mutex<RequestRollups>>,
}
impl Requests {
    fn tick(&self) {
        if let Some(controller) = &self.controller {
            controller.health();
        }
        if let Ok(mut rollups) = self.rollups.lock() {
            let batch = rollups.tick();
            drop(rollups);
            batch.emit();
        }
    }
    pub async fn reap(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(10));
        let mut ticker = tokio::time::interval_at(
            tokio::time::Instant::now() + ROLLUP_INTERVAL,
            ROLLUP_INTERVAL,
        );
        if let Some(controller) = &self.controller {
            controller.health();
        }
        loop {
            tokio::select! {
                _ = ticker.tick() => self.tick(),
                _ = interval.tick(), if self.controller.is_some() => {
                    if let Some(controller) = &self.controller {
                        let permit = std::sync::Arc::clone(&self.reaper_drain).acquire_owned().await?;
                        let controller = std::sync::Arc::clone(controller);
                        let runtime = tokio::runtime::Handle::current();
                        let dispatch = tracing::dispatcher::get_default(Clone::clone);
                        let mut worker = tokio::task::spawn_blocking(move || {
                            let _permit = permit;
                            tracing::dispatcher::with_default(&dispatch, || {
                                runtime.block_on(controller.reap(controller::now()))
                            })
                        });
                        loop {
                            tokio::select! {
                                result = &mut worker => { result?; break; }
                                _ = ticker.tick() => self.tick(),
                            }
                        }
                    }
                }
            }
        }
    }
    // Call after the server stops, before shutting down telemetry.
    pub async fn drain(self) -> Result<(), tokio::sync::AcquireError> {
        let _idle = self.admission.acquire().await?;
        if let Some(controller) = &self.controller {
            let _executed = controller.execution.acquire().await?;
            let _read = controller.reads.acquire().await?;
            let _waited = controller.waits.acquire().await?;
        }
        let _reaped = self.reaper_drain.acquire().await?;
        if let Ok(mut rollups) = self.rollups.lock() {
            let batch = rollups.flush();
            drop(rollups);
            batch.emit();
        }
        Ok(())
    }
}
fn kube_timeouts(mut config: kube::Config) -> kube::Config {
    config.connect_timeout = Some(std::time::Duration::from_secs(5));
    config.read_timeout = Some(std::time::Duration::from_secs(15));
    config
}
pub async fn app(
    config: Config,
) -> Result<(impl Endpoint, Requests), Box<dyn std::error::Error + Send + Sync>> {
    let config = std::sync::Arc::new(config);
    let controller = if config.jails.is_some() {
        let incluster = kube::Config::incluster()?;
        let config = std::sync::Arc::clone(&config);
        let runtime = tokio::runtime::Handle::current();
        let dispatch = tracing::dispatcher::get_default(Clone::clone);
        Some(std::sync::Arc::new(
            tokio::task::spawn_blocking(move || {
                tracing::dispatcher::with_default(&dispatch, || {
                    runtime.block_on(controller::Controller::new(config, incluster))
                })
            })
            .await??,
        ))
    } else {
        None
    };
    let state = State {
        auth: Authenticator::new(config.auth.clone()).await?,
        config,
        controller: controller.as_ref().map(std::sync::Arc::clone),
    };
    let admission = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
    let rollups = std::sync::Arc::new(std::sync::Mutex::new(RequestRollups::new(
        Origin::Controller,
    )));
    let requests = Requests {
        admission: std::sync::Arc::clone(&admission),
        reaper_drain: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
        controller,
        rollups: std::sync::Arc::clone(&rollups),
    };
    Ok((
        endpoint(std::sync::Arc::new(state), admission, rollups),
        requests,
    ))
}
fn endpoint(
    state: std::sync::Arc<State>,
    admission: std::sync::Arc<tokio::sync::Semaphore>,
    rollups: std::sync::Arc<std::sync::Mutex<RequestRollups>>,
) -> impl Endpoint {
    service()
        .data(std::sync::Arc::clone(&state))
        .around(move |ep, mut req| {
            let state = std::sync::Arc::clone(&state);
            let rollups = std::sync::Arc::clone(&rollups);
            let admission = std::sync::Arc::clone(&admission);
            async move {
                let wait = job_wait::JobWait::prepare(&mut req, Origin::Controller)?;
                // Slow C4 operations never own API admission. GETs have their own worker
                // so a cold boot or long exec cannot block job/artifact reads.
                // Poem matches literal path segments before percent-decoding captured parameters.
                let admission = match &state.controller {
                    Some(controller) if wait.is_some() => std::sync::Arc::clone(&controller.waits),
                    Some(controller)
                        if req.uri().path().starts_with("/v1/sessions/")
                            || req.uri().path().starts_with("/v1/jobs/") =>
                    {
                        // A job cancel must not queue behind another exec or a cold boot.
                        std::sync::Arc::clone(
                            if req.method() == poem::http::Method::GET
                                || req.uri().path().starts_with("/v1/jobs/")
                            {
                                &controller.reads
                            } else {
                                &controller.execution
                            },
                        )
                    }
                    _ => admission,
                };
                // Admit before creating the span so cancellation cannot queue an unbounded export.
                let permit = job_wait::JobWait::admit(wait, admission).await?;
                let (_connected, caller) = caller::Caller::connect();
                req.extensions_mut().insert(caller);
                let runtime = tokio::runtime::Handle::current();
                let dispatch = tracing::dispatcher::get_default(Clone::clone);
                // The worker owns the entire request so cancellation cannot export on Tokio.
                tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    tracing::dispatcher::with_default(&dispatch, || {
                        let span = request_span(&req);
                        let path = req.uri().path().to_owned();
                        let health = path == "/healthz" && req.method() == poem::http::Method::GET;
                        runtime.block_on(
                            async move {
                                let result = job_wait::JobWait::complete(wait, async {
                                    if req.uri().path() != "/healthz"
                                        || req.method() != poem::http::Method::GET
                                    {
                                        match state.authenticate(&req).await {
                                            Ok(subject) => {
                                                req.extensions_mut().insert(Subject(subject));
                                            }
                                            Err(refusal) => {
                                                return Ok(poem::web::Json(refusal)
                                                    .with_status(
                                                        poem::http::StatusCode::UNAUTHORIZED,
                                                    )
                                                    .into_response());
                                            }
                                        }
                                    }
                                    if req.method() == poem::http::Method::POST {
                                        let body = tokio::time::timeout(
                                            std::time::Duration::from_secs(30),
                                            req.take_body()
                                                .into_bytes_limit(controller::proxy::BODY_LIMIT),
                                        )
                                        .await
                                        .map_err(poem::error::RequestTimeout)?;
                                        match body {
                                            Ok(body) => req.set_body(body),
                                            Err(poem::error::ReadBodyError::PayloadTooLarge) => {
                                                return Ok(controller::proxy::oversized());
                                            }
                                            Err(error) => return Err(error.into()),
                                        }
                                    }
                                    ep.call(req).await
                                })
                                .await;
                                if !health {
                                    record_request(&rollups, &result, &path);
                                }
                                result
                            }
                            .instrument(span),
                        )
                    })
                })
                .await
                .map_err(poem::error::InternalServerError)?
            }
        })
}
#[cfg(unix)]
pub(crate) struct TracedRequests {
    admission: [std::sync::Arc<tokio::sync::Semaphore>; 2],
    capacity: u32,
    rollups: std::sync::Arc<std::sync::Mutex<RequestRollups>>,
}
#[cfg(unix)]
impl TracedRequests {
    pub(crate) fn tick(&self) {
        if let Ok(mut rollups) = self.rollups.lock() {
            let batch = rollups.tick();
            drop(rollups);
            batch.emit();
        }
    }
    pub async fn drain(self) -> Result<(), tokio::sync::AcquireError> {
        let _exec_idle = self.admission[0].acquire_many(self.capacity).await?;
        let _read_idle = self.admission[1].acquire_many(self.capacity).await?;
        if let Ok(mut rollups) = self.rollups.lock() {
            let batch = rollups.flush();
            drop(rollups);
            batch.emit();
        }
        Ok(())
    }
}
#[cfg(unix)]
pub(crate) fn traced(
    endpoint: impl Endpoint + 'static,
    capacity: u32,
) -> (impl Endpoint<Output = poem::Response>, TracedRequests) {
    let admission = std::array::from_fn(|_| {
        std::sync::Arc::new(tokio::sync::Semaphore::new(capacity as usize))
    });
    let rollups = std::sync::Arc::new(std::sync::Mutex::new(RequestRollups::new(Origin::Jail)));
    let requests = TracedRequests {
        admission: admission.each_ref().map(std::sync::Arc::clone),
        capacity,
        rollups: std::sync::Arc::clone(&rollups),
    };
    let endpoint = endpoint.map_to_response().around(move |ep, mut req| {
        let rollups = std::sync::Arc::clone(&rollups);
        let admission = std::sync::Arc::clone(
            &admission[usize::from(req.method() != poem::http::Method::POST)],
        );
        async move {
            let wait = job_wait::JobWait::prepare(&mut req, Origin::Jail)?;
            // Admit before creating the span so cancellation cannot queue an unbounded export.
            let permit = job_wait::JobWait::admit(wait, admission).await?;
            let (_connected, caller) = caller::Caller::connect();
            req.extensions_mut().insert(caller);
            let runtime = tokio::runtime::Handle::current();
            let dispatch = tracing::dispatcher::get_default(Clone::clone);
            // The worker owns the entire request so cancellation cannot export on Tokio.
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                tracing::dispatcher::with_default(&dispatch, || {
                    let span = request_span(&req);
                    let path = req.uri().path().to_owned();
                    let health = path == "/healthz" && req.method() == poem::http::Method::GET;
                    runtime.block_on(
                        async move {
                            let result = job_wait::JobWait::complete(wait, ep.call(req)).await;
                            if !health {
                                record_request(&rollups, &result, &path);
                            }
                            result
                        }
                        .instrument(span),
                    )
                })
            })
            .await
            .map_err(poem::error::InternalServerError)?
        }
    });
    (endpoint, requests)
}
enum RequestTrace {
    Health,
    Root,
    Parent(opentelemetry::Context),
}
impl RequestTrace {
    fn from_request(req: &poem::Request) -> Self {
        if req.uri().path() == "/healthz" && req.method() == poem::http::Method::GET {
            return Self::Health;
        }
        let parent = opentelemetry_sdk::propagation::TraceContextPropagator::new()
            .extract(&telemetry::Headers(req.headers()));
        if parent.span().span_context().is_valid() {
            Self::Parent(parent)
        } else {
            Self::Root
        }
    }
    fn span(self) -> tracing::Span {
        match self {
            Self::Health => tracing::Span::none(),
            Self::Root => {
                let depth = telemetry::detail!(crate::config::Category::VmExec);
                tracing::debug_span!(target: crate::config::Category::VmExec.target(), "vm_runner.request",
                otel.kind = "server", http.route = tracing::field::Empty,
                telemetry.detail = depth,
                vm_runner.auth.reason = tracing::field::Empty)
            }
            Self::Parent(parent) => {
                let depth = telemetry::detail!(crate::config::Category::VmExec);
                let span = tracing::info_span!(target: crate::config::Category::VmExec.target(), "vm_runner.request",
                    otel.kind = "server", http.route = tracing::field::Empty,
                    telemetry.detail = depth,
                    vm_runner.auth.reason = tracing::field::Empty);
                if let Err(error) = span.set_parent(parent) {
                    tracing::warn!(name: "vm_runner.request.parent_rejected", target: crate::config::Category::VmExec.target(), {
                        telemetry.detail = depth,
                        %error,
                    }, "could not attach trace parent");
                }
                span
            }
        }
    }
}
fn request_span(req: &poem::Request) -> tracing::Span {
    RequestTrace::from_request(req).span()
}
fn record_request(
    rollups: &std::sync::Mutex<RequestRollups>,
    result: &poem::Result<poem::Response>,
    path: &str,
) {
    let route = record_route(result);
    let status = match result {
        Ok(response) => response.status(),
        Err(error) => error.status(),
    };
    if status.as_u16() >= 400 {
        tracing::info!(name: "vm_runner.request.failed", target: crate::config::Category::VmExec.target(), {
            telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmExec),
            http.response.status_code = i64::from(status.as_u16()),
            http.route = %route,
        }, "vm_runner request failed");
    }
    if let Ok(mut rollups) = rollups.lock() {
        rollups.record(route, path, status);
    }
}
fn record_route(result: &poem::Result<poem::Response>) -> String {
    let pattern = match result {
        Ok(response) => response.data::<poem::PathPattern>(),
        Err(error) => error.data::<poem::PathPattern>(),
    };
    let route = pattern.map_or_else(
        || "unmatched".to_owned(),
        |p| {
            p.0.split('/')
                .map(|part| {
                    if let Some(param) = part.strip_prefix(':') {
                        format!("{{{param}}}")
                    } else {
                        part.to_owned()
                    }
                })
                .collect::<Vec<_>>()
                .join("/")
        },
    );
    tracing::Span::current().record("http.route", &route);
    route
}
pub fn server<L: poem::listener::Listener>(listener: L) -> poem::Server<L, std::convert::Infallible>
where
    L::Acceptor: 'static,
{
    // Allow both 16 KiB exec headers plus authentication and HTTP/2 field overhead.
    poem::Server::new(listener).http2_max_header_list_size(48 * 1024)
}
/// Stop admission on either terminal interruption or pod termination.
/// Callers drain their requests before shutting down (and flushing) telemetry.
pub async fn shutdown_signal() {
    #[cfg(unix)]
    let result = async {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    }
    .await;
    #[cfg(not(unix))]
    let result = tokio::signal::ctrl_c().await;
    if let Err(error) = result {
        let depth = telemetry::detail!(crate::config::Category::VmExec);
        tracing::error!(name: "vm_runner.shutdown.signal_failed", target: crate::config::Category::VmExec.target(), {
            telemetry.detail = depth, %error,
        }, "signal handler failed");
    }
    let depth = telemetry::detail!(crate::config::Category::VmExec);
    tracing::info!(name: "vm_runner.shutdown.started", target: crate::config::Category::VmExec.target(), {
        telemetry.detail = depth,
    }, "shutdown signal received; draining requests");
}
#[cfg(test)]
mod tests;
