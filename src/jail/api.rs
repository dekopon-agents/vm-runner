use super::client::Guest;
use crate::{
    auth::Authenticator,
    caller::Caller,
    config::Auth,
    controller::proxy::{Cancellation, CancellationState},
    egress::push::{Logins, Push},
    guest,
};
use poem::{Endpoint, EndpointExt, IntoResponse, Request, http::StatusCode};
use poem_openapi::{
    ApiResponse, Object, OpenApi, OpenApiService, Union,
    param::{Header, Path},
    payload::Json,
};
use serde::Deserialize;
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, atomic::AtomicBool},
    time::Duration,
};
use tokio::{
    sync::{Notify, watch},
    task::JoinSet,
};
use tracing::Instrument;

mod artifacts;
const JOB_CAP: usize = 64;
#[derive(Object)]
#[oai(rename_all = "camelCase")]
struct ExecInput {
    argv: Vec<String>,
    stdin: Option<String>,
    #[oai(validator(maximum(value = "25000")))]
    deadline_ms: u32,
}
#[derive(Clone, Deserialize, Object)]
#[serde(rename_all = "camelCase")]
#[oai(rename_all = "camelCase")]
struct Executed {
    exit_code: i32,
    stdout: String,
    stderr: String,
    truncated: bool,
}
#[derive(Clone, Deserialize, Object)]
#[oai(rename = "JailNotExecuted")]
struct NotExecuted {
    reason: String,
    #[serde(default)]
    truncated: bool,
}
// Guest-only measurements never enter the controller-facing OpenAPI response.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GuestExecuted {
    exit_code: i32,
    stdout: String,
    stderr: String,
    truncated: bool,
    duration_ms: Option<u64>,
    timed_out: Option<bool>,
    cpu_us: Option<u64>,
    memory_peak_bytes: Option<u64>,
}
impl GuestExecuted {
    fn into_response(self) -> Terminal {
        let current = tracing::Span::current();
        current.record("vm_runner.exec.outcome", "completed");
        current.record("vm_runner.guest.exit_code", i64::from(self.exit_code));
        if let Some(ms) = self.duration_ms {
            current.record(
                "vm_runner.guest.duration_ms",
                ms.min(i64::MAX as u64) as i64,
            );
        }
        if let Some(timed_out) = self.timed_out {
            current.record("vm_runner.guest.timed_out", timed_out);
        }
        if let Some(cpu) = self.cpu_us {
            current.record("vm_runner.guest.cpu_us", cpu.min(i64::MAX as u64) as i64);
        }
        if let Some(peak) = self.memory_peak_bytes {
            current.record(
                "vm_runner.guest.memory.peak.bytes",
                peak.min(i64::MAX as u64) as i64,
            );
        }
        let response = Terminal::Executed(Executed {
            exit_code: self.exit_code,
            stdout: self.stdout,
            stderr: self.stderr,
            truncated: self.truncated,
        })
        .capped();
        if let Terminal::Executed(result) = &response {
            current.record("vm_runner.exec.truncated", result.truncated);
        }
        response
    }
}
#[derive(Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
enum GuestTerminal {
    Executed(GuestExecuted),
    NotExecuted(NotExecuted),
}
#[derive(Clone, Deserialize, Union)]
#[serde(tag = "outcome", rename_all = "snake_case")]
#[oai(discriminator_name = "outcome", rename_all = "snake_case")]
enum Terminal {
    Executed(Executed),
    NotExecuted(NotExecuted),
}
impl Terminal {
    fn cancelled() -> Self {
        Self::NotExecuted(NotExecuted {
            reason: "cancelled".into(),
            truncated: false,
        })
    }
    fn capped(mut self) -> Self {
        match &mut self {
            Self::Executed(result) => {
                result.truncated |= cap(&mut result.stdout) | cap(&mut result.stderr);
            }
            Self::NotExecuted(result) => result.truncated |= cap(&mut result.reason),
        }
        self
    }
}
fn cap(text: &mut String) -> bool {
    const OUTPUT_CAP: usize = 64 * 1024;
    if text.len() <= OUTPUT_CAP {
        return false;
    }
    text.truncate(text.floor_char_boundary(OUTPUT_CAP));
    text.shrink_to_fit();
    true
}
#[derive(Object)]
#[oai(rename_all = "camelCase")]
struct Unknown {
    outcome: String,
    job_id: String,
}
fn unknown(id: uuid::Uuid) -> Json<Unknown> {
    Json(Unknown {
        outcome: "unknown".into(),
        job_id: id.to_string(),
    })
}
#[derive(Object)]
struct Running {
    state: String,
}
#[derive(Union)]
enum View {
    Running(Running),
    Terminal(Terminal),
}
#[derive(ApiResponse)]
enum ExecResponse {
    #[oai(status = 200)]
    Done(Json<Terminal>),
    #[oai(status = 202)]
    Unknown(Json<Unknown>),
}
#[derive(ApiResponse)]
enum JobResponse {
    #[oai(status = 200)]
    View(
        Json<View>,
        #[oai(header = "Preference-Applied")] Option<String>,
    ),
    #[oai(status = 202)]
    Unknown(
        Json<Unknown>,
        #[oai(header = "Preference-Applied")] Option<String>,
    ),
}
#[derive(Clone)]
enum Progress {
    Running,
    Done(Arc<Terminal>),
    Cancelled,
    Unknown,
}
#[derive(Clone)]
struct Job {
    id: uuid::Uuid,
    progress: watch::Receiver<Progress>,
    cancel: Arc<Notify>,
}
impl Job {
    async fn settled(mut self) -> Progress {
        loop {
            let value = self.progress.borrow_and_update().clone();
            if !matches!(value, Progress::Running) {
                return value;
            }
            if self.progress.changed().await.is_err() {
                return Progress::Unknown;
            }
        }
    }
}
#[derive(Default)]
struct Jobs {
    entries: VecDeque<Job>,
    workers: JoinSet<()>,
}
pub(super) struct State {
    guest: Arc<Guest>,
    logins: Logins,
    ready: Arc<AtomicBool>,
    jobs: Mutex<Jobs>,
    stopping: watch::Sender<bool>,
    transfers: Arc<tokio::sync::Semaphore>,
    #[cfg(test)]
    progress_read_hook: Mutex<Option<tests::ProgressReadHook>>,
}
impl State {
    pub(super) fn mark_ready(&self) {
        self.ready.store(true, std::sync::atomic::Ordering::Release);
    }
    fn submit(&self, input: ExecInput, push: Option<Push>) -> poem::Result<Option<Job>> {
        let mut jobs = self.jobs.lock().map_err(|error| {
            poem::error::InternalServerError(std::io::Error::other(error.to_string()))
        })?;
        self.require_running()?;
        while let Some(result) = jobs.workers.try_join_next() {
            result.map_err(poem::error::InternalServerError)?;
        }
        if jobs.workers.len() >= JOB_CAP {
            return Ok(None);
        }
        if jobs.entries.len() == JOB_CAP {
            let Some(index) = jobs
                .entries
                .iter()
                .position(|job| !matches!(*job.progress.borrow(), Progress::Running))
            else {
                return Ok(None);
            };
            jobs.entries.remove(index);
        }
        let id = uuid::Uuid::now_v7();
        let (send, progress) = watch::channel(Progress::Running);
        let job = Job {
            id,
            progress,
            cancel: Arc::new(Notify::new()),
        };
        jobs.entries.push_back(job.clone());
        if let Some(push) = push {
            self.logins.keep(push);
        }
        let cancel = Arc::clone(&job.cancel);
        let guest = Arc::clone(&self.guest);
        let stopping = self.stopping.subscribe();
        let runtime = tokio::runtime::Handle::current();
        let dispatch = tracing::dispatcher::get_default(Clone::clone);
        let queued = std::time::Instant::now();
        let span = tracing::info_span!(target: crate::config::Category::VmExec.target(), "vm_runner.exec",
            telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmExec),
            vm_runner.exec.queue_wait_ms = tracing::field::Empty,
            vm_runner.exec.outcome = tracing::field::Empty,
            vm_runner.exec.truncated = tracing::field::Empty,
            vm_runner.guest.exit_code = tracing::field::Empty,
            vm_runner.guest.duration_ms = tracing::field::Empty,
            vm_runner.guest.timed_out = tracing::field::Empty,
            vm_runner.guest.cpu_us = tracing::field::Empty,
            vm_runner.guest.memory.peak.bytes = tracing::field::Empty);
        // The bounded table owns these workers until shutdown, even after HTTP cancellation.
        jobs.workers.spawn_blocking(move || {
            tracing::dispatcher::with_default(&dispatch, || {
                runtime.block_on(
                    async {
                        let deadline_ms = guest.exec_deadline_ms();
                        let request = guest::Request::Exec {
                            argv: input.argv,
                            stdin: input.stdin,
                            deadline_ms,
                            env: None,
                            cwd: None,
                        };
                        tracing::Span::current().record("vm_runner.exec.queue_wait_ms", queued.elapsed().as_millis().min(i64::MAX as u128) as i64);
                        let timeout = Duration::from_millis(u64::from(deadline_ms)) + Duration::from_secs(10);
                        let reply = tokio::select! {
                            biased;
                            () = super::stopped(stopping) => return,
                            // Ahead of the cancel: a command that has already replied finished, and this is its only result.
                            reply = guest.call::<GuestTerminal>(&request, timeout) => reply,
                            // Dropping the exchange closes the guest connection, which kills the process group.
                            () = cancel.notified() => {
                                tracing::Span::current().record("vm_runner.exec.outcome", "cancelled");
                                send.send_replace(Progress::Cancelled);
                                return;
                            }
                        };
                        let result = match reply {
                            Ok(GuestTerminal::Executed(value)) => {
                                Progress::Done(Arc::new(value.into_response()))
                            }
                            Ok(GuestTerminal::NotExecuted(value)) => {
                                let response = Terminal::NotExecuted(value).capped();
                                let span = tracing::Span::current();
                                span.record("vm_runner.exec.outcome", "not-executed");
                                if let Terminal::NotExecuted(result) = &response {
                                    span.record("vm_runner.exec.truncated", result.truncated);
                                }
                                Progress::Done(Arc::new(response))
                            }
                            Err(error) => {
                                tracing::Span::current().record("vm_runner.exec.outcome", "unknown");
                                tracing::error!(name: "vm_runner.exec.outcome_unknown", target: crate::config::Category::VmExec.target(), {
                                    telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmExec), %error,
                                }, "guest exec outcome unknown");
                                Progress::Unknown
                            }
                        };
                        send.send_replace(result);
                    }
                    .instrument(span),
                )
            })
        });
        Ok(Some(job))
    }
    fn job(&self, id: &str) -> poem::Result<Job> {
        let id = uuid::Uuid::parse_str(id).map_err(poem::error::BadRequest)?;
        let jobs = self.jobs.lock().map_err(|error| {
            poem::error::InternalServerError(std::io::Error::other(error.to_string()))
        })?;
        jobs.entries
            .iter()
            .find(|job| job.id == id)
            .cloned()
            .ok_or_else(|| {
                tracing::Span::current().record("vm_runner.job.state", "not_found");
                poem::Error::from_status(StatusCode::NOT_FOUND)
            })
    }
    fn require_running(&self) -> poem::Result<()> {
        if *self.stopping.borrow() {
            return Err(poem::Error::from_status(StatusCode::SERVICE_UNAVAILABLE));
        }
        Ok(())
    }
    pub(super) fn stop(&self) -> super::Result<()> {
        let mut jobs = self
            .jobs
            .lock()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        self.stopping.send_replace(true);
        self.ready
            .store(false, std::sync::atomic::Ordering::Release);
        jobs.entries.clear();
        Ok(())
    }
    pub(super) async fn drain(&self) -> super::Result<()> {
        let mut workers = std::mem::take(
            &mut self
                .jobs
                .lock()
                .map_err(|e| std::io::Error::other(e.to_string()))?
                .workers,
        );
        while let Some(result) = workers.join_next().await {
            result?;
        }
        Ok(())
    }
}
pub(crate) struct Api;
#[OpenApi]
impl Api {
    #[oai(path = "/preconditions", method = "post")]
    async fn deliver(
        &self,
        request: &Request,
        #[oai(name = "x-dekopon-vm-session")] _session: Header<String>,
        #[oai(name = "x-dekopon-vm-precondition")] _entries: Header<String>,
    ) -> poem::Result<super::delivery::DeliveryResponse> {
        let gate = request
            .data::<Arc<super::delivery::Gate>>()
            .ok_or_else(|| poem::Error::from_status(StatusCode::CONFLICT))?;
        gate.accept(request.headers()).await
    }

    #[oai(path = "/artifacts", method = "get")]
    async fn artifacts(
        &self,
        state: poem::web::Data<&Arc<State>>,
    ) -> poem::Result<Json<Vec<artifacts::Artifact>>> {
        artifacts::list(&state.guest).await
    }
    #[oai(path = "/artifacts/:path", method = "get")]
    async fn artifact(
        &self,
        state: poem::web::Data<&Arc<State>>,
        path: Path<String>,
        #[oai(name = "Range")] range: poem_openapi::param::Header<Option<String>>,
    ) -> poem::Result<artifacts::Download> {
        artifacts::read(&state, path.0, range.0).await
    }
    #[oai(path = "/exec", method = "post")]
    async fn exec(
        &self,
        request: &Request,
        state: poem::web::Data<&Arc<State>>,
        caller: poem::web::Data<&Caller>,
        #[oai(name = "x-dekopon-egress-push")] _push: Header<Option<String>>,
        Json(input): Json<ExecInput>,
    ) -> poem::Result<ExecResponse> {
        if request.data::<Arc<super::delivery::Gate>>().is_some()
            && !state.ready.load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(poem::Error::from_status(StatusCode::SERVICE_UNAVAILABLE));
        }
        if input.argv.first().is_none_or(String::is_empty) {
            return Err(poem::Error::from_status(StatusCode::BAD_REQUEST));
        }
        let push = Push::decode(request.headers()).map_err(poem::error::BadRequest)?;
        let deadline =
            tokio::time::Instant::now() + Duration::from_millis(input.deadline_ms.into());
        let Some(job) = state.submit(input, push)? else {
            return Ok(ExecResponse::Done(Json(Terminal::NotExecuted(
                NotExecuted {
                    reason: "quota".into(),
                    truncated: false,
                },
            ))));
        };
        let id = job.id;
        let cancel = Arc::clone(&job.cancel);
        let result = tokio::select! {
            result = tokio::time::timeout_at(deadline, job.settled()) => result.unwrap_or(Progress::Running),
            () = caller.disconnected() => Progress::Running,
        };
        // Nobody else can learn this job's ID, so nobody else could end it.
        if caller.hung_up() {
            cancel.notify_one();
        }
        if state.require_running().is_err() {
            return Ok(ExecResponse::Unknown(unknown(id)));
        }
        Ok(match result {
            Progress::Done(result) => ExecResponse::Done(Json((*result).clone())),
            Progress::Cancelled => ExecResponse::Done(Json(Terminal::cancelled())),
            Progress::Running | Progress::Unknown => ExecResponse::Unknown(unknown(id)),
        })
    }
    #[oai(path = "/jobs/:id", method = "delete")]
    async fn cancel_job(
        &self,
        state: poem::web::Data<&Arc<State>>,
        id: Path<String>,
    ) -> poem::Result<Json<Cancellation>> {
        async {
            let job = state.job(&id)?;
            let running = matches!(*job.progress.borrow(), Progress::Running);
            if running && !state.guest.ends_closed_execs() {
                return Err(poem::Error::from_string(
                    "the guest image is too old to end a running command",
                    StatusCode::NOT_IMPLEMENTED,
                ));
            }
            job.cancel.notify_one();
            let progress = job.settled().await;
            if *state.stopping.borrow() {
                tracing::Span::current().record("vm_runner.job.state", "not_found");
                return Err(poem::Error::from_status(StatusCode::NOT_FOUND));
            }
            let (state, label) = match progress {
                Progress::Cancelled => (CancellationState::Cancelled, "cancelled"),
                Progress::Running | Progress::Done(_) | Progress::Unknown => {
                    (CancellationState::Finished, "completed")
                }
            };
            tracing::Span::current().record("vm_runner.job.state", label);
            Ok(Json(Cancellation { state }))
        }
        .instrument(tracing::info_span!(target: crate::config::Category::VmExec.target(), "vm_runner.job.cancel",
            telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmExec),
            vm_runner.job.state = "failed"))
        .await
    }
    #[oai(path = "/jobs/:id", method = "get")]
    async fn job(
        &self,
        request: &poem::Request,
        state: poem::web::Data<&Arc<State>>,
        id: Path<String>,
        #[oai(name = "Prefer")] _prefer: Header<Option<String>>,
    ) -> poem::Result<JobResponse> {
        let wait = request
            .extensions()
            .get::<crate::job_wait::JobWait>()
            .copied();
        async {
            let Job { id, mut progress, .. } = state.job(&id)?;
            #[cfg(test)]
            let hook = state.progress_read_hook.lock().unwrap().take().map(|hook| {
                hook.waiting.send(()).unwrap();
                (hook.observed, hook.resume)
            });
            let applied = wait.map(crate::job_wait::JobWait::applied);
            if let Some(wait) = wait {
                let deadline = wait.deadline - Duration::from_millis(100);
                let _result = tokio::time::timeout_at(deadline, async {
                    loop {
                        match progress.borrow_and_update().clone() {
                            Progress::Running => (),
                            Progress::Done(_) | Progress::Cancelled | Progress::Unknown => return,
                        }
                        if progress.changed().await.is_err() { return; }
                    }
                }).await;
            }
            let closed = progress.has_changed().is_err();
            #[cfg(test)]
            if let Some((observed, resume)) = hook {
                observed.send(()).unwrap();
                resume.await.unwrap();
            }
            if *state.stopping.borrow() {
                tracing::Span::current().record("vm_runner.job.state", "not_found");
                return Err(poem::Error::from_status(StatusCode::NOT_FOUND));
            }
            let value = progress.borrow().clone();
            Ok(match value {
                Progress::Running if wait.is_some() && closed => {
                    tracing::Span::current().record("vm_runner.job.state", "unknown");
                    JobResponse::Unknown(unknown(id), applied)
                }
                Progress::Running => {
                    tracing::Span::current().record("vm_runner.job.state", "running");
                    JobResponse::View(Json(View::Running(Running { state: "running".into() })), applied)
                }
                Progress::Done(result) => {
                    tracing::Span::current().record("vm_runner.job.state", "completed");
                    JobResponse::View(Json(View::Terminal((*result).clone())), applied)
                }
                Progress::Cancelled => {
                    tracing::Span::current().record("vm_runner.job.state", "cancelled");
                    JobResponse::View(Json(View::Terminal(Terminal::cancelled())), applied)
                }
                Progress::Unknown => {
                    tracing::Span::current().record("vm_runner.job.state", "unknown");
                    JobResponse::Unknown(unknown(id), applied)
                }
            })
        }
        .instrument(tracing::info_span!(target: crate::config::Category::VmExec.target(), "vm_runner.job.get",
            telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmExec),
            vm_runner.job.wait_ms = wait.map_or(0, |wait| wait.requested_seconds * 1000),
            vm_runner.job.state = "failed"))
        .await
    }
}
#[cfg(test)]
pub(super) async fn endpoint(
    auth: Auth,
    controller_subject: String,
    guest: Arc<Guest>,
    logins: Logins,
) -> super::Result<(
    impl Endpoint<Output = poem::Response>,
    crate::TracedRequests,
    Arc<State>,
)> {
    configured_endpoint(auth, controller_subject, guest, logins, None).await
}
pub(super) async fn configured_endpoint(
    mut auth: Auth,
    controller_subject: String,
    guest: Arc<Guest>,
    logins: Logins,
    gate: Option<super::delivery::Gate>,
) -> super::Result<(
    impl Endpoint<Output = poem::Response>,
    crate::TracedRequests,
    Arc<State>,
)> {
    auth.audience = "vm-runner-jail".into();
    auth.subjects = vec![controller_subject];
    let auth = Authenticator::new(auth).await?;
    let state = Arc::new(State {
        guest,
        logins,
        ready: Arc::new(AtomicBool::new(false)),
        jobs: Mutex::new(Jobs::default()),
        stopping: watch::channel(false).0,
        transfers: Arc::new(tokio::sync::Semaphore::new(4)),
        #[cfg(test)]
        progress_read_hook: Mutex::new(None),
    });
    let endpoint: poem::endpoint::BoxEndpoint<'static, poem::Response> = OpenApiService::new(
        (crate::Health(Some(Arc::clone(&state.ready))), Api),
        "vm-runner jail",
        env!("CARGO_PKG_VERSION"),
    )
    .data(Arc::clone(&state))
    .boxed();
    let endpoint = match gate {
        Some(gate) => endpoint.data(Arc::new(gate)).boxed(),
        None => endpoint,
    };
    let (endpoint, requests) = crate::traced(Authorized { endpoint, auth }, 16);
    Ok((endpoint, requests, state))
}

struct Authorized {
    endpoint: poem::endpoint::BoxEndpoint<'static, poem::Response>,
    auth: Authenticator,
}
impl Endpoint for Authorized {
    type Output = poem::Response;
    async fn call(&self, mut req: Request) -> poem::Result<Self::Output> {
        tokio::time::timeout(Duration::from_secs(40), async {
            if let Err(reason) = self.auth.verify(req.header("Authorization")).await {
                tracing::Span::current().record("vm_runner.auth.reason", reason.as_str());
                return Ok(Json(crate::Refusal {
                    error: "unauthorized".into(),
                    reason,
                })
                .with_status(StatusCode::UNAUTHORIZED)
                .into_response());
            }
            if req.method() == poem::http::Method::POST {
                // Reserve space for the C6 op/env/cwd envelope added to the C4 request.
                let body = req
                    .take_body()
                    .into_bytes_limit(guest::FRAME_CAP - 64)
                    .await?;
                req.set_body(body);
            }
            self.endpoint.call(req).await
        })
        .await
        .map_err(poem::error::RequestTimeout)?
    }
}

#[cfg(test)]
mod tests;
