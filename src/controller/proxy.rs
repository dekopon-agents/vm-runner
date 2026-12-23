use super::{line::Turn, *};
use crate::{caller::Caller, egress::push, job_wait::JobWait};
use poem::http::HeaderValue;
use poem_openapi::{
    OpenApi, Union,
    param::{Header, Path},
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
pub(crate) mod artifacts;

#[derive(Debug, thiserror::Error)]
pub(super) enum Error {
    #[error("session or job not found")]
    NotFound,
    #[error("precondition_failed")]
    Preconditions(Vec<crate::preconditions::Failure>),
    #[error("jail boot failed: {0}")]
    Boot(&'static str),
    #[error("artifact path refused")]
    Forbidden,
    #[error("artifact service unavailable")]
    Unavailable,
    #[error("this session's line is full; send the request again when an earlier one has answered")]
    Busy,
    #[error("caller disconnected")]
    HungUp,
    #[error("invalid jail response or configuration")]
    Protocol,
    #[error("invalid projected token")]
    Token,
    #[error("kubernetes request failed (status {0})")]
    Kubernetes(u16),
    #[error("jail returned status {0}")]
    Status(u16),
    #[error("jail transport failed (timeout={timeout}, connect={connect})")]
    Http { timeout: bool, connect: bool },
    #[error("configuration I/O failed ({0:?})")]
    Io(std::io::ErrorKind),
    #[error("JSON decoding failed ({0:?})")]
    Json(serde_json::error::Category),
    #[error("invalid UTF-8")]
    Utf8(#[from] std::str::Utf8Error),
    #[error("invalid pod timestamp")]
    Timestamp(#[from] std::num::TryFromIntError),
    #[error("invalid pod address")]
    Address(std::net::AddrParseError),
    #[error("invalid pod URL")]
    Url(#[from] url::ParseError),
}
impl From<kube::Error> for Error {
    fn from(error: kube::Error) -> Self {
        Self::Kubernetes(match error {
            kube::Error::Api(e) => e.code,
            _ => 0,
        })
    }
}
impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.kind())
    }
}
impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error.classify())
    }
}
impl From<jsonwebtoken::errors::Error> for Error {
    fn from(_: jsonwebtoken::errors::Error) -> Self {
        Self::Token
    }
}
impl From<reqwest::Error> for Error {
    fn from(e: reqwest::Error) -> Self {
        Self::Http {
            timeout: e.is_timeout(),
            connect: e.is_connect(),
        }
    }
}
#[derive(ApiResponse)]
enum ResponseError {
    #[oai(status = 403)]
    Forbidden(PlainText<String>),
    #[oai(status = 404)]
    NotFound(PlainText<String>),
    #[oai(status = 503)]
    Unavailable(PlainText<String>),
    #[oai(status = 502)]
    Upstream(Json<ExecResult>),
}
impl From<Error> for ResponseError {
    fn from(error: Error) -> Self {
        let body = PlainText(error.to_string());
        match error {
            Error::NotFound => Self::NotFound(body),
            Error::Forbidden => Self::Forbidden(body),
            Error::Unavailable | Error::Busy | Error::HungUp => Self::Unavailable(body),
            _ => Self::Upstream(Json(refused(&error.to_string()))),
        }
    }
}
#[derive(Object, Serialize)]
#[serde(rename_all = "camelCase")]
#[oai(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Exec {
    argv: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stdin: Option<String>,
    #[oai(validator(minimum(value = "1000"), maximum(value = "25000")))]
    deadline_ms: u32,
}
#[derive(Object, Deserialize)]
#[serde(rename_all = "camelCase")]
#[oai(rename = "ControllerExecuted", rename_all = "camelCase")]
struct Executed {
    exit_code: i32,
    stdout: String,
    stderr: String,
    truncated: bool,
}
#[derive(Object, Deserialize)]
struct ExecRefused {
    reason: String,
    #[serde(skip)]
    #[oai(skip_serializing_if_is_none)]
    preconditions: Option<Vec<crate::preconditions::Failure>>,
    #[serde(default)]
    truncated: bool,
}
#[derive(Union, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
#[oai(discriminator_name = "outcome", rename_all = "snake_case")]
enum ExecResult {
    Executed(Executed),
    NotExecuted(ExecRefused),
}
fn record_exec_result(result: &ExecResult) {
    let span = tracing::Span::current();
    match result {
        ExecResult::Executed(value) => {
            span.record("vm_runner.exec.outcome", "completed");
            span.record("vm_runner.exec.truncated", value.truncated);
        }
        ExecResult::NotExecuted(value) => {
            span.record("vm_runner.exec.outcome", "not-executed");
            span.record("vm_runner.exec.truncated", value.truncated);
        }
    }
}
#[derive(Object, Deserialize)]
#[serde(rename_all = "camelCase")]
#[oai(rename_all = "camelCase")]
struct Pending {
    outcome: Unknown,
    job_id: String,
}
#[derive(poem_openapi::Enum, Deserialize)]
#[serde(rename_all = "snake_case")]
#[oai(rename = "ControllerUnknown", rename_all = "snake_case")]
enum Unknown {
    Unknown,
}
#[derive(Object, Deserialize)]
#[oai(rename = "ControllerRunning")]
struct Running {
    state: RunningState,
}
#[derive(poem_openapi::Enum, Deserialize)]
#[serde(rename_all = "snake_case")]
#[oai(rename_all = "snake_case")]
enum RunningState {
    Running,
}
#[derive(Union, Deserialize)]
#[serde(untagged)]
enum JobStatus {
    Running(Running),
    Complete(ExecResult),
}
#[derive(ApiResponse)]
#[oai(bad_request_handler = "bad_request")]
enum ExecResponse {
    #[oai(status = 200)]
    Complete(Json<ExecResult>),
    #[oai(status = 202)]
    Pending(Json<Pending>),
    #[oai(status = 401)]
    Unauthorized(Json<crate::Refusal>),
    #[oai(status = 400)]
    Invalid(Json<ExecResult>),
    #[oai(status = 413)]
    TooLarge(Json<ExecResult>),
}
fn refused(reason: &str) -> ExecResult {
    ExecResult::NotExecuted(ExecRefused {
        reason: reason.into(),
        preconditions: None,
        truncated: false,
    })
}
fn bad_request(_: poem::Error) -> ExecResponse {
    ExecResponse::Invalid(Json(refused("invalid exec request")))
}
fn millis(duration: Duration) -> i64 {
    duration.as_millis().min(i64::MAX as u128) as i64
}
pub(crate) const BODY_LIMIT: usize = 1_048_576 - 64;
pub(crate) fn oversized() -> poem::Response {
    use poem::IntoResponse;
    ExecResponse::TooLarge(Json(refused("request body too large"))).into_response()
}
#[derive(ApiResponse)]
#[oai(bad_request_handler = "bad_job_request")]
enum JobResponse {
    #[oai(status = 200)]
    Ok(
        Json<JobStatus>,
        #[oai(header = "Preference-Applied")] Option<String>,
    ),
    #[oai(status = 400)]
    Invalid(PlainText<String>),
    #[oai(status = 401)]
    Unauthorized(Json<crate::Refusal>),
}
#[derive(Object, Deserialize)]
pub(crate) struct Cancellation {
    pub(crate) state: CancellationState,
}
#[derive(poem_openapi::Enum, Deserialize)]
#[serde(rename_all = "snake_case")]
#[oai(rename_all = "snake_case")]
pub(crate) enum CancellationState {
    Cancelled,
    Finished,
}
#[derive(ApiResponse)]
enum CancelResponse {
    #[oai(status = 200)]
    Ok(Json<Cancellation>),
    #[oai(status = 401)]
    Unauthorized(Json<crate::Refusal>),
}
fn bad_job_request(_: poem::Error) -> JobResponse {
    JobResponse::Invalid(PlainText("invalid Prefer wait".into()))
}
#[derive(Clone)]
pub(super) struct Job {
    pub(super) session: String,
    jail_id: String,
}
fn cap(result: &mut ExecResult) {
    fn text(value: &mut String) -> bool {
        if value.len() <= 65536 {
            return false;
        }
        value.truncate(value.floor_char_boundary(65536));
        true
    }
    match result {
        ExecResult::Executed(r) => r.truncated |= text(&mut r.stdout) | text(&mut r.stderr),
        ExecResult::NotExecuted(r) => r.truncated |= text(&mut r.reason),
    }
}
pub(super) async fn json<T: serde::de::DeserializeOwned>(
    mut response: reqwest::Response,
) -> Result<T, Error> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if bytes.len() + chunk.len() > 1_048_576 {
            return Err(Error::Protocol);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&bytes)?)
}
fn checked(response: reqwest::Response, status: u16) -> Result<reqwest::Response, Error> {
    if response.status().as_u16() != status {
        return Err(Error::Status(response.status().as_u16()));
    }
    Ok(response)
}
fn job_url(mut jail: url::Url, id: &str) -> Result<url::Url, Error> {
    jail.path_segments_mut()
        .map_err(|()| Error::Protocol)?
        .pop_if_empty()
        .extend(["jobs", id]);
    Ok(jail)
}
struct InFlight<'a> {
    controller: &'a Controller,
    key: String,
    session: Session,
}
impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        if let Ok(mut sessions) = self.controller.sessions.lock()
            && let Some(stored) = sessions.get_mut(&self.key)
        {
            stored.in_flight -= 1;
            stored.active = now();
        }
    }
}
impl Controller {
    fn enter(&self, subject: &str, id: &str) -> Result<InFlight<'_>, Error> {
        let mut sessions = self.sessions.lock().expect("session registry poisoned");
        let (key, stored) = sessions
            .iter_mut()
            .find(|(_, s)| !s.is_retiring() && s.is_owned_by(subject) && s.body.session_id == id)
            .ok_or(Error::NotFound)?;
        stored.in_flight += 1;
        Ok(InFlight {
            controller: self,
            key: key.clone(),
            session: stored.clone(),
        })
    }
    fn heard(&self, session: &str, told: impl FnOnce(&mut Session)) {
        if let Some(stored) = self
            .sessions
            .lock()
            .expect("session registry poisoned")
            .values_mut()
            .find(|s| !s.is_retiring() && s.body.session_id == session)
        {
            told(stored);
        }
    }
    fn job_running(&self, session: &str) {
        self.heard(session, |stored| {
            stored.jail_silent = false;
            stored.active = now();
        });
    }
    fn job_ended(&self, session: &str, id: &str) {
        self.heard(session, |stored| {
            stored.unfinished.remove(id);
            stored.jail_silent = false;
            stored.active = now();
        });
    }
    async fn is_running(&self, subject: &str, id: &str) -> Result<bool, Error> {
        let (_, url) = self.owned_job(subject, id).await?;
        let response = self.send(reqwest::Method::GET, url, None).await?;
        if matches!(response.status().as_u16(), 202 | 404) {
            return Ok(false);
        }
        let status = json(checked(response, 200)?).await?;
        Ok(matches!(status, JobStatus::Running(_)))
    }
    // The guest runs one command at a time, so the oldest unfinished job answers for those behind it.
    async fn ask_after(
        &self,
        subject: &str,
        session: &str,
        jobs: &BTreeSet<String>,
    ) -> Result<(), Error> {
        for id in jobs {
            if self.is_running(subject, id).await? {
                self.job_running(session);
                return Ok(());
            }
            self.job_ended(session, id);
        }
        Ok(())
    }
    // Nobody may ever read a job, so its VM's idle time cannot wait for a read to say it is over.
    pub(super) async fn ask_after_jobs(&self) {
        let with_jobs: Vec<_> = self
            .sessions
            .lock()
            .expect("session registry poisoned")
            .values()
            .filter(|s| !s.is_retiring() && !s.unfinished.is_empty())
            .filter_map(|s| {
                let subject = s.subject.clone()?;
                Some((subject, s.body.session_id.clone(), s.unfinished.clone()))
            })
            .collect();
        let asked = with_jobs.into_iter().map(|(subject, session, jobs)| async move {
            let asking = self.ask_after(&subject, &session, &jobs);
            let error = match tokio::time::timeout(SWEEP_TIMEOUT, asking).await {
                // Its reader or its pod's end got here first.
                Ok(Ok(()) | Err(Error::NotFound)) => return,
                Ok(Err(error)) => error,
                Err(_elapsed) => Error::Http {
                    timeout: true,
                    connect: false,
                },
            };
            self.heard(&session, |stored| stored.jail_silent = true);
            tracing::warn!(name: "vm_runner.job.unheard", target: crate::config::Category::VmExec.target(), {
                telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmExec),
                vm_runner.session_id = %session,
                %error,
            }, "could not ask whether a job still runs; its session counts as idle since the last answer");
        });
        futures_util::future::join_all(asked).await;
    }
    pub(super) async fn request(
        &self,
        method: reqwest::Method,
        url: url::Url,
    ) -> Result<reqwest::RequestBuilder, Error> {
        let jails = self
            .config
            .jails
            .as_ref()
            .ok_or(Error::Boot("jail unavailable"))?;
        let bytes = super::pods::read(&jails.token_file).await?;
        let token = std::str::from_utf8(&bytes)?.trim();
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()?;
        let mut request = client.request(method, url).bearer_auth(token);
        let mut headers = std::collections::HashMap::new();
        use opentelemetry::propagation::TextMapPropagator;
        use tracing_opentelemetry::OpenTelemetrySpanExt;
        opentelemetry_sdk::propagation::TraceContextPropagator::new()
            .inject_context(&tracing::Span::current().context(), &mut headers);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        Ok(request)
    }
    pub(super) async fn send(
        &self,
        method: reqwest::Method,
        url: url::Url,
        exec: Option<(&Exec, Option<&HeaderValue>)>,
    ) -> Result<reqwest::Response, Error> {
        let mut request = self.request(method, url).await?;
        if let Some((exec, push)) = exec {
            request = request.json(exec);
            if let Some(push) = push {
                request = request.header(push::HEADER, push);
            }
        }
        Ok(request.send().await?)
    }
    async fn submit(
        &self,
        subject: &str,
        id: &str,
        exec: &Exec,
        headers: &hyper::HeaderMap,
        caller: &Caller,
        admission_wait: Duration,
    ) -> Result<ExecResponse, Error> {
        let push = headers.get(push::HEADER);
        let abandoned = || {
            tracing::Span::current().record("vm_runner.exec.outcome", "cancelled");
            Ok(ExecResponse::Complete(Json(refused("cancelled"))))
        };
        let queued = std::time::Instant::now();
        let in_flight = self.enter(subject, id);
        let entered = match &in_flight {
            Ok(vm) => vm.session.line.command(caller).await,
            Err(_not_found) => Err(Error::NotFound),
        };
        tracing::Span::current().record(
            "vm_runner.exec.lane_wait_ms",
            millis(admission_wait + queued.elapsed()),
        );
        let (turn, starting) = match entered {
            Ok(entered) => entered,
            Err(Error::HungUp) => return abandoned(),
            Err(Error::Busy) => {
                let result = refused("lane_full");
                record_exec_result(&result);
                return Ok(ExecResponse::Complete(Json(result)));
            }
            Err(error) => return Err(error),
        };
        // The start ahead may have booted or retired this VM since the caller joined its line.
        let (key, session) = self.session(subject, id)?;
        // The VM's line serializes this check and dispatch, so its 64 hold. Commands on different
        // VMs can pass the 1024 together, by at most one each.
        let full = {
            let jobs = self.jobs.lock().expect("job registry poisoned");
            jobs.len() >= 1024 || jobs.values().filter(|job| job.session == id).count() >= 64
        };
        if full {
            let span = tracing::Span::current();
            span.record("vm_runner.exec.outcome", "not-executed");
            span.record("vm_runner.exec.truncated", false);
            return Ok(ExecResponse::Complete(Json(refused("job_capacity"))));
        }
        let cold = session.pod.is_none();
        let boot_start = std::time::Instant::now();
        let boot = self.boot_with(&key, &session, headers, starting);
        tokio::pin!(boot);
        let (boot_result, turn) = tokio::select! {
            biased;
            result = &mut boot => (result, Some(turn)),
            // This request's worker finishes the start, so the next command finds one VM, not two.
            () = caller.disconnected() => {
                drop(turn);
                (boot.await, None)
            }
        };
        tracing::Span::current().record(
            "vm_runner.exec.boot_wait_ms",
            if cold {
                millis(boot_start.elapsed())
            } else {
                0
            },
        );
        if let Err(error) = boot_result {
            let result = match error {
                Error::Preconditions(failures) => ExecResult::NotExecuted(ExecRefused {
                    reason: "precondition_failed".into(),
                    truncated: false,
                    preconditions: Some(failures),
                }),
                Error::Boot(_) => {
                    tracing::warn!(name: "vm_runner.exec.not_started", target: crate::config::Category::VmExec.target(), {
                        telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmExec),
                        cause = %error,
                    }, "exec not started");
                    refused("boot_failure")
                }
                other => return Err(other),
            };
            record_exec_result(&result);
            return Ok(ExecResponse::Complete(Json(result)));
        }
        let (key, session) = self.session(subject, id)?;
        let Some(_turn) = turn else {
            return abandoned();
        };
        let dispatched = async {
            let address = self.target(&key, &session).await?;
            let response = self
                .send(
                    reqwest::Method::POST,
                    address.join("exec")?,
                    Some((exec, push)),
                )
                .await?;
            Ok::<_, Error>((address, response))
        };
        let (address, response) = tokio::select! {
            biased;
            // Ahead of the hang-up: a 202 that has arrived names a job that only a DELETE can end.
            dispatched = dispatched => dispatched?,
            // Closing the connection makes the jail end a command whose job ID it has not returned.
            () = session.line.retired() => return Err(Error::NotFound),
            () = caller.disconnected() => return abandoned(),
        };
        if response.status().as_u16() == 202 {
            let pending: Pending = json(response).await?;
            if pending.job_id.is_empty() || pending.job_id.len() > 128 {
                return Err(Error::Protocol);
            }
            if caller.hung_up() {
                let url = job_url(address, &pending.job_id)?;
                checked(self.send(reqwest::Method::DELETE, url, None).await?, 200)?;
                return abandoned();
            }
            let job_id = uuid::Uuid::now_v7().to_string();
            let mut sessions = self.sessions.lock().expect("session registry poisoned");
            let stored = sessions
                .get_mut(&key)
                .filter(|s| !s.is_retiring())
                .ok_or(Error::NotFound)?;
            stored.unfinished.insert(job_id.clone());
            stored.jail_silent = false;
            self.jobs.lock().expect("job registry poisoned").insert(
                job_id.clone(),
                Job {
                    session: id.into(),
                    jail_id: pending.job_id,
                },
            );
            tracing::Span::current().record("vm_runner.exec.outcome", "pending");
            Ok(ExecResponse::Pending(Json(Pending {
                outcome: Unknown::Unknown,
                job_id,
            })))
        } else {
            let mut result = json(checked(response, 200)?).await?;
            self.session(subject, id)?;
            cap(&mut result);
            record_exec_result(&result);
            Ok(ExecResponse::Complete(Json(result)))
        }
    }
    async fn read_turn(&self, subject: &str, id: &str, caller: &Caller) -> Result<Turn, Error> {
        self.session(subject, id)?.1.line.read(caller).await
    }
    async fn job_turn(
        &self,
        subject: &str,
        id: &str,
        wait: Option<JobWait>,
        caller: &Caller,
    ) -> Result<Turn, Error> {
        let session = self
            .jobs
            .lock()
            .expect("job registry poisoned")
            .get(id)
            .map(|job| job.session.clone())
            .ok_or(Error::NotFound)?;
        let line = self.session(subject, &session)?.1.line;
        match wait {
            Some(_) => line.wait(caller).await,
            None => line.read(caller).await,
        }
    }
    async fn owned_job(&self, subject: &str, id: &str) -> Result<(Job, url::Url), Error> {
        let job = self
            .jobs
            .lock()
            .expect("job registry poisoned")
            .get(id)
            .cloned()
            .ok_or(Error::NotFound)?;
        let (key, session) = self.session(subject, &job.session)?;
        let pod = self
            .pods
            .get_opt(session.pod.as_ref().ok_or(Error::NotFound)?)
            .await?;
        let pod = match pod {
            Some(pod) if !terminal_pod(&pod) => pod,
            terminal => {
                let mut sessions = self.sessions.lock().expect("session registry poisoned");
                if let Some(stored) = sessions.get_mut(&key).filter(|s| !s.is_retiring()) {
                    stored.retire(EndReason::Terminal);
                    stored.pod_end = terminal.as_ref().map(PodEnd::from_pod).unwrap_or_default();
                    stored.pod_read = true;
                }
                self.drop_retired_jobs(&sessions);
                return Err(Error::NotFound);
            }
        };
        let address = self.address(&pod)?.ok_or(Error::Boot("jail not ready"))?;
        let url = job_url(address, &job.jail_id)?;
        Ok((job, url))
    }
    async fn cancel(&self, subject: &str, id: &str) -> Result<CancelResponse, Error> {
        let (job, url) = self.owned_job(subject, id).await?;
        let response = self.send(reqwest::Method::DELETE, url, None).await?;
        if response.status().as_u16() == 404 {
            self.jobs.lock().expect("job registry poisoned").remove(id);
            self.job_ended(&job.session, id);
            return Err(Error::NotFound);
        }
        let cancellation: Cancellation = json(checked(response, 200)?).await?;
        let state = match cancellation.state {
            CancellationState::Cancelled => {
                self.jobs.lock().expect("job registry poisoned").remove(id);
                "cancelled"
            }
            CancellationState::Finished => "completed",
        };
        self.job_ended(&job.session, id);
        tracing::Span::current().record("vm_runner.job.state", state);
        Ok(CancelResponse::Ok(Json(cancellation)))
    }
    async fn job(
        &self,
        subject: &str,
        id: &str,
        wait: Option<JobWait>,
    ) -> Result<JobResponse, Error> {
        let (job, url) = self.owned_job(subject, id).await?;
        let mut request = self.request(reqwest::Method::GET, url).await?;
        let mut expected_preference = None;
        if let Some(wait) = wait {
            let remaining = wait
                .deadline
                .saturating_duration_since(tokio::time::Instant::now());
            let budget = remaining.saturating_sub(Duration::from_secs(1));
            let forwarded_seconds = u64::from(wait.requested_seconds).min(budget.as_secs());
            if forwarded_seconds == 0 {
                return Err(Error::Http {
                    timeout: true,
                    connect: false,
                });
            }
            let preference = format!("wait={forwarded_seconds}");
            expected_preference = Some(preference.clone());
            request = request.header("Prefer", preference).timeout(remaining);
        }
        let response = request.send().await?;
        let acknowledged = expected_preference.is_some_and(|expected| {
            response
                .headers()
                .get("Preference-Applied")
                .is_some_and(|value| value == expected.as_str())
        });
        let applied = wait.filter(|_| acknowledged).map(JobWait::applied);
        if response.status().as_u16() == 404 {
            self.jobs.lock().expect("job registry poisoned").remove(id);
            self.job_ended(&job.session, id);
            tracing::Span::current().record("vm_runner.job.state", "not_found");
            return Err(Error::NotFound);
        }
        if response.status().as_u16() == 202 {
            let _: Pending = json(response).await?;
            self.session(subject, &job.session)?;
            tracing::Span::current().record("vm_runner.job.state", "unknown");
            self.job_ended(&job.session, id);
            self.jobs.lock().expect("job registry poisoned").remove(id);
            return Ok(JobResponse::Ok(
                Json(JobStatus::Complete(refused("unknown"))),
                applied,
            ));
        }
        let mut status = json(checked(response, 200)?).await?;
        self.session(subject, &job.session)?;
        match &mut status {
            JobStatus::Complete(result) => {
                self.jobs.lock().expect("job registry poisoned").remove(id);
                self.job_ended(&job.session, id);
                cap(result);
                tracing::Span::current().record("vm_runner.job.state", "completed");
            }
            JobStatus::Running(_) => {
                self.job_running(&job.session);
                tracing::Span::current().record("vm_runner.job.state", "running");
            }
        }
        Ok(JobResponse::Ok(Json(status), applied))
    }
}
pub(crate) struct Api;
fn controller(state: &crate::State) -> Result<&Arc<Controller>, ResponseError> {
    state
        .controller
        .as_ref()
        .ok_or_else(|| ResponseError::Unavailable(PlainText("jails are not configured".into())))
}
#[OpenApi]
impl Api {
    #[oai(path = "/v1/sessions/:id/exec", method = "post")]
    async fn exec(
        &self,
        request: &poem::Request,
        state: poem::web::Data<&Arc<crate::State>>,
        id: Path<String>,
        #[oai(name = "x-dekopon-egress-push")] _push: Header<Option<String>>,
        #[oai(name = "x-dekopon-vm-precondition")] _preconditions: Header<Option<String>>,
        body: Json<Exec>,
    ) -> Result<ExecResponse, ResponseError> {
        let subject = match state.authenticate(request).await {
            Ok(s) => s,
            Err(r) => return Ok(ExecResponse::Unauthorized(Json(r))),
        };
        if body.argv.first().is_none_or(String::is_empty) {
            return Ok(ExecResponse::Invalid(Json(refused("invalid exec request"))));
        }
        if let Err(error) = push::Push::decode(request.headers()) {
            return Ok(ExecResponse::Invalid(Json(refused(&error.to_string()))));
        }
        let span = tracing::info_span!(
            target: crate::config::Category::VmExec.target(), "vm_runner.exec",
            telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmExec),
            vm_runner.session_id = crate::egress::cut(&id.0),
            vm_runner.exec.lane_wait_ms = tracing::field::Empty,
            vm_runner.exec.boot_wait_ms = tracing::field::Empty,
            vm_runner.exec.outcome = tracing::field::Empty,
            vm_runner.exec.truncated = tracing::field::Empty,
            error = tracing::field::Empty
        );
        let caller = request.data::<Caller>().ok_or(Error::Protocol)?;
        let crate::AdmissionWait(admission_wait) = *request
            .data::<crate::AdmissionWait>()
            .ok_or(Error::Protocol)?;
        let result = controller(&state)?
            .submit(
                &subject,
                &id,
                &body,
                request.headers(),
                caller,
                admission_wait,
            )
            .instrument(span.clone())
            .await;
        if let Err(e) = &result {
            span.record("vm_runner.exec.outcome", "failed");
            span.record("error", tracing::field::display(e));
        }
        Ok(result?)
    }
    #[oai(path = "/v1/jobs/:jobId", method = "get")]
    async fn job(
        &self,
        request: &poem::Request,
        state: poem::web::Data<&Arc<crate::State>>,
        #[oai(name = "jobId")] job_id: Path<String>,
        #[oai(name = "Prefer")] _prefer: Header<Option<String>>,
    ) -> Result<JobResponse, ResponseError> {
        let subject = match state.authenticate(request).await {
            Ok(s) => s,
            Err(r) => return Ok(JobResponse::Unauthorized(Json(r))),
        };
        let wait = request.extensions().get::<JobWait>().copied();
        let span = tracing::info_span!(target: crate::config::Category::VmExec.target(), "vm_runner.job.get",
            telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmExec),
            vm_runner.job.wait_ms = wait.map_or(0, |wait| wait.requested_seconds * 1000),
            vm_runner.job.state = "failed");
        let caller = request.data::<Caller>().ok_or(Error::Protocol)?;
        let controller = controller(&state)?;
        let result = async {
            let _turn = controller.job_turn(&subject, &job_id, wait, caller).await?;
            controller.job(&subject, &job_id, wait).await
        }
        .instrument(span.clone())
        .await;
        if let Err(Error::NotFound) = &result {
            span.record("vm_runner.job.state", "not_found");
        }
        Ok(result?)
    }
    #[oai(path = "/v1/jobs/:jobId", method = "delete")]
    async fn cancel_job(
        &self,
        request: &poem::Request,
        state: poem::web::Data<&Arc<crate::State>>,
        #[oai(name = "jobId")] job_id: Path<String>,
    ) -> Result<CancelResponse, ResponseError> {
        let subject = match state.authenticate(request).await {
            Ok(s) => s,
            Err(r) => return Ok(CancelResponse::Unauthorized(Json(r))),
        };
        let span = tracing::info_span!(target: crate::config::Category::VmExec.target(), "vm_runner.job.cancel",
            telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmExec),
            vm_runner.job.state = "failed",
            error = tracing::field::Empty);
        let result = controller(&state)?
            .cancel(&subject, &job_id)
            .instrument(span.clone())
            .await;
        match &result {
            Ok(_) => {}
            Err(Error::NotFound) => {
                span.record("vm_runner.job.state", "not_found");
            }
            Err(error) => {
                span.record("error", tracing::field::display(error));
            }
        }
        Ok(result?)
    }
}
#[cfg(test)]
pub(crate) mod tests;
