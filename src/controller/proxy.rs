use super::{line::Starting, *};
use crate::{Admitted, caller::Caller, egress::push, files, preconditions};
use poem::http::StatusCode;
use poem_openapi::{
    ApiResponse, OpenApi, Union,
    param::{Header, Path, Query},
    payload::Json,
};
use serde::{Deserialize, Serialize};
use tokio::time::{Instant, sleep_until, timeout_at};
pub(crate) mod copies;

const LEAVING_POLL: Duration = Duration::from_secs(1);

#[derive(Debug, thiserror::Error)]
pub(super) enum Error {
    #[error("{0}")]
    Invalid(String),
    #[error(
        "name a VM {{profile}}.{{name}}, such as small.build-1; a name is a-z, 0-9 and -, at most 63 long"
    )]
    BadName,
    #[error("no profile here is named {asked:?}; there {}", are(.known))]
    BadProfile { asked: String, known: Vec<String> },
    #[error("{}", .0.message)]
    Quota(budget::Full),
    #[error(
        "this VM is not running, so there is nothing to copy out; a command or a copy in starts it"
    )]
    NotRunning,
    #[error(
        "this VM needs a login to start and a copy cannot carry one; run a command in it first, then copy"
    )]
    NeedsCommand,
    #[error("send Content-Length with the file's size in bytes")]
    LengthRequired,
    #[error(
        "the request is larger than {0} bytes; copy the input in as a file and read it in the command"
    )]
    BodyTooLarge(u64),
    #[error(transparent)]
    Copy(#[from] files::Refused),
    #[error("too many requests already wait for this VM; send it again when one has answered")]
    Busy,
    #[error("the VM was still running an earlier command at this one's time limit; send it again")]
    LateTurn,
    #[error("the VM is still starting and will go on; send it again in a minute")]
    StillStarting,
    #[error("the VM is still stopping and has not started again; send it again in a minute")]
    StillStopping,
    #[error("the VM ended while this waited; send it again to start a new one")]
    Ended,
    #[error("caller disconnected")]
    HungUp,
    #[error("precondition_failed")]
    Preconditions(Vec<preconditions::Failure>),
    #[error("the VM did not start ({0}); send it again, and tell the operator if it fails twice")]
    Boot(&'static str),
    #[error(
        "the VM did not start: its disk is damaged and could not be repaired; close the VM to start again with an empty one, which deletes its files"
    )]
    DiskDamaged,
    #[error(
        "the VM's disk could not be made ready: {0}; send it again, and tell the operator if it fails twice"
    )]
    Disk(#[from] drives::Error),
    #[error("{0}, so the command may have run; look before you send it again")]
    Unknown(String),
    #[error("jails are not configured")]
    Unavailable,
    #[error("invalid jail response or configuration")]
    Protocol,
    #[error("invalid projected token")]
    Token,
    #[error("kubernetes request failed (status {0})")]
    Kubernetes(u16),
    #[error("jail returned status {0}")]
    Status(u16),
    #[error(
        "another VM answered at this VM's address, so nothing was done and a login was not used; send it again"
    )]
    AnotherVm,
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
fn are(names: &[String]) -> String {
    match names {
        [] => "are none".into(),
        [only] => format!("is {only}"),
        [first @ .., last] => format!("are {} and {last}", first.join(", ")),
    }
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
impl Error {
    pub(super) fn jail(status: u16) -> Self {
        match status {
            421 => Self::AnotherVm,
            status => Self::Status(status),
        }
    }
    fn status(&self) -> StatusCode {
        match self {
            Self::Invalid(_) | Self::BadName | Self::BadProfile { .. } | Self::Quota(_) => {
                StatusCode::BAD_REQUEST
            }
            Self::NotRunning => StatusCode::NOT_FOUND,
            Self::NeedsCommand | Self::Preconditions(_) => StatusCode::CONFLICT,
            Self::LengthRequired => StatusCode::LENGTH_REQUIRED,
            Self::BodyTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Copy(refused) => refused.status(),
            Self::Busy | Self::Ended | Self::HungUp | Self::Unavailable => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            Self::LateTurn | Self::StillStarting | Self::StillStopping => {
                StatusCode::GATEWAY_TIMEOUT
            }
            _ => StatusCode::BAD_GATEWAY,
        }
    }
    fn reason(&self) -> &'static str {
        match self {
            Self::Invalid(_) => "invalid_request",
            Self::BadName => "bad_name",
            Self::BadProfile { .. } => "bad_profile",
            Self::Quota(_) => "quota",
            Self::NotRunning => "not_running",
            Self::NeedsCommand => "needs_command",
            Self::LengthRequired => "length_required",
            Self::BodyTooLarge(_) => "request_too_large",
            Self::Copy(refused) => refused.reason(),
            Self::Busy => "too_many_waiting",
            Self::LateTurn => "still_busy",
            Self::StillStarting | Self::StillStopping => "still_starting",
            Self::Ended => "vm_ended",
            Self::HungUp => "cancelled",
            Self::Preconditions(_) => "precondition_failed",
            Self::Boot(_) | Self::DiskDamaged => "boot_failure",
            Self::Unavailable => "unavailable",
            _ => "runner_failed",
        }
    }
    fn not_executed(self) -> NotExecuted {
        let mut result = NotExecuted {
            reason: self.reason().into(),
            message: Some(self.to_string()),
            ..NotExecuted::default()
        };
        match self {
            Self::Quota(full) => {
                result.sessions_in_use = full.sessions_in_use;
                result.max_sessions = full.max_sessions;
            }
            Self::Copy(files::Refused::FileTooLarge { bytes, max_bytes }) => {
                result.bytes = Some(bytes);
                result.max_bytes = Some(max_bytes);
            }
            Self::Preconditions(failures) => {
                result.message = None;
                result.preconditions = Some(failures);
            }
            _ => {}
        }
        result
    }
}
#[derive(Default, Object, Deserialize)]
#[serde(rename_all = "camelCase")]
#[oai(rename_all = "camelCase")]
pub(crate) struct NotExecuted {
    reason: String,
    #[oai(skip_serializing_if_is_none)]
    message: Option<String>,
    #[oai(skip_serializing_if_is_none)]
    preconditions: Option<Vec<preconditions::Failure>>,
    #[serde(default)]
    #[oai(default, skip_serializing_if = "std::ops::Not::not")]
    truncated: bool,
    #[oai(skip_serializing_if_is_none)]
    sessions_in_use: Option<u64>,
    #[oai(skip_serializing_if_is_none)]
    max_sessions: Option<u32>,
    #[oai(skip_serializing_if_is_none)]
    bytes: Option<u64>,
    #[oai(skip_serializing_if_is_none)]
    max_bytes: Option<u64>,
}
#[derive(Object)]
struct Unknown {
    message: String,
}
#[derive(Union)]
#[oai(discriminator_name = "outcome", rename_all = "snake_case")]
enum VmRefusal {
    NotExecuted(NotExecuted),
    Unknown(Unknown),
}
impl From<Error> for VmRefusal {
    fn from(error: Error) -> Self {
        match error {
            Error::Unknown(_) | Error::Copy(files::Refused::Unconfirmed { .. }) => {
                Self::Unknown(Unknown {
                    message: error.to_string(),
                })
            }
            error => Self::NotExecuted(error.not_executed()),
        }
    }
}
// Every refusal but the 400 and 401 that a route's own response carries.
#[derive(ApiResponse)]
enum Refused {
    #[oai(status = 403)]
    Forbidden(Json<Box<VmRefusal>>),
    #[oai(status = 404)]
    NotFound(Json<Box<VmRefusal>>),
    #[oai(status = 409)]
    Conflict(Json<Box<VmRefusal>>),
    #[oai(status = 411)]
    LengthRequired(Json<Box<VmRefusal>>),
    #[oai(status = 413)]
    TooLarge(Json<Box<VmRefusal>>),
    #[oai(status = 501)]
    TooOld(Json<Box<VmRefusal>>),
    #[oai(status = 502)]
    Upstream(Json<Box<VmRefusal>>),
    #[oai(status = 503)]
    Unavailable(Json<Box<VmRefusal>>),
    #[oai(status = 504)]
    Late(Json<Box<VmRefusal>>),
    #[oai(status = 507)]
    Full(Json<Box<VmRefusal>>),
}
impl From<Error> for Refused {
    fn from(error: Error) -> Self {
        let status = error.status();
        let body = Json(Box::new(error.into()));
        match status {
            StatusCode::FORBIDDEN => Self::Forbidden(body),
            StatusCode::NOT_FOUND => Self::NotFound(body),
            StatusCode::CONFLICT => Self::Conflict(body),
            StatusCode::LENGTH_REQUIRED => Self::LengthRequired(body),
            StatusCode::PAYLOAD_TOO_LARGE => Self::TooLarge(body),
            StatusCode::NOT_IMPLEMENTED => Self::TooOld(body),
            StatusCode::SERVICE_UNAVAILABLE => Self::Unavailable(body),
            StatusCode::GATEWAY_TIMEOUT => Self::Late(body),
            StatusCode::INSUFFICIENT_STORAGE => Self::Full(body),
            _ => Self::Upstream(body),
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
    #[oai(validator(minimum(value = "1000"), maximum(value = "240000")))]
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
    timed_out: bool,
}
#[derive(Union, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
#[oai(discriminator_name = "outcome", rename_all = "snake_case")]
enum ExecResult {
    Executed(Executed),
    NotExecuted(NotExecuted),
}
impl ExecResult {
    fn record(&self) {
        let span = tracing::Span::current();
        let (outcome, truncated) = match self {
            Self::Executed(value) => ("completed", value.truncated),
            Self::NotExecuted(value) if value.reason == "cancelled" => ("cancelled", false),
            Self::NotExecuted(value) => ("not-executed", value.truncated),
        };
        span.record("vm_runner.exec.outcome", outcome);
        span.record("vm_runner.exec.truncated", truncated);
    }
}
#[derive(ApiResponse)]
#[oai(bad_request_handler = "invalid_exec")]
enum ExecResponse {
    #[oai(status = 200)]
    Complete(Json<ExecResult>),
    #[oai(status = 400)]
    Invalid(Json<Box<VmRefusal>>),
    #[oai(status = 401)]
    Unauthorized(Json<crate::Refusal>),
}
fn invalid_exec(error: poem::Error) -> ExecResponse {
    ExecResponse::Invalid(Json(Box::new(Error::Invalid(error.to_string()).into())))
}
fn millis(duration: Duration) -> i64 {
    duration.as_millis().min(i64::MAX as u128) as i64
}
pub(crate) const BODY_LIMIT: usize = 1_048_576 - 64;
pub(crate) fn oversized() -> poem::Response {
    use poem::IntoResponse;
    Refused::from(Error::BodyTooLarge(BODY_LIMIT as u64)).into_response()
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

// What a request asks of a VM, which decides whether it may start one.
#[derive(Clone, Copy)]
pub(super) enum Use {
    Command,
    CopyIn,
    CopyOut,
}
impl Use {
    pub(super) fn may_start(
        self,
        profile: &Profile,
        drive: Option<&Attached>,
    ) -> Result<(), Error> {
        match self {
            Self::Command => Ok(()),
            Self::CopyOut if !drive.is_some_and(|drive| drive.kept) => Err(Error::NotRunning),
            Self::CopyIn | Self::CopyOut if !profile.preconditions.is_empty() => {
                Err(Error::NeedsCommand)
            }
            Self::CopyIn | Self::CopyOut => Ok(()),
        }
    }
}
// A VM that has one of these is in use; its idle time counts from the drop of the last.
pub(super) struct InUse {
    controller: Arc<Controller>,
    pub(super) key: String,
    // Not the key, which is the pod's name for a VM from before a restart.
    pub(super) session: String,
    pub(super) line: Arc<line::Line>,
}
impl Drop for InUse {
    fn drop(&mut self) {
        if let Ok(mut sessions) = self.controller.sessions.lock()
            && let Some(stored) = sessions.get_mut(&self.key)
        {
            stored.in_flight -= 1;
            stored.active = now();
            self.controller.record_use(stored);
        }
    }
}
// One request's hold on its VM and how long it may take.
struct Request<'a> {
    vm: Arc<InUse>,
    purpose: Use,
    caller: &'a Caller,
    ends: Instant,
    admitted: &'a Admitted,
}
impl Controller {
    pub(super) fn claim(
        self: &Arc<Self>,
        subject: &str,
        vm: &str,
        purpose: Use,
    ) -> Result<InUse, Error> {
        let mut sessions = self.sessions.lock().expect("session registry poisoned");
        let key = self.find_or_reserve(&mut sessions, subject, vm, purpose)?;
        let stored = sessions.get_mut(&key).ok_or(Error::Ended)?;
        stored.in_flight += 1;
        self.record_use(stored);
        tracing::Span::current().record("vm_runner.session_id", &stored.body.session_id);
        Ok(InUse {
            controller: Arc::clone(self),
            line: Arc::clone(&stored.line),
            session: stored.body.session_id.clone(),
            key,
        })
    }
    // A claim that first lets this name's last VM leave its drive.
    async fn admit(
        self: &Arc<Self>,
        subject: &str,
        vm: &str,
        purpose: Use,
        caller: &Caller,
        ends: Instant,
    ) -> Result<InUse, Error> {
        let mut look = tokio::time::interval(LEAVING_POLL);
        loop {
            match self.claim(subject, vm, purpose) {
                Err(Error::StillStopping) => {}
                claimed => return claimed,
            }
            tokio::select! {
                biased;
                () = caller.disconnected() => return Err(Error::HungUp),
                () = sleep_until(ends) => return Err(Error::StillStopping),
                () = async {
                    look.tick().await;
                    self.finish(self.leaving(subject, vm), now()).await;
                } => {}
            }
        }
    }
    // Only the jail that was started for `session` takes the request.
    pub(super) async fn request(
        &self,
        session: &str,
        method: reqwest::Method,
        url: url::Url,
        timeout: Duration,
    ) -> Result<reqwest::RequestBuilder, Error> {
        let jails = self.config.jails.as_ref().ok_or(Error::Unavailable)?;
        let bytes = super::pods::read(&jails.token_file).await?;
        let token = std::str::from_utf8(&bytes)?.trim();
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .build()?;
        let mut request = client
            .request(method, url)
            .bearer_auth(token)
            .header(preconditions::SESSION, session);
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
    // The start has its own worker, so it goes on when this request leaves it, and the next one
    // finds one VM, not two.
    async fn ready(
        self: &Arc<Self>,
        request: &Request<'_>,
        headers: &hyper::HeaderMap,
        starting: Starting,
    ) -> Result<url::Url, Error> {
        // The start ahead may have booted or retired this VM since the caller joined its line.
        let session = self.current(&request.vm.key)?;
        let cold = session.pod.is_none();
        if cold {
            let profile = self.config.profiles.get(&session.body.profile);
            request.purpose.may_start(
                profile.ok_or(Error::Boot("profile unavailable"))?,
                session.drive.as_ref(),
            )?;
        }
        let controller = Arc::clone(self);
        let vm = Arc::clone(&request.vm);
        let permit = Arc::clone(&request.admitted.permit);
        let headers = headers.clone();
        let runtime = tokio::runtime::Handle::current();
        let dispatch = tracing::dispatcher::get_default(Clone::clone);
        let span = tracing::Span::current();
        let began = Instant::now();
        let start = tokio::task::spawn_blocking(move || {
            // Shutdown waits for the permit, and the VM is in use until the start is over.
            let _held = permit;
            tracing::dispatcher::with_default(&dispatch, || {
                runtime.block_on(
                    controller
                        .boot_with(&vm.key, &session, &headers, starting)
                        .instrument(span),
                )
            })
        });
        let started = tokio::select! {
            biased;
            started = start => started.map_err(std::io::Error::other)?,
            () = request.caller.disconnected() => Err(Error::HungUp),
            () = sleep_until(request.ends) => Err(Error::StillStarting),
        };
        tracing::Span::current().record(
            "vm_runner.exec.boot_wait_ms",
            if cold { millis(began.elapsed()) } else { 0 },
        );
        let address = started?;
        tokio::select! {
            biased;
            () = request.caller.disconnected() => Err(Error::HungUp),
            () = request.vm.line.retired() => Err(Error::Ended),
            () = std::future::ready(()) => Ok(address),
        }
    }
    async fn exec(
        self: &Arc<Self>,
        subject: &str,
        vm: &str,
        mut exec: Exec,
        request: &poem::Request,
    ) -> Result<ExecResult, Error> {
        let caller = request.data::<Caller>().ok_or(Error::Protocol)?;
        let admitted = request.data::<Admitted>().ok_or(Error::Protocol)?;
        let request_headers = request.headers();
        let ends = admitted.arrived + Duration::from_millis(exec.deadline_ms.into());
        let claimed = self.admit(subject, vm, Use::Command, caller, ends).await?;
        let request = Request {
            vm: Arc::new(claimed),
            purpose: Use::Command,
            caller,
            ends,
            admitted,
        };
        let line = &request.vm.line;
        let entered = timeout_at(request.ends, line.command(caller)).await;
        tracing::Span::current().record(
            "vm_runner.exec.lane_wait_ms",
            millis(admitted.arrived.elapsed()),
        );
        let (_turn, starting) = match entered {
            Ok(entered) => entered?,
            Err(_elapsed) if line.is_starting() => return Err(Error::StillStarting),
            Err(_elapsed) => return Err(Error::LateTurn),
        };
        let address = self.ready(&request, request_headers, starting).await?;
        // The command has what the start left of its limit, and the answer a little longer to come back.
        let left = request.ends.saturating_duration_since(Instant::now());
        exec.deadline_ms = u32::try_from(left.as_millis())?;
        if exec.deadline_ms == 0 {
            return Err(Error::StillStarting);
        }
        let mut command = self
            .request(
                &request.vm.session,
                reqwest::Method::POST,
                address.join("exec")?,
                left + Duration::from_secs(15),
            )
            .await?
            .json(&exec);
        if let Some(push) = request_headers.get(push::HEADER) {
            command = command.header(push::HEADER, push);
        }
        let profile = vm
            .split_once('.')
            .and_then(|(name, _)| self.config.profiles.get(name));
        if profile.is_none_or(|profile| profile.preconditions.is_empty()) {
            preconditions::unused(request_headers);
        } else {
            for logins in request_headers.get_all(preconditions::HEADER) {
                let mut logins = logins.clone();
                logins.set_sensitive(true);
                command = command.header(preconditions::HEADER, logins);
            }
        }
        let ended = if self.drives.is_some() {
            "the VM was stopped or closed"
        } else {
            "the VM was closed"
        };
        let answered = async {
            let response = command.send().await.map_err(|error| {
                let connect = error.is_connect();
                let error = Error::from(error);
                if connect {
                    error
                } else {
                    Error::Unknown(error.to_string())
                }
            })?;
            match response.status().as_u16() {
                200 => json(response)
                    .await
                    .map_err(|error| Error::Unknown(error.to_string())),
                502 => Err(Error::Unknown("the VM stopped answering".into())),
                status => Err(Error::jail(status)),
            }
        };
        let mut result = tokio::select! {
            biased;
            answered = answered => answered?,
            // Closing the connection makes the jail end the command.
            () = line.retired() => return Err(Error::Unknown(ended.into())),
            () = caller.disconnected() => return Err(Error::HungUp),
        };
        cap(&mut result);
        Ok(result)
    }
}
pub(crate) struct Api;
fn controller(state: &crate::State) -> Result<&Arc<Controller>, Error> {
    state.controller.as_ref().ok_or(Error::Unavailable)
}
fn failed(error: &Error) {
    let span = tracing::Span::current();
    let outcome = match error {
        Error::Unknown(_) | Error::Copy(files::Refused::Unconfirmed { .. }) => "unknown",
        error if error.status() == StatusCode::BAD_REQUEST => "not-executed",
        _ => "failed",
    };
    span.record("vm_runner.exec.outcome", outcome);
    span.record("error", tracing::field::display(error));
}
#[OpenApi]
impl Api {
    #[oai(path = "/v1/sessions/:vm/exec", method = "post")]
    async fn exec(
        &self,
        request: &poem::Request,
        state: poem::web::Data<&Arc<crate::State>>,
        vm: Path<String>,
        #[oai(name = "x-dekopon-egress-push")] _push: Header<Option<String>>,
        #[oai(name = "x-dekopon-vm-precondition")] _preconditions: Header<Option<String>>,
        body: Json<Exec>,
    ) -> Result<ExecResponse, Refused> {
        let subject = match state.authenticate(request).await {
            Ok(s) => s,
            Err(r) => return Ok(ExecResponse::Unauthorized(Json(r))),
        };
        if body.argv.first().is_none_or(String::is_empty) {
            let error = Error::Invalid("argv must start with the program to run".into());
            return Ok(ExecResponse::Invalid(Json(Box::new(error.into()))));
        }
        if let Err(error) = push::Push::decode(request.headers()) {
            let error = Error::Invalid(error.to_string());
            return Ok(ExecResponse::Invalid(Json(Box::new(error.into()))));
        }
        let controller = controller(&state)?;
        let span = tracing::info_span!(
            target: crate::config::Category::VmExec.target(), "vm_runner.exec",
            telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmExec),
            vm_runner.session_id = tracing::field::Empty,
            vm_runner.exec.lane_wait_ms = tracing::field::Empty,
            vm_runner.exec.boot_wait_ms = tracing::field::Empty,
            vm_runner.exec.outcome = tracing::field::Empty,
            vm_runner.exec.truncated = tracing::field::Empty,
            error = tracing::field::Empty
        );
        async {
            let result = match controller.exec(&subject, &vm, body.0, request).await {
                Ok(result) => result,
                Err(error) => match error {
                    // The request was sound and its command did not run, which is a result.
                    Error::Busy
                    | Error::LateTurn
                    | Error::StillStarting
                    | Error::StillStopping
                    | Error::Ended
                    | Error::HungUp
                    | Error::Preconditions(_)
                    | Error::DiskDamaged
                    | Error::Boot(_) => {
                        if let Error::Boot(_) | Error::DiskDamaged = &error {
                            tracing::warn!(name: "vm_runner.exec.not_started", target: crate::config::Category::VmExec.target(), {
                                telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmExec),
                                cause = %error,
                            }, "exec not started");
                        }
                        ExecResult::NotExecuted(error.not_executed())
                    }
                    error if error.status() == StatusCode::BAD_REQUEST => {
                        failed(&error);
                        return Ok(ExecResponse::Invalid(Json(Box::new(error.into()))));
                    }
                    error => {
                        failed(&error);
                        return Err(error.into());
                    }
                },
            };
            result.record();
            Ok(ExecResponse::Complete(Json(result)))
        }
        .instrument(span)
        .await
    }
}
#[cfg(test)]
pub(crate) mod tests;
