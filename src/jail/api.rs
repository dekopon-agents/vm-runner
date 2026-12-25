use super::client::Guest;
use crate::{
    auth::Authenticator,
    caller::Caller,
    config::{Auth, Requirements},
    egress::{
        push::{Logins, Push},
        session::SignIns,
    },
    guest,
    preconditions::{self, Failure, Login, Needed},
};
use poem::{Endpoint, EndpointExt, IntoResponse, Request, http::StatusCode};
use poem_openapi::{Object, OpenApi, OpenApiService, Union, param::Header, payload::Json};
use serde::Deserialize;
use std::{
    sync::{Arc, OnceLock, atomic::AtomicBool},
    time::Duration,
};
use tokio::{sync::watch, time::Instant};
use tracing::Instrument;

mod files;
#[derive(Object)]
#[oai(rename_all = "camelCase")]
struct ExecInput {
    argv: Vec<String>,
    stdin: Option<String>,
    #[oai(validator(maximum(value = "240000")))]
    deadline_ms: u32,
}
#[derive(Object)]
#[oai(rename_all = "camelCase")]
struct Executed {
    exit_code: i32,
    stdout: String,
    stderr: String,
    truncated: bool,
    timed_out: bool,
}
#[derive(Default, Deserialize, Object)]
#[oai(rename = "JailNotExecuted")]
struct NotExecuted {
    reason: String,
    #[serde(default)]
    truncated: bool,
    // These two are the jail's own word, never the guest's.
    #[serde(skip)]
    #[oai(skip_serializing_if_is_none)]
    message: Option<String>,
    #[serde(skip)]
    #[oai(skip_serializing_if_is_none)]
    preconditions: Option<Vec<Failure>>,
}
impl From<Vec<Failure>> for NotExecuted {
    fn from(failures: Vec<Failure>) -> Self {
        Self {
            reason: "precondition_failed".into(),
            preconditions: Some(failures),
            ..Self::default()
        }
    }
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
    // Left out by an agent whose command ended in time.
    #[serde(default)]
    timed_out: bool,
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
        current.record("vm_runner.guest.timed_out", self.timed_out);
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
            timed_out: self.timed_out,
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
#[derive(Union)]
#[oai(discriminator_name = "outcome", rename_all = "snake_case")]
enum Terminal {
    Executed(Executed),
    NotExecuted(NotExecuted),
}
impl Terminal {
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
pub(super) struct State {
    guest: Arc<Guest>,
    logins: Logins,
    sites: Sites,
    ready: Arc<AtomicBool>,
    stopping: watch::Sender<bool>,
}
// How long a site may take to answer one login; the command's own limit may leave it less.
const SIGN_IN: Duration = Duration::from_secs(30);
// The logins the profile declares, and the way to the sites that take them.
#[derive(Default)]
pub(super) struct Sites {
    required: Requirements,
    allow: Vec<String>,
    sign_ins: OnceLock<SignIns>,
}
impl Sites {
    pub(super) fn new(required: Requirements, allow: Vec<String>) -> Self {
        Self {
            required,
            allow,
            sign_ins: OnceLock::new(),
        }
    }
    fn brought(&self, request: &Request) -> Result<Vec<Login>, Vec<Failure>> {
        if !request.headers().contains_key(preconditions::HEADER) {
            return Ok(Vec::new());
        }
        preconditions::verify(
            &self.required,
            &self.allow,
            request.headers(),
            Needed::Any,
            jsonwebtoken::get_current_timestamp(),
        )
    }
    async fn sign_in(&self, logins: &[Login], ends: Instant) -> poem::Result<Vec<Failure>> {
        let mut failures = Vec::new();
        for Login { name, to } in logins {
            let sign_ins = self
                .sign_ins
                .get()
                .ok_or_else(|| poem::Error::from_status(StatusCode::SERVICE_UNAVAILABLE))?;
            let span = tracing::info_span!(target: crate::config::Category::VmLifecycle.target(), "precondition.sign_in",
                telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmLifecycle),
                name, site = %to.site, outcome = tracing::field::Empty);
            let ends = ends.min(Instant::now() + SIGN_IN);
            match sign_ins.sign_in(to, ends).instrument(span.clone()).await {
                Ok(()) => span.record("outcome", "signed in"),
                Err(failed) => {
                    let outcome = failed.to_string();
                    failures.push(Failure::sign_in(name, failed));
                    span.record("outcome", outcome)
                }
            };
        }
        Ok(failures)
    }
}
impl State {
    pub(super) fn open(&self, sign_ins: SignIns) {
        self.sites.sign_ins.get_or_init(|| sign_ins);
    }
    pub(super) fn mark_ready(&self) {
        self.ready.store(true, std::sync::atomic::Ordering::Release);
    }
    pub(super) fn stop(&self) {
        self.stopping.send_replace(true);
        self.ready
            .store(false, std::sync::atomic::Ordering::Release);
    }
    // The guest starts a program before it looks at the time, so one with no time left is not sent.
    async fn dispatch(
        &self,
        input: ExecInput,
        deadline_ms: u32,
    ) -> Result<Result<GuestTerminal, super::client::Error>, NotExecuted> {
        if deadline_ms == 0 {
            return Err(NotExecuted {
                reason: "still_starting".into(),
                message: Some("the time limit ran out before the command could run; a login it brought has been used, so send the command again without it".into()),
                ..NotExecuted::default()
            });
        }
        let request = guest::Request::Exec {
            argv: input.argv,
            stdin: input.stdin,
            deadline_ms,
            env: None,
            cwd: None,
        };
        let timeout = Duration::from_millis(deadline_ms.into()) + Duration::from_secs(10);
        Ok(self.guest.call(&request, timeout).await)
    }
    async fn run(
        &self,
        input: ExecInput,
        logins: &[Login],
        caller: &Caller,
    ) -> poem::Result<Terminal> {
        let ends = Instant::now() + Duration::from_millis(input.deadline_ms.into());
        let span = tracing::Span::current();
        let running = async {
            let failures = self.sites.sign_in(logins, ends).await?;
            if !failures.is_empty() {
                return Ok::<_, poem::Error>(Err(failures.into()));
            }
            // The command has what the sign-ins left of its limit.
            let left = match logins {
                [] => input.deadline_ms,
                _ => u32::try_from(ends.saturating_duration_since(Instant::now()).as_millis())
                    .unwrap_or(input.deadline_ms),
            };
            Ok(self.dispatch(input, left).await)
        };
        let reply = tokio::select! {
            biased;
            () = super::stopped(self.stopping.subscribe()) => {
                return Err(poem::Error::from_status(StatusCode::BAD_GATEWAY));
            }
            reply = running => reply?,
            // Dropping the exchange closes the guest connection, which kills the process group.
            () = caller.disconnected() => {
                span.record("vm_runner.exec.outcome", "cancelled");
                return Ok(Terminal::NotExecuted(NotExecuted {
                    reason: "cancelled".into(),
                    ..NotExecuted::default()
                }));
            }
        };
        let reply = match reply {
            Ok(reply) => reply,
            Err(refused) => {
                span.record("vm_runner.exec.outcome", "not-executed");
                return Ok(Terminal::NotExecuted(refused));
            }
        };
        match reply {
            Ok(GuestTerminal::Executed(value)) => Ok(value.into_response()),
            Ok(GuestTerminal::NotExecuted(value)) => {
                let response = Terminal::NotExecuted(value).capped();
                span.record("vm_runner.exec.outcome", "not-executed");
                if let Terminal::NotExecuted(result) = &response {
                    span.record("vm_runner.exec.truncated", result.truncated);
                }
                Ok(response)
            }
            Err(error) => {
                span.record("vm_runner.exec.outcome", "unknown");
                tracing::error!(name: "vm_runner.exec.outcome_unknown", target: crate::config::Category::VmExec.target(), {
                    telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmExec), %error,
                }, "guest exec outcome unknown");
                Err(poem::error::BadGateway(error))
            }
        }
    }
}
pub(crate) use files::Api as Files;
pub(crate) struct Api;
#[OpenApi]
impl Api {
    #[oai(path = "/exec", method = "post")]
    async fn exec(
        &self,
        request: &Request,
        state: poem::web::Data<&Arc<State>>,
        caller: poem::web::Data<&Caller>,
        #[oai(name = "x-dekopon-egress-push")] _push: Header<Option<String>>,
        #[oai(name = "x-dekopon-vm-precondition")] _logins: Header<Option<String>>,
        Json(input): Json<ExecInput>,
    ) -> poem::Result<Json<Terminal>> {
        if !state.sites.required.is_empty()
            && !state.ready.load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(poem::Error::from_status(StatusCode::SERVICE_UNAVAILABLE));
        }
        if input.argv.first().is_none_or(String::is_empty) {
            return Err(poem::Error::from_status(StatusCode::BAD_REQUEST));
        }
        let push = Push::decode(request.headers()).map_err(poem::error::BadRequest)?;
        let logins = match state.sites.brought(request) {
            Ok(logins) => logins,
            Err(failures) => return Ok(Json(Terminal::NotExecuted(failures.into()))),
        };
        if let Some(push) = push {
            state.logins.keep(push);
        }
        let span = tracing::info_span!(target: crate::config::Category::VmExec.target(), "vm_runner.exec",
            telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmExec),
            vm_runner.exec.outcome = tracing::field::Empty,
            vm_runner.exec.truncated = tracing::field::Empty,
            vm_runner.guest.exit_code = tracing::field::Empty,
            vm_runner.guest.duration_ms = tracing::field::Empty,
            vm_runner.guest.timed_out = tracing::field::Empty,
            vm_runner.guest.cpu_us = tracing::field::Empty,
            vm_runner.guest.memory.peak.bytes = tracing::field::Empty);
        state
            .run(input, &logins, *caller)
            .instrument(span)
            .await
            .map(Json)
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
    let sites = Sites::default();
    configured_endpoint(
        auth,
        controller_subject,
        tests::SESSION.into(),
        guest,
        logins,
        sites,
    )
    .await
}
pub(super) async fn configured_endpoint(
    mut auth: Auth,
    controller_subject: String,
    session: String,
    guest: Arc<Guest>,
    logins: Logins,
    sites: Sites,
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
        sites,
        ready: Arc::new(AtomicBool::new(false)),
        stopping: watch::channel(false).0,
    });
    let endpoint: poem::endpoint::BoxEndpoint<'static, poem::Response> = OpenApiService::new(
        (
            crate::Health(Some(Arc::clone(&state.ready))),
            Api,
            files::Api,
        ),
        "vm-runner jail",
        env!("CARGO_PKG_VERSION"),
    )
    .data(Arc::clone(&state))
    .boxed();
    let authorized = Authorized {
        endpoint,
        auth,
        session,
    };
    let (endpoint, requests) = crate::traced(authorized, 16);
    Ok((endpoint, requests, state))
}

struct Authorized {
    endpoint: poem::endpoint::BoxEndpoint<'static, poem::Response>,
    auth: Authenticator,
    session: String,
}
impl Endpoint for Authorized {
    type Output = poem::Response;
    async fn call(&self, mut req: Request) -> poem::Result<Self::Output> {
        let admitted = tokio::time::timeout(Duration::from_secs(40), async {
            if let Err(reason) = self.auth.verify(req.header("Authorization")).await {
                tracing::Span::current().record("vm_runner.auth.reason", reason.as_str());
                return Ok(Some(
                    Json(crate::Refusal {
                        error: "unauthorized".into(),
                        reason,
                    })
                    .with_status(StatusCode::UNAUTHORIZED)
                    .into_response(),
                ));
            }
            // Every jail takes the controller's token, and a dead pod's address may be another's by now.
            if req.header(preconditions::SESSION) != Some(&self.session) {
                tracing::Span::current().record("vm_runner.auth.reason", "another_session");
                return Ok(Some(StatusCode::MISDIRECTED_REQUEST.into_response()));
            }
            if req.method() == poem::http::Method::POST {
                // Reserve space for the C6 op/env/cwd envelope added to the C4 request.
                let body = req
                    .take_body()
                    .into_bytes_limit(guest::FRAME_CAP - 64)
                    .await?;
                req.set_body(body);
            }
            Ok::<_, poem::Error>(None)
        })
        .await
        .map_err(poem::error::RequestTimeout)??;
        match admitted {
            Some(refusal) => Ok(refusal),
            None => self.endpoint.call(req).await,
        }
    }
}

#[cfg(test)]
mod tests;
