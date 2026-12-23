use crate::config::Config;
use k8s_openapi::api::core::v1::{Pod, Secret};
pub(crate) mod line;
mod pods;
pub(crate) mod proxy;
use kube::{
    Api, Client,
    api::{DeleteParams, ListParams},
};
use poem_openapi::{
    ApiResponse, Object,
    payload::{Json, PlainText},
};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tracing::Instrument;

const SESSION: &str = "vm-runner/session";
const PROFILE: &str = "vm-runner/profile";
const SUBJECT: &str = "vm-runner/subject";
const SUBJECT_HASH: &str = "vm-runner/subject-hash";
const NAME: &str = "vm-runner/name";
const CREATED: &str = "vm-runner/created";
const ACTIVE: &str = "vm-runner/active";
const CLOSE_TIMEOUT: Duration = Duration::from_secs(20);
const CLOSE_POLL: Duration = Duration::from_millis(250);
const CLOSE_GRACE_SECONDS: u32 = 1;
// The API server cancels a create's context after at most 34 s, but etcd can still apply it after that.
const CREATE_HOLD: Duration = Duration::from_secs(90);
#[derive(Object)]
#[oai(deny_unknown_fields)]
pub(crate) struct Create {
    profile: String,
    name: Option<String>,
}
#[derive(Clone, Object)]
#[oai(rename_all = "camelCase")]
pub(crate) struct SessionBody {
    session_id: String,
    name: String,
    profile: String,
    shape: String,
    state: SessionState,
}
#[derive(Clone, Copy, poem_openapi::Enum)]
#[oai(rename_all = "snake_case")]
enum SessionState {
    Pending,
    Ready,
}
#[derive(Clone, Copy, poem_openapi::Enum)]
#[oai(rename_all = "snake_case")]
enum ListedState {
    Pending,
    Ready,
    Down,
}
#[derive(Object)]
#[oai(rename_all = "camelCase")]
pub(crate) struct ListedSession {
    session_id: String,
    name: String,
    profile: String,
    state: ListedState,
    #[oai(skip_serializing_if_is_none)]
    reason: Option<EndReason>,
}
#[derive(Object)]
#[oai(rename_all = "camelCase")]
pub(crate) struct NotExecuted {
    outcome: NotExecutedOutcome,
    reason: Failure,
    #[oai(skip_serializing_if_is_none)]
    sessions_in_use: Option<u64>,
    #[oai(skip_serializing_if_is_none)]
    max_sessions: Option<u32>,
}
#[derive(poem_openapi::Enum)]
#[oai(rename_all = "snake_case")]
enum NotExecutedOutcome {
    NotExecuted,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, poem_openapi::Enum)]
#[oai(rename_all = "snake_case")]
enum Failure {
    Quota,
    BadProfile,
    BadName,
}
#[derive(Object)]
pub(crate) struct Conflict {
    error: ConflictCode,
}
#[derive(poem_openapi::Enum)]
#[oai(rename_all = "snake_case")]
enum ConflictCode {
    SessionProfileConflict,
}
macro_rules! created {
    ($session:literal) => {
        pub(crate) const SESSION_HEADER: &str = $session;
        #[derive(ApiResponse)]
        pub(crate) enum Created {
            #[oai(status = 201)]
            New(Json<SessionBody>, #[oai(header = $session)] String),
            #[oai(status = 200)]
            Existing(Json<SessionBody>, #[oai(header = $session)] String),
            #[oai(status = 409)]
            Conflict(Json<Conflict>),
            #[oai(status = 400)]
            Refused(Json<NotExecuted>),
            #[oai(status = 401)]
            Unauthorized(Json<crate::Refusal>),
            #[oai(status = 503)]
            Unavailable(PlainText<&'static str>),
        }
    };
}
created!("x-dekopon-vm-session");
impl Created {
    fn new(body: SessionBody) -> Self {
        let id = body.session_id.clone();
        Self::New(Json(body), id)
    }
    fn existing(body: SessionBody) -> Self {
        let id = body.session_id.clone();
        Self::Existing(Json(body), id)
    }
    fn refused(reason: Failure) -> Self {
        Self::Refused(Json(NotExecuted {
            outcome: NotExecutedOutcome::NotExecuted,
            reason,
            sessions_in_use: None,
            max_sessions: None,
        }))
    }
    fn quota(sessions_in_use: usize, max_sessions: u32) -> Self {
        Self::Refused(Json(NotExecuted {
            outcome: NotExecutedOutcome::NotExecuted,
            reason: Failure::Quota,
            sessions_in_use: Some(sessions_in_use as u64),
            max_sessions: Some(max_sessions),
        }))
    }
}
#[derive(Clone)]
struct Session {
    body: SessionBody,
    subject: String,
    created: u64,
    active: u64,
    pod: Option<String>,
    retiring: Option<EndReason>,
    boot_cause: Option<&'static str>,
    pod_end: PodEnd,
    pod_read: bool,
    line: Arc<line::Line>,
    held_until: Option<tokio::time::Instant>,
}
pub(crate) enum CloseError {
    Unknown,
    Upstream,
    Timeout,
}
#[derive(Clone, Copy, poem_openapi::Enum)]
#[oai(rename_all = "snake_case")]
enum EndReason {
    Idle,
    MaxSeconds,
    BootFailure,
    Duplicate,
    Terminal,
    Closed,
}
#[derive(Clone, Default)]
struct PodEnd {
    uid: Option<String>,
    phase: Option<String>,
    terminated_reason: Option<String>,
    exit_code: Option<i32>,
}
fn terminal_pod(pod: &Pod) -> bool {
    pod.metadata.deletion_timestamp.is_some()
        || matches!(
            pod.status.as_ref().and_then(|s| s.phase.as_deref()),
            Some("Failed" | "Succeeded")
        )
}

fn jail_terminated(pod: &Pod) -> Option<&k8s_openapi::api::core::v1::ContainerStateTerminated> {
    pod.status
        .as_ref()
        .and_then(|s| s.container_statuses.as_ref())
        .and_then(|statuses| statuses.iter().find(|s| s.name == "jail"))
        .and_then(|s| s.state.as_ref())
        .and_then(|s| s.terminated.as_ref())
}
impl PodEnd {
    fn from_pod(pod: &Pod) -> Self {
        let terminated = jail_terminated(pod);
        Self {
            uid: pod.metadata.uid.clone(),
            phase: pod.status.as_ref().and_then(|s| s.phase.clone()),
            terminated_reason: terminated.and_then(|s| s.reason.clone()),
            exit_code: terminated.map(|s| s.exit_code),
        }
    }
}
enum ReapAttempt {
    First,
    Retry,
}
struct Expired {
    key: String,
    session_id: String,
    pod: Option<String>,
    attempt: ReapAttempt,
    grace: Option<u32>,
}
#[must_use]
fn remove_retired(
    sessions: &mut HashMap<String, Session>,
    key: &str,
    at: u64,
    observed: tokio::time::Instant,
) -> Option<EndRecord> {
    let stored = sessions.get(key)?;
    let reason = stored.retiring?;
    if stored.held_until.is_some_and(|until| observed < until) {
        return None;
    }
    let session = sessions.remove(key)?;
    Some(EndRecord {
        session,
        reason,
        at,
    })
}
impl EndReason {
    const fn label(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::MaxSeconds => "max_seconds",
            Self::BootFailure => "boot_failure",
            Self::Duplicate => "duplicate",
            Self::Terminal => "terminal",
            Self::Closed => "closed",
        }
    }
    fn grace(self) -> Option<u32> {
        matches!(self, Self::Closed).then_some(CLOSE_GRACE_SECONDS)
    }
}
struct EndRecord {
    session: Session,
    reason: EndReason,
    at: u64,
}
impl EndRecord {
    fn emit(self) {
        let session = &self.session;
        let duration = i64::try_from(self.at.saturating_sub(session.created).saturating_mul(1000))
            .unwrap_or(i64::MAX);
        tracing::info!(name: "vm_runner.session.ended", target: crate::config::Category::VmLifecycle.target(), {
            telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmLifecycle),
            vm_runner.session_id = %session.body.session_id,
            vm_runner.subject = %session.subject,
            vm_runner.profile = %session.body.profile,
            vm_runner.shape = %session.body.shape,
            vm_runner.session.end_reason = self.reason.label(),
            duration_ms = duration,
            k8s.pod.name = session.pod.as_deref(),
            k8s.pod.uid = session.pod_end.uid.as_deref(),
            k8s.pod.phase = session.pod_end.phase.as_deref(),
            vm_runner.jail.terminated_reason = session.pod_end.terminated_reason.as_deref(),
            vm_runner.jail.exit_code = session.pod_end.exit_code.map(i64::from),
            error = session.boot_cause,
        }, "session ended");
    }
}
impl Session {
    fn is_retiring(&self) -> bool {
        self.retiring.is_some()
    }
    fn retire(&mut self, reason: EndReason) {
        self.retiring.get_or_insert(reason);
        self.line.retire();
    }
}
pub(crate) struct Controller {
    config: Arc<Config>,
    pods: Api<Pod>,
    creates: Api<Pod>,
    // Rebuilt entries use pod names as keys, so even duplicate session IDs count toward quota.
    sessions: Mutex<HashMap<String, Session>>,
    secrets: Api<Secret>,
    jail_port: u16,
    jobs: Mutex<HashMap<String, proxy::Job>>,
    pub(super) flights: line::Flights,
}
pub(super) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
fn subject_hash(subject: &str) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, subject.as_bytes()).as_ref()[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub(crate) trait KubeClients {
    fn clients(self) -> Result<(Client, Client), kube::Error>;
}
impl KubeClients for kube::Config {
    fn clients(self) -> Result<(Client, Client), kube::Error> {
        let config = crate::kube_timeouts(self);
        // A retried pod create hides whether an earlier attempt can still commit.
        let mut creates = config.clone();
        creates.default_retry = false;
        Ok((Client::try_from(config)?, Client::try_from(creates)?))
    }
}
#[cfg(test)]
impl KubeClients for Client {
    fn clients(self) -> Result<(Client, Client), kube::Error> {
        Ok((self.clone(), self))
    }
}

impl Controller {
    pub(crate) async fn new(
        config: Arc<Config>,
        cluster: impl KubeClients,
    ) -> Result<Self, kube::Error> {
        let (client, creates) = cluster.clients()?;
        let namespace = &config
            .jails
            .as_ref()
            .expect("controller requires jails config")
            .namespace;
        let secrets = Api::namespaced(client.clone(), namespace);
        let creates = Api::namespaced(creates, namespace);
        let pods: Api<Pod> = Api::namespaced(client, namespace);
        let mut listed = pods
            .list(&ListParams::default().labels(SESSION))
            .await?
            .items;
        listed.sort_by(|a, b| {
            a.metadata
                .creation_timestamp
                .cmp(&b.metadata.creation_timestamp)
                .then_with(|| a.metadata.name.cmp(&b.metadata.name))
        });
        let mut sessions = HashMap::new();
        let mut names = HashSet::new();
        let mut ids = HashSet::new();
        for pod in listed {
            let labels = pod.metadata.labels.as_ref();
            let annotations = pod.metadata.annotations.as_ref();
            let fields = labels.zip(annotations).and_then(|(l, a)| {
                Some((
                    l.get(SESSION)?,
                    l.get(PROFILE)?,
                    a.get(SUBJECT)?,
                    a.get(NAME)?,
                    a.get(CREATED)?.parse::<u64>().ok()?,
                    a.get(ACTIVE)?.parse::<u64>().ok()?,
                ))
            });
            let recovered = fields.and_then(|(id, profile, subject, name, created, active)| {
                let (_, selected) = config.profiles.0.iter().find(|(n, _)| n == profile)?;
                if !valid_name(name)
                    || !config.auth.subjects.contains(subject)
                    || labels?.get(SUBJECT_HASH)? != &subject_hash(subject)
                    || !matches!(pod.spec.as_ref()?.containers.as_slice(), [container]
                        if container.image.as_deref() == config.jails.as_ref().map(|j| j.image.as_str()))
                    || pod.metadata.creation_timestamp.is_none()
                    || !uuid::Uuid::parse_str(id).is_ok_and(|id| id.get_version_num() == 7)
                {
                    return None;
                }
                Some(Session {
                    body: SessionBody {
                        session_id: id.clone(),
                        name: name.clone(),
                        profile: profile.clone(),
                        shape: selected.shape.clone(),
                        state: SessionState::Pending,
                    },
                    subject: subject.clone(),
                    created: created.min(now()),
                    active: active.min(now()),
                    pod: Some(pod.metadata.name.clone()?),
                    line: line::Line::new(),
                    held_until: None,
                    boot_cause: None,
                    pod_end: PodEnd::default(),
                    pod_read: false,
                    retiring: terminal_pod(&pod).then_some(EndReason::Terminal),
                })
            });
            // Foreign/inconsistent pods are not ours to adopt or delete.
            let Some(mut session) = recovered else {
                continue;
            };
            if !session.is_retiring()
                && (!ids.insert(session.body.session_id.clone())
                    || !names.insert((session.subject.clone(), session.body.name.clone())))
            {
                session.retire(EndReason::Duplicate);
            }
            let name = session.pod.as_ref().expect("recovered pod has a name");
            // The list is the pre-cleanup observation even for pods already deleting.
            if session.is_retiring() {
                session.pod_end = PodEnd::from_pod(&pod);
                session.pod_read = true;
            }
            if let Some(reason) = session
                .retiring
                .filter(|_| pod.metadata.deletion_timestamp.is_none())
            {
                // The listed pod is already a read of its status; no extra GET is needed.
                match delete_pod(&pods, name, None).await {
                    Ok(true) => {
                        EndRecord {
                            session,
                            reason,
                            at: now(),
                        }
                        .emit();
                        continue;
                    }
                    Ok(false) => {}
                    Err(error) => {
                        tracing::warn!(name: "vm_runner.reap.failed", target: crate::config::Category::VmLifecycle.target(), {
                        telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmLifecycle),
                        vm_runner.session_id = %session.body.session_id,
                        k8s.pod.name = %name,
                        %error,
                    }, "pod cleanup failed; retrying next tick")
                    }
                }
            }
            sessions.insert(name.clone(), session);
        }
        Ok(Self {
            config,
            creates,
            pods,
            sessions: Mutex::new(sessions),
            secrets,
            jail_port: 8080,
            jobs: Mutex::new(HashMap::new()),
            flights: line::Flights::new(),
        })
    }
    pub(crate) fn create(&self, subject: &str, request: Create) -> poem::Result<Created> {
        let name = request.name.as_deref().unwrap_or("default");
        if !valid_name(name) {
            return Ok(Created::refused(Failure::BadName));
        }
        let mut sessions = self.sessions.lock().expect("session registry poisoned");
        if let Some(existing) = sessions
            .values_mut()
            .find(|s| !s.is_retiring() && s.subject == subject && s.body.name == name)
        {
            return Ok(if existing.body.profile == request.profile {
                existing.active = now();
                Created::existing(existing.body.clone())
            } else {
                Created::Conflict(Json(Conflict {
                    error: ConflictCode::SessionProfileConflict,
                }))
            });
        }
        let Some((_, profile)) = self
            .config
            .profiles
            .0
            .iter()
            .find(|(n, _)| n == &request.profile)
        else {
            return Ok(Created::refused(Failure::BadProfile));
        };
        let quota = self
            .config
            .quotas
            .subjects
            .0
            .iter()
            .find(|(s, _)| s == subject)
            .map_or(self.config.quotas.default, |(_, q)| *q);
        let sessions_in_use = sessions.values().filter(|s| s.subject == subject).count();
        if sessions_in_use >= quota.max_sessions as usize {
            return Ok(Created::quota(sessions_in_use, quota.max_sessions));
        }
        let body = SessionBody {
            session_id: uuid::Uuid::now_v7().to_string(),
            name: name.into(),
            profile: request.profile,
            shape: profile.shape.clone(),
            state: SessionState::Pending,
        };
        let Some((_, shape)) = self
            .config
            .shapes
            .0
            .iter()
            .find(|(name, _)| name == &body.shape)
        else {
            return Ok(Created::refused(Failure::BadProfile));
        };
        sessions.insert(
            body.session_id.clone(),
            Session {
                body: body.clone(),
                subject: subject.into(),
                created: now(),
                active: now(),
                pod: None,
                retiring: None,
                boot_cause: None,
                pod_end: PodEnd::default(),
                pod_read: false,
                line: line::Line::new(),
                held_until: None,
            },
        );
        tracing::info!(name: "vm_runner.session.started", target: crate::config::Category::VmLifecycle.target(), {
            telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmLifecycle),
            vm_runner.session_id = %body.session_id,
            vm_runner.subject = %subject,
            vm_runner.profile = %body.profile,
            vm_runner.shape = %body.shape,
            vm_runner.shape.vcpu.count = i64::from(shape.vcpus.get()),
            vm_runner.shape.memory.bytes = i64::from(shape.memory.get()) * 1_048_576,
        }, "session started");
        Ok(Created::new(body))
    }
    pub(crate) fn list(&self, subject: &str) -> Vec<ListedSession> {
        let mut listed: Vec<_> = self
            .sessions
            .lock()
            .expect("session registry poisoned")
            .values()
            .filter(|s| s.subject == subject)
            .map(|s| ListedSession {
                session_id: s.body.session_id.clone(),
                name: s.body.name.clone(),
                profile: s.body.profile.clone(),
                state: match (s.retiring, s.body.state) {
                    (Some(_), _) => ListedState::Down,
                    (None, SessionState::Pending) => ListedState::Pending,
                    (None, SessionState::Ready) => ListedState::Ready,
                },
                reason: s.retiring,
            })
            .collect();
        listed.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.session_id.cmp(&b.session_id))
        });
        listed
    }

    pub(crate) async fn close(&self, subject: &str, id: &str) -> Result<(), CloseError> {
        let matched = {
            let mut sessions = self.sessions.lock().expect("session registry poisoned");
            let matched: Vec<_> = sessions
                .iter_mut()
                .filter(|(_, s)| s.subject == subject && s.body.session_id == id)
                .map(|(key, s)| {
                    s.retire(EndReason::Closed);
                    (key.clone(), Arc::clone(&s.line))
                })
                .collect();
            if matched.is_empty() {
                return Err(CloseError::Unknown);
            }
            self.drop_retired_jobs(&sessions);
            matched
        };

        let cleanup = async {
            for (key, line) in matched {
                // A start can still have its pod create in flight, and freeing the entry before
                // that settles would leave the pod with no owner.
                line.start_settled().await;
                let pod = self
                    .sessions
                    .lock()
                    .expect("session registry poisoned")
                    .get(&key)
                    .and_then(|s| s.pod.clone());
                let observed = tokio::time::Instant::now();
                if let Some(pod) = pod
                    && let Some(current) = self.pods.get_opt(&pod).await?
                {
                    self.remember_pod_end(&key, Some(&current));
                    delete_pod(&self.pods, &pod, Some(CLOSE_GRACE_SECONDS)).await?;
                    while self.pods.get_opt(&pod).await?.is_some() {
                        tokio::time::sleep(CLOSE_POLL).await;
                    }
                }
                self.finish_retired(&key, now(), observed);
            }
            Ok::<(), kube::Error>(())
        };
        match tokio::time::timeout(CLOSE_TIMEOUT, cleanup).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => {
                tracing::warn!(name: "vm_runner.close.failed", target: crate::config::Category::VmLifecycle.target(), {
                    telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmLifecycle),
                    vm_runner.session_id = %id,
                    %error,
                }, "pod cleanup failed; retrying next tick");
                Err(CloseError::Upstream)
            }
            Err(_) => Err(CloseError::Timeout),
        }
    }

    fn remember_pod_end(&self, key: &str, pod: Option<&Pod>) {
        if let Some(stored) = self
            .sessions
            .lock()
            .expect("session registry poisoned")
            .get_mut(key)
            .filter(|s| !s.pod_read)
        {
            if let Some(pod) = pod {
                stored.pod_end = PodEnd::from_pod(pod);
            }
            stored.pod_read = true;
        }
    }

    fn finish_retired(&self, key: &str, at: u64, observed: tokio::time::Instant) {
        let ended = remove_retired(
            &mut self.sessions.lock().expect("session registry poisoned"),
            key,
            at,
            observed,
        );
        if let Some(ended) = ended {
            ended.emit();
        }
    }

    pub(crate) fn health(&self) {
        let count = self
            .sessions
            .lock()
            .expect("session registry poisoned")
            .len();
        tracing::info!(name: "telemetry.health", target: crate::config::Category::Telemetry.target(), {
            telemetry.detail = crate::telemetry::detail!(crate::config::Category::Telemetry),
            rollup.interval_ms = i64::try_from(crate::ROLLUP_INTERVAL.as_millis()).unwrap_or(i64::MAX),
            vm_runner.session.live.count = i64::try_from(count).unwrap_or(i64::MAX),
        }, "telemetry healthy");
    }
    fn drop_retired_jobs(&self, sessions: &HashMap<String, Session>) {
        let live: HashSet<_> = sessions
            .values()
            .filter(|session| !session.is_retiring())
            .map(|session| session.body.session_id.as_str())
            .collect();
        self.jobs
            .lock()
            .expect("job registry poisoned")
            .retain(|_, job| live.contains(job.session.as_str()));
    }
    fn retiring_sessions(&self, now: u64) -> Vec<Expired> {
        // Mark under the same mutex used by create. Network I/O never owns admission
        // or the registry lock; retiring entries reserve quota, but cannot be returned.
        let mut sessions = self.sessions.lock().expect("session registry poisoned");
        let expired = sessions
            .iter_mut()
            .filter_map(|(key, s)| {
                let was_retiring = s.is_retiring();
                if !was_retiring
                    && let Some(reason) = self
                        .config
                        .profiles
                        .0
                        .iter()
                        .find(|(n, _)| n == &s.body.profile)
                        .and_then(|(_, p)| {
                            if now.saturating_sub(s.created) >= p.max_seconds {
                                Some(EndReason::MaxSeconds)
                            } else if now.saturating_sub(s.active) >= p.idle_seconds {
                                Some(EndReason::Idle)
                            } else {
                                None
                            }
                        })
                {
                    s.retire(reason);
                }
                let reason = s.retiring?;
                if s.line.is_starting() {
                    return None;
                }
                Some(Expired {
                    key: key.clone(),
                    session_id: s.body.session_id.clone(),
                    pod: s.pod.clone(),
                    attempt: if was_retiring {
                        ReapAttempt::Retry
                    } else {
                        ReapAttempt::First
                    },
                    grace: reason.grace(),
                })
            })
            .collect();
        self.drop_retired_jobs(&sessions);
        expired
    }
    pub(crate) async fn reap(&self, now: u64) {
        for Expired {
            key,
            session_id,
            pod,
            attempt,
            grace,
        } in self.retiring_sessions(now)
        {
            let observed = tokio::time::Instant::now();
            let result = async {
                let Some(pod) = pod else { return Ok(true) };
                // A failed status read must not prevent cleanup. Retry retains its
                // existing error/recheck semantics for an already-issued delete.
                let current = match self.pods.get_opt(&pod).await {
                    Ok(current) => current,
                    Err(_) if matches!(attempt, ReapAttempt::First) => None,
                    Err(error) => return Err(error),
                };
                if matches!(attempt, ReapAttempt::First) {
                    self.remember_pod_end(&key, current.as_ref());
                }
                if let Some(current) = current {
                    if matches!(attempt, ReapAttempt::Retry)
                        && current.metadata.deletion_timestamp.is_some()
                    {
                        return Ok(false);
                    }
                } else if matches!(attempt, ReapAttempt::Retry) {
                    return Ok(true);
                }
                delete_pod(&self.pods, &pod, grace).await
            }
            .await;
            match result {
                Ok(true) => self.finish_retired(&key, now, observed),
                Ok(false) => {}
                Err(error) => {
                    tracing::warn!(name: "vm_runner.reap.failed", target: crate::config::Category::VmLifecycle.target(), {
                        telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmLifecycle),
                        vm_runner.session_id = %session_id,
                        %error,
                    }, "pod cleanup failed; retrying next tick")
                }
            }
        }
    }
}
async fn delete_pod(pods: &Api<Pod>, name: &str, grace: Option<u32>) -> Result<bool, kube::Error> {
    let params = DeleteParams {
        grace_period_seconds: grace,
        ..DeleteParams::default()
    };
    match pods.delete(name, &params).await {
        // A successful DELETE only starts termination; quota is held until GET returns 404.
        Ok(_) => Ok(false),
        Err(kube::Error::Api(error)) if error.code == 404 => Ok(true),
        Err(error) => Err(error),
    }
}
#[cfg(test)]
pub(crate) mod tests;
