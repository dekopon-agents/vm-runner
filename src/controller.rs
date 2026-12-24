use crate::config::{Config, Profile};
use drives::{Attached, Key, Then};
use k8s_openapi::api::core::v1::{Pod, Secret};
pub(crate) mod budget;
mod drives;
pub(crate) mod line;
mod pods;
pub(crate) mod proxy;
use kube::{
    Api, Client,
    api::{DeleteParams, ListParams},
};
use poem_openapi::Object;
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
const CLOSE_TIMEOUT: Duration = Duration::from_secs(20);
const CLOSE_POLL: Duration = Duration::from_millis(250);
const CLOSE_GRACE_SECONDS: u32 = 1;
// The jail has the guest write everything to its drive first, in at most `jail::SETTLE`.
const STOP_GRACE_SECONDS: u32 = 20;
const STOP_TIMEOUT: Duration = Duration::from_secs(30);
// The API server cancels a create's context after at most 34 s, but etcd can still apply it after that.
const CREATE_HOLD: Duration = Duration::from_secs(90);
#[derive(Clone)]
struct SessionBody {
    session_id: String,
    name: String,
    profile: String,
    shape: String,
    state: SessionState,
}
#[derive(Clone, Copy)]
enum SessionState {
    Pending,
    Ready,
}
#[derive(Object)]
pub(crate) struct Listed {
    sessions: Vec<ListedSession>,
    #[oai(skip_serializing_if_is_none)]
    stopped: Option<Vec<StoppedVm>>,
    budget: budget::BudgetUse,
    profiles: Vec<ListedProfile>,
}
#[derive(Object)]
struct ListedProfile {
    name: String,
    opens: Vec<String>,
    takes: Vec<String>,
    #[oai(rename = "memoryMiB")]
    memory: u64,
}
#[derive(Object)]
#[oai(rename_all = "camelCase")]
struct StoppedVm {
    name: String,
    profile: String,
    #[oai(flatten)]
    disk: Disk,
    idle_seconds: u64,
}
#[derive(Object)]
struct Disk {
    #[oai(rename = "diskMiB")]
    size: u64,
    #[oai(rename = "diskUsedMiB")]
    used: u64,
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
struct ListedSession {
    session_id: String,
    name: String,
    profile: String,
    state: ListedState,
    #[oai(skip_serializing_if_is_none)]
    reason: Option<EndReason>,
    #[oai(rename = "memoryMiB")]
    memory: u64,
    #[oai(rename = "diskMiB", skip_serializing_if_is_none)]
    disk: Option<u64>,
    #[oai(rename = "diskUsedMiB", skip_serializing_if_is_none)]
    disk_used: Option<u64>,
    age_seconds: u64,
    idle_seconds: u64,
    ends_in_seconds: u64,
}
#[derive(Clone)]
struct Session {
    body: SessionBody,
    // None when a pod left by another runner does not say whose it was.
    subject: Option<String>,
    memory: u64,
    created: u64,
    active: u64,
    in_flight: usize,
    lifetime: Lifetime,
    pod: Option<String>,
    retiring: Option<EndReason>,
    cause: Option<&'static str>,
    pod_end: PodEnd,
    pod_read: bool,
    line: Arc<line::Line>,
    held_until: Option<tokio::time::Instant>,
    // None keeps nothing: the VM's files go with its pod.
    drive: Option<Attached>,
}
#[derive(Clone, Copy, Default)]
struct Lifetime {
    idle: u64,
    max: u64,
}
impl From<&Profile> for Lifetime {
    fn from(profile: &Profile) -> Self {
        Self {
            idle: profile.idle_seconds,
            max: profile.max_seconds,
        }
    }
}
pub(crate) enum CloseError {
    Unknown,
    Upstream,
    Timeout,
}
pub(crate) enum StopError {
    NotKept,
    Failed(CloseError),
}
#[derive(Debug, thiserror::Error)]
pub(crate) enum StartError {
    #[error(transparent)]
    Kubernetes(#[from] kube::Error),
    #[error("jails.drivesHostPath: {0}")]
    Drives(#[from] drives::Error),
}
#[derive(Debug, thiserror::Error)]
enum CleanupError {
    #[error("pod: {0}")]
    Kubernetes(#[from] kube::Error),
    #[error("drive: {0}")]
    Drive(#[from] drives::Error),
}
fn cleanup_failed(profile: &str, error: &impl std::fmt::Display) -> CloseError {
    tracing::warn!(name: "vm_runner.close.failed", target: crate::config::Category::VmLifecycle.target(), {
        telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmLifecycle),
        vm_runner.profile = %profile,
        %error,
    }, "cleanup failed; a pod is retried next tick");
    CloseError::Upstream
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
    Stopped,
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
            Self::Stopped => "stopped",
        }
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
            vm_runner.subject = session.subject.as_deref(),
            vm_runner.profile = %session.body.profile,
            vm_runner.shape = %session.body.shape,
            vm_runner.session.end_reason = self.reason.label(),
            duration_ms = duration,
            k8s.pod.name = session.pod.as_deref(),
            k8s.pod.uid = session.pod_end.uid.as_deref(),
            k8s.pod.phase = session.pod_end.phase.as_deref(),
            vm_runner.jail.terminated_reason = session.pod_end.terminated_reason.as_deref(),
            vm_runner.jail.exit_code = session.pod_end.exit_code.map(i64::from),
            error = session.cause,
        }, "session ended");
    }
}
impl Session {
    fn reserved(
        body: SessionBody,
        subject: Option<String>,
        memory: u64,
        lifetime: Lifetime,
    ) -> Self {
        let now = now();
        Self {
            body,
            subject,
            memory,
            created: now,
            active: now,
            in_flight: 0,
            lifetime,
            pod: None,
            retiring: None,
            cause: None,
            pod_end: PodEnd::default(),
            pod_read: false,
            line: line::Line::new(),
            held_until: None,
            drive: None,
        }
    }
    fn is_on(&self, key: &Key) -> bool {
        self.drive.as_ref().is_some_and(|drive| drive.key == *key)
    }
    fn keeps_its_disk(&self) -> bool {
        self.drive
            .as_ref()
            .is_some_and(|drive| drive.then == Then::Keep)
    }
    fn disk(&self) -> u64 {
        self.drive.as_ref().map_or(0, |drive| drive.disk)
    }
    // None leaves the pod its own 60 seconds.
    fn grace(&self) -> Option<u32> {
        match (&self.drive, self.retiring) {
            (Some(drive), _) if drive.then == Then::Keep => Some(STOP_GRACE_SECONDS),
            (Some(_), _) | (None, Some(EndReason::Closed)) => Some(CLOSE_GRACE_SECONDS),
            (None, _) => None,
        }
    }
    fn is_owned_by(&self, subject: &str) -> bool {
        self.subject.as_deref() == Some(subject)
    }
    fn is_named(&self, subject: &str, profile: &str, name: &str) -> bool {
        self.is_owned_by(subject) && self.body.profile == profile && self.body.name == name
    }
    fn in_use(&self) -> bool {
        self.in_flight > 0
    }
    fn last_used(&self, now: u64) -> u64 {
        if self.in_use() {
            now
        } else {
            self.active.min(now)
        }
    }
    fn idle(&self, now: u64) -> u64 {
        now.saturating_sub(self.last_used(now))
    }
    fn idles_out_at(&self, now: u64) -> u64 {
        self.last_used(now).saturating_add(self.lifetime.idle)
    }
    fn times_out_at(&self) -> u64 {
        self.created.saturating_add(self.lifetime.max)
    }
    fn due(&self, now: u64) -> Option<EndReason> {
        if now >= self.times_out_at() {
            Some(EndReason::MaxSeconds)
        } else if now >= self.idles_out_at(now) {
            Some(EndReason::Idle)
        } else {
            None
        }
    }
    fn ends_at(&self, now: u64) -> u64 {
        if self.is_retiring() {
            let held = self.held_until.map_or(Duration::ZERO, |until| {
                until.saturating_duration_since(tokio::time::Instant::now())
            });
            now.saturating_add(held.as_secs())
        } else {
            self.idles_out_at(now).min(self.times_out_at())
        }
    }
    fn expired(&self, key: &str, attempt: ReapAttempt) -> Expired {
        Expired {
            key: key.into(),
            session_id: self.body.session_id.clone(),
            pod: self.pod.clone(),
            attempt,
            grace: self.grace(),
        }
    }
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
    // Rebuilt entries use pod names as keys, so even duplicate session IDs count toward the budget.
    sessions: Mutex<HashMap<String, Session>>,
    secrets: Api<Secret>,
    drives: Option<drives::Drives>,
    jail_port: u16,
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
    ) -> Result<Self, StartError> {
        let (client, creates) = cluster.clients()?;
        let jails = config
            .jails
            .as_ref()
            .expect("controller requires jails config");
        let namespace = &jails.namespace;
        let drives = jails
            .drives_host_path
            .as_deref()
            .map(drives::Drives::open)
            .transpose()?;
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
            let Some(name) = pod.metadata.name.clone() else {
                continue;
            };
            let mut session = pods::recover(&config, &pod, &name);
            session.drive = drives
                .as_ref()
                .zip(pods::drive_directory(&pod))
                .and_then(|(drives, directory)| {
                    let body = &session.body;
                    let of_pod = session
                        .subject
                        .as_deref()
                        .map(|subject| Key::of(subject, &body.profile, &body.name));
                    drives.given(directory, of_pod)
                })
                .map(|(key, disk)| Attached {
                    key,
                    // One of unknown size may take all the room there is.
                    disk: disk.unwrap_or(config.budget.disks_mib()),
                    kept: true,
                    then: Then::Keep,
                });
            if !session.is_retiring()
                && (!ids.insert(session.body.session_id.clone())
                    || !names.insert((
                        session.subject.clone(),
                        session.body.profile.clone(),
                        session.body.name.clone(),
                    )))
            {
                session.retire(EndReason::Duplicate);
            }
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
                match delete_pod(&pods, &name, session.grace()).await {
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
            sessions.insert(name, session);
        }
        let controller = Self {
            config,
            creates,
            pods,
            sessions: Mutex::new(sessions),
            secrets,
            drives,
            jail_port: 8080,
            flights: line::Flights::new(),
        };
        controller.delete_outdated()?;
        Ok(controller)
    }
    fn find_or_reserve(
        &self,
        sessions: &mut HashMap<String, Session>,
        subject: &str,
        vm: &str,
        purpose: proxy::Use,
    ) -> Result<String, proxy::Error> {
        let (profile_name, name) = vm
            .split_once('.')
            .filter(|(_, name)| valid_name(name))
            .ok_or(proxy::Error::BadName)?;
        let live = sessions
            .iter()
            .find(|(_, s)| !s.is_retiring() && s.is_named(subject, profile_name, name));
        if let Some((key, _)) = live {
            return Ok(key.clone());
        }
        let (_, profile, shape) = self
            .config
            .vm_profiles()
            .find(|(name, ..)| *name == profile_name)
            .ok_or_else(|| proxy::Error::BadProfile {
                asked: profile_name.into(),
                known: self
                    .config
                    .vm_profiles()
                    .map(|(name, ..)| name.into())
                    .collect(),
            })?;
        let drive = self.drive_for(
            sessions,
            Key::of(subject, profile_name, name),
            profile,
            shape,
        )?;
        purpose.may_start(profile, drive.as_ref())?;
        let claim = budget::Claim {
            budget: &self.config.budget,
            subject,
            memory: shape.pod_memory(),
            disk: drive.as_ref().map_or(0, |drive| drive.disk),
        };
        if let Some(full) = claim.refusal(sessions.values()) {
            return Err(proxy::Error::Quota(full));
        }
        let body = SessionBody {
            session_id: uuid::Uuid::now_v7().to_string(),
            name: name.into(),
            profile: profile_name.into(),
            shape: profile.shape.clone(),
            state: SessionState::Pending,
        };
        tracing::info!(name: "vm_runner.session.started", target: crate::config::Category::VmLifecycle.target(), {
            telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmLifecycle),
            vm_runner.session_id = %body.session_id,
            vm_runner.subject = %subject,
            vm_runner.profile = %body.profile,
            vm_runner.shape = %body.shape,
            vm_runner.shape.vcpu.count = i64::from(shape.vcpus.get()),
            vm_runner.shape.memory.bytes = i64::from(shape.memory.get()) * 1_048_576,
        }, "session started");
        let key = body.session_id.clone();
        let mut session =
            Session::reserved(body, Some(subject.into()), claim.memory, profile.into());
        session.drive = drive;
        sessions.insert(key.clone(), session);
        Ok(key)
    }
    pub(crate) fn list(&self, subject: &str) -> Listed {
        let now = now();
        let sessions = self.sessions.lock().expect("session registry poisoned");
        let mut listed: Vec<_> = sessions
            .values()
            .filter(|s| s.is_owned_by(subject))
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
                memory: s.memory,
                disk: s.drive.as_ref().map(|drive| drive.disk),
                disk_used: self
                    .drives
                    .as_ref()
                    .zip(s.drive.as_ref())
                    .map(|(drives, drive)| drives.used_mib(&drive.key)),
                age_seconds: now.saturating_sub(s.created),
                idle_seconds: s.idle(now),
                ends_in_seconds: s.ends_at(now).saturating_sub(now),
            })
            .collect();
        listed.sort_by(|a, b| {
            (&a.profile, &a.name, &a.session_id).cmp(&(&b.profile, &b.name, &b.session_id))
        });
        Listed {
            sessions: listed,
            stopped: self.stopped_vms(&sessions, subject, now),
            budget: budget::BudgetUse::of(&self.config.budget, subject, sessions.values()),
            profiles: self
                .config
                .vm_profiles()
                .map(|(name, profile, shape)| ListedProfile {
                    name: name.into(),
                    opens: profile.egress.allow.clone(),
                    takes: profile.preconditions.sorted_names(),
                    memory: shape.pod_memory(),
                })
                .collect(),
        }
    }

    pub(crate) async fn close(&self, subject: &str, vm: &str) -> Result<(), CloseError> {
        let (profile, name) = vm.split_once('.').ok_or(CloseError::Unknown)?;
        let (matched, deleted) = {
            let mut sessions = self.sessions.lock().expect("session registry poisoned");
            let matched: Vec<_> = sessions
                .iter_mut()
                .filter(|(_, s)| s.is_named(subject, profile, name))
                .map(|(key, s)| {
                    s.retire(EndReason::Closed);
                    if let Some(drive) = &mut s.drive {
                        drive.then = Then::Delete;
                    }
                    (key.clone(), Arc::clone(&s.line))
                })
                .collect();
            let deleted = self
                .delete_stopped(&sessions, &Key::of(subject, profile, name))
                .map_err(|error| cleanup_failed(profile, &error))?;
            (matched, deleted)
        };
        match deleted {
            Some(deleted) => deleted.clear(),
            None if matched.is_empty() => return Err(CloseError::Unknown),
            None => {}
        }
        self.end(matched, profile, CLOSE_GRACE_SECONDS, CLOSE_TIMEOUT)
            .await
    }

    pub(crate) async fn stop(&self, subject: &str, vm: &str) -> Result<(), StopError> {
        let drives = self.drives.as_ref().ok_or(StopError::NotKept)?;
        let unknown = StopError::Failed(CloseError::Unknown);
        let Some((profile, name)) = vm.split_once('.') else {
            return Err(unknown);
        };
        let matched: Vec<_> = {
            let mut sessions = self.sessions.lock().expect("session registry poisoned");
            let mut named: Vec<_> = sessions
                .iter_mut()
                .filter(|(_, s)| s.is_named(subject, profile, name))
                .collect();
            if named
                .iter()
                .any(|(_, s)| s.drive.is_none() && !s.is_retiring())
            {
                return Err(StopError::NotKept);
            }
            // A close under way deletes the drive, and a stop does not take that back.
            let closing = named.iter().any(|(_, s)| !s.keeps_its_disk());
            let kept = || {
                drives
                    .find(&Key::of(subject, profile, name))
                    .map_err(|error| StopError::Failed(cleanup_failed(profile, &error)))
            };
            if closing || (named.is_empty() && kept()?.is_none()) {
                return Err(unknown);
            }
            named
                .iter_mut()
                .map(|(key, s)| {
                    self.retire(s, EndReason::Stopped);
                    (key.clone(), Arc::clone(&s.line))
                })
                .collect()
        };
        self.end(matched, profile, STOP_GRACE_SECONDS, STOP_TIMEOUT)
            .await
            .map_err(StopError::Failed)
    }

    async fn end(
        &self,
        matched: Vec<(String, Arc<line::Line>)>,
        profile: &str,
        grace: u32,
        limit: Duration,
    ) -> Result<(), CloseError> {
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
                    delete_pod(&self.pods, &pod, Some(grace)).await?;
                    while self.pods.get_opt(&pod).await?.is_some() {
                        tokio::time::sleep(CLOSE_POLL).await;
                    }
                }
                self.finish_retired(&key, now(), observed)?;
            }
            Ok::<(), CleanupError>(())
        };
        match tokio::time::timeout(limit, cleanup).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(cleanup_failed(profile, &error)),
            Err(_) => Err(CloseError::Timeout),
        }
    }

    // What cuts a request short is that VM's last use.
    fn retire(&self, vm: &mut Session, reason: EndReason) {
        vm.retire(reason);
        if vm.in_use() {
            self.record_use(vm);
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

    fn finish_retired(
        &self,
        key: &str,
        at: u64,
        observed: tokio::time::Instant,
    ) -> Result<(), drives::Error> {
        let (ended, deleted) = {
            let mut sessions = self.sessions.lock().expect("session registry poisoned");
            let Some(ended) = remove_retired(&mut sessions, key, at, observed) else {
                return Ok(());
            };
            // No start may find the drive between the VM's last entry and what becomes of it.
            let deleted = self.detach(&sessions, &ended.session);
            (ended, deleted)
        };
        ended.emit();
        if let Some(deleted) = deleted? {
            deleted.clear();
        }
        Ok(())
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
    fn retiring_sessions(&self, now: u64) -> Vec<Expired> {
        // Mark under the same mutex a claim takes. Network I/O never owns admission
        // or the registry lock; retiring entries hold their budget, but cannot be returned.
        let mut sessions = self.sessions.lock().expect("session registry poisoned");
        sessions
            .iter_mut()
            .filter_map(|(key, s)| {
                let was_retiring = s.is_retiring();
                if !was_retiring && let Some(reason) = s.due(now) {
                    self.retire(s, reason);
                }
                s.retiring?;
                if s.line.is_starting() {
                    return None;
                }
                Some(s.expired(
                    key,
                    if was_retiring {
                        ReapAttempt::Retry
                    } else {
                        ReapAttempt::First
                    },
                ))
            })
            .collect()
    }
    // The entries that keep this name from starting, for a request that waits for them to go.
    fn leaving(&self, subject: &str, vm: &str) -> Vec<Expired> {
        let Some((profile, name)) = vm.split_once('.') else {
            return Vec::new();
        };
        let drive = Key::of(subject, profile, name);
        let sessions = self.sessions.lock().expect("session registry poisoned");
        sessions
            .iter()
            .filter(|(_, s)| s.is_on(&drive) && s.is_retiring() && !s.line.is_starting())
            .map(|(key, s)| s.expired(key, ReapAttempt::Retry))
            .collect()
    }
    pub(crate) async fn reap(&self, now: u64) {
        self.finish(self.retiring_sessions(now), now).await;
    }
    async fn finish(&self, expired: Vec<Expired>, now: u64) {
        for Expired {
            key,
            session_id,
            pod,
            attempt,
            grace,
        } in expired
        {
            let observed = tokio::time::Instant::now();
            let result = async {
                let Some(pod) = pod else { return Ok(true) };
                // A failed status read must not prevent cleanup. Retry retains its
                // existing error/recheck semantics for an already-issued delete.
                let current = match self.pods.get_opt(&pod).await {
                    Ok(current) => current,
                    Err(_) if matches!(attempt, ReapAttempt::First) => None,
                    Err(error) => return Err(error.into()),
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
                Ok(delete_pod(&self.pods, &pod, grace).await?)
            }
            .await
            .and_then(|gone| {
                if gone {
                    self.finish_retired(&key, now, observed)?;
                }
                Ok::<(), CleanupError>(())
            });
            match result {
                Ok(()) => {}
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
        // A successful DELETE only starts termination; the budget is held until GET returns 404.
        Ok(_) => Ok(false),
        Err(kube::Error::Api(error)) if error.code == 404 => Ok(true),
        Err(error) => Err(error),
    }
}
#[cfg(test)]
pub(crate) mod tests;
