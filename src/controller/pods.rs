use super::*;
use super::{line::Starting, proxy::Error};
use crate::{
    config::Requirements,
    preconditions::{self, Stage},
};
use kube::{
    Resource,
    api::{Patch, PatchParams, PostParams},
};
use serde::Deserialize;
use serde_json::json;
use std::{collections::BTreeMap, path::Path, time::Duration};
use tokio::io::AsyncReadExt;
#[cfg(test)]
mod tests;

pub(super) async fn read(path: &Path) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    tokio::fs::File::open(path)
        .await?
        .take(1_048_577)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() > 1_048_576 {
        return Err(Error::Protocol);
    }
    Ok(bytes)
}
fn fetch_finished(pod: &Pod) -> Option<&k8s_openapi::api::core::v1::ContainerStateTerminated> {
    pod.status
        .as_ref()
        .and_then(|s| s.init_container_statuses.as_ref())
        .and_then(|statuses| statuses.iter().find(|s| s.name == "fetch"))
        .and_then(|s| s.state.as_ref())
        .and_then(|s| s.terminated.as_ref())
}
// Kubernetes timestamps survive controller restarts and repeated exec attempts: neither
// retries nor a long image fetch reset or consume the guest's separate boot window.
fn boot_window(pod: &Pod, fetch_seconds: u64, now: u64) -> Result<(), Error> {
    let (start, limit) = if let Some(finished) = fetch_finished(pod) {
        if finished.exit_code != 0 {
            return Err(Error::Boot("fetch failed"));
        }
        (finished.finished_at.as_ref(), 60)
    } else {
        (pod.metadata.creation_timestamp.as_ref(), fetch_seconds)
    };
    let start = start.ok_or(Error::Protocol)?.0.as_second();
    if now.saturating_sub(u64::try_from(start)?) >= limit {
        return Err(Error::Boot(if fetch_finished(pod).is_some() {
            "startup timed out"
        } else {
            "fetch timed out"
        }));
    }
    Ok(())
}
enum Delivery {
    Unneeded,
    Verified,
    Recovered,
    Delivered,
}

impl Delivery {
    fn begin(
        session: &Session,
        required: &Requirements,
        headers: &hyper::HeaderMap,
    ) -> Result<Self, Error> {
        if required.is_empty() {
            preconditions::unused(headers);
            return Ok(Self::Unneeded);
        }
        if session.pod.is_none() {
            preconditions::verify(required, headers, Stage::Verify, now())
                .map_err(Error::Preconditions)?;
            return Ok(Self::Verified);
        }
        match session.body.state {
            SessionState::Pending => Ok(Self::Recovered),
            SessionState::Ready => {
                preconditions::unused(headers);
                Ok(Self::Delivered)
            }
        }
    }

    async fn health(
        &self,
        mut response: reqwest::Response,
        id: &str,
        required: &Requirements,
    ) -> Result<Health, Error> {
        let status = response.status().as_u16();
        if !matches!(status, 200 | 503) {
            return Err(Error::Status(status));
        }
        if matches!(self, Self::Unneeded) {
            return Ok(if status == 200 {
                Health::Ready
            } else {
                Health::Starting
            });
        }
        let failed = || Error::Preconditions(preconditions::delivery_failed(required));
        if response
            .headers()
            .get(preconditions::SESSION)
            .is_none_or(|value| value != id)
        {
            return Err(failed());
        }
        if status == 200 {
            return if matches!(self, Self::Verified) {
                Err(failed())
            } else {
                Ok(Health::Ready)
            };
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if body.len() + chunk.len() > preconditions::WAITING.len() {
                return Err(failed());
            }
            body.extend_from_slice(&chunk);
        }
        match body.as_slice() {
            b"starting" => Ok(Health::Starting),
            body if body == preconditions::WAITING.as_bytes()
                && !matches!(self, Self::Delivered) =>
            {
                Ok(Health::Awaiting)
            }
            _ => Err(failed()),
        }
    }
}

enum Health {
    Ready,
    Starting,
    Awaiting,
}

#[derive(Clone, Copy)]
enum Unadoptable {
    Metadata,
    Image,
    Profile,
    SubjectHash,
    Subject,
}
impl Unadoptable {
    const fn label(self) -> &'static str {
        match self {
            Self::Metadata => "left by another runner: metadata incomplete",
            Self::Image => "left by another runner: jail image differs",
            Self::Profile => "left by another runner: profile not configured",
            Self::SubjectHash => "left by another runner: subject does not match its hash",
            Self::Subject => "left by another runner: subject not allowed",
        }
    }
}

// Kubernetes rewrites a quantity to its largest whole binary unit, so 2048Mi reads back as 2Gi.
fn mebibytes(quantity: &str) -> Option<u64> {
    [("Mi", 1), ("Gi", 1 << 10), ("Ti", 1 << 20)]
        .into_iter()
        .find_map(|(unit, scale)| {
            let count = quantity.strip_suffix(unit)?.parse::<u64>().ok()?;
            count.checked_mul(scale)
        })
}

fn memory_limit(pod: &Pod) -> Option<u64> {
    pod.spec
        .as_ref()?
        .containers
        .iter()
        .try_fold(0, |sum: u64, container| {
            let limits = container.resources.as_ref()?.limits.as_ref()?;
            Some(sum.saturating_add(mebibytes(&limits.get("memory")?.0)?))
        })
}

// Every labelled pod becomes an entry, so it counts until it is gone. One this runner cannot adopt
// starts out retired.
pub(super) fn recover(config: &Config, pod: &Pod, pod_name: &str) -> Session {
    let label = |key| pod.metadata.labels.as_ref().and_then(|l| l.get(key));
    let annotation = |key| pod.metadata.annotations.as_ref().and_then(|a| a.get(key));
    let seconds = |key| annotation(key).and_then(|value| value.parse::<u64>().ok());
    let id = label(SESSION).cloned().unwrap_or_default();
    let name = annotation(NAME);
    let (created, active) = (seconds(CREATED), seconds(ACTIVE));
    let profile = label(PROFILE).and_then(|name| config.profiles.get(name));
    let subject =
        annotation(SUBJECT).filter(|subject| label(SUBJECT_HASH) == Some(&subject_hash(subject)));
    let own_image = matches!(
        pod.spec.as_ref().map(|spec| spec.containers.as_slice()),
        Some([container]) if container.image.as_deref()
            == config.jails.as_ref().map(|jails| jails.image.as_str())
    );
    let unadoptable = if !name.is_some_and(|name| valid_name(name))
        || created.is_none()
        || active.is_none()
        || annotation(SUBJECT).is_none()
        || pod.metadata.creation_timestamp.is_none()
        || !uuid::Uuid::parse_str(&id).is_ok_and(|id| id.get_version_num() == 7)
    {
        Some(Unadoptable::Metadata)
    } else if !own_image {
        Some(Unadoptable::Image)
    } else if profile.is_none() {
        Some(Unadoptable::Profile)
    } else if let Some(subject) = subject {
        (!config.auth.subjects.contains(subject)).then_some(Unadoptable::Subject)
    } else {
        Some(Unadoptable::SubjectHash)
    };
    let mut session = Session::reserved(
        SessionBody {
            session_id: id,
            name: name.map_or(pod_name, String::as_str).into(),
            profile: label(PROFILE).cloned().unwrap_or_default(),
            shape: profile.map(|p| p.shape.clone()).unwrap_or_default(),
            state: SessionState::Pending,
        },
        subject.cloned(),
        // Without a limit it may take the whole machine.
        memory_limit(pod).unwrap_or(config.budget.memory.get()),
        profile.map(Lifetime::from).unwrap_or_default(),
    );
    // Kubernetes holds the pod to the deadline it was created with, whatever the profile says now.
    if let Some(deadline) = pod
        .spec
        .as_ref()
        .and_then(|spec| spec.active_deadline_seconds)
    {
        session.lifetime.max = session.lifetime.max.min(deadline.unsigned_abs());
    }
    session.created = created.map_or(session.created, |at| at.min(session.created));
    session.active = active.map_or(session.active, |at| at.min(session.active));
    session.pod = Some(pod_name.into());
    session.cause = unadoptable.map(Unadoptable::label);
    if terminal_pod(pod) {
        session.retire(EndReason::Terminal);
    } else if unadoptable.is_some() {
        session.retire(EndReason::Closed);
    }
    session
}

impl Controller {
    pub(super) fn session(&self, subject: &str, id: &str) -> Result<(String, Session), Error> {
        self.sessions
            .lock()
            .expect("session registry poisoned")
            .iter()
            .find(|(_, s)| !s.is_retiring() && s.is_owned_by(subject) && s.body.session_id == id)
            .map(|(key, session)| (key.clone(), session.clone()))
            .ok_or(Error::NotFound)
    }
    pub(super) fn address(&self, pod: &Pod) -> Result<Option<url::Url>, Error> {
        if terminal_pod(pod) {
            return Err(Error::Boot("pod terminated"));
        }
        let Some(status) = &pod.status else {
            return Ok(None);
        };
        if !status.conditions.as_ref().is_some_and(|conditions| {
            conditions
                .iter()
                .any(|c| c.type_ == "Ready" && c.status == "True")
        }) {
            return Ok(None);
        }
        let ip: std::net::IpAddr = status
            .pod_ip
            .as_ref()
            .ok_or(Error::Protocol)?
            .parse()
            .map_err(Error::Address)?;
        Ok(Some(url::Url::parse(&format!(
            "http://{}/",
            std::net::SocketAddr::new(ip, self.jail_port)
        ))?))
    }
    pub(super) async fn target(&self, key: &str, session: &Session) -> Result<url::Url, Error> {
        self.sessions
            .lock()
            .expect("session registry poisoned")
            .get_mut(key)
            .filter(|s| !s.is_retiring())
            .ok_or(Error::NotFound)?
            .active = now();
        let name = session.pod.as_ref().ok_or(Error::NotFound)?;
        let mut recorded = session.line.recorded.lock().await;
        let (pod, active) = self.record(key, name).await?;
        *recorded = active;
        drop(recorded);
        self.live_last_used(key)?;
        self.address(&pod)?.ok_or(Error::Boot("jail not ready"))
    }
    fn live_last_used(&self, key: &str) -> Result<u64, Error> {
        self.sessions
            .lock()
            .expect("session registry poisoned")
            .get(key)
            .filter(|s| !s.is_retiring())
            .map(|s| s.last_used(now()))
            .ok_or(Error::NotFound)
    }
    // Callers hold the line's `recorded`, so an older time never lands on a newer one.
    async fn record(&self, key: &str, pod: &str) -> Result<(Pod, u64), Error> {
        let active = self.live_last_used(key)?;
        let patch = json!({"metadata":{"annotations":{ACTIVE:active.to_string()}}});
        let pod = self
            .pods
            .patch(pod, &PatchParams::default(), &Patch::Merge(patch))
            .await?;
        Ok((pod, active))
    }
    // A restarted runner knows a VM's idle time only from its pod.
    pub(crate) async fn record_activity(&self) {
        let live: Vec<_> = self
            .sessions
            .lock()
            .expect("session registry poisoned")
            .iter()
            .filter(|(_, s)| !s.is_retiring())
            .filter_map(|(key, s)| Some((key.clone(), s.pod.clone()?, Arc::clone(&s.line))))
            .collect();
        let records = live.into_iter().map(|(key, pod, line)| async move {
            // Whoever holds it is recording a time at most one tick old.
            let Ok(mut recorded) = line.recorded.try_lock() else {
                return;
            };
            if self.live_last_used(&key).is_ok_and(|active| active <= *recorded) {
                return;
            }
            let error = match tokio::time::timeout(SWEEP_TIMEOUT, self.record(&key, &pod)).await {
                Ok(Ok((_, active))) => {
                    *recorded = active;
                    return;
                }
                // Its create has not landed yet, or the pod is gone and its next use will find out.
                Ok(Err(Error::NotFound | Error::Kubernetes(404))) => return,
                Ok(Err(error)) => error,
                Err(_elapsed) => Error::Http {
                    timeout: true,
                    connect: false,
                },
            };
            tracing::warn!(name: "vm_runner.activity.unrecorded", target: crate::config::Category::VmLifecycle.target(), {
                telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmLifecycle),
                k8s.pod.name = %pod,
                %error,
            }, "could not record when a session was last used; retrying next tick");
        });
        futures_util::future::join_all(records).await;
    }
    #[cfg(test)]
    pub(super) async fn boot(&self, key: &str, session: &Session) -> Result<url::Url, Error> {
        let (_connected, caller) = crate::caller::Caller::connect();
        let (_turn, starting) = session.line.command(&caller).await?;
        self.boot_with(key, session, &hyper::HeaderMap::new(), starting)
            .await
    }

    async fn deliver(
        &self,
        address: &url::Url,
        id: &str,
        required: &Requirements,
        headers: &hyper::HeaderMap,
    ) -> Result<(), Error> {
        let request = self
            .request(reqwest::Method::POST, address.join("preconditions")?)
            .await?;
        preconditions::verify(required, headers, Stage::Deliver, now())
            .map_err(Error::Preconditions)?;
        let mut value = headers
            .get(preconditions::HEADER)
            .ok_or(Error::Protocol)?
            .clone();
        value.set_sensitive(true);
        let response = request
            .header(preconditions::SESSION, id)
            .header(preconditions::HEADER, value)
            .send()
            .await?;
        if response.status().as_u16() == 400 {
            let failures: Vec<preconditions::Failure> = super::proxy::json(response).await?;
            if failures.is_empty()
                || !failures
                    .iter()
                    .all(|failure| failure.is_delivery_for(required))
            {
                return Err(Error::Protocol);
            }
            return Err(Error::Preconditions(failures));
        }
        if response.status().as_u16() != 200 {
            return Err(Error::Status(response.status().as_u16()));
        }
        Ok(())
    }

    pub(super) async fn boot_with(
        &self,
        key: &str,
        session: &Session,
        headers: &hyper::HeaderMap,
        // A reap or close may retire this entry, but cannot free it until this is dropped.
        starting: Starting,
    ) -> Result<url::Url, Error> {
        let name = session
            .pod
            .clone()
            .unwrap_or_else(|| format!("vm-runner-{}", session.body.session_id));
        let result = async {
            let record = |kind: &'static str, pod: &Pod| {
                let span = tracing::Span::current();
                span.record("vm_runner.boot.kind", kind);
                if let Some(uid) = pod.metadata.uid.as_deref() {
                    span.record("k8s.pod.uid", uid);
                }
            };
            let kubernetes = |cause: &'static str| {
                move |error: kube::Error| {
                    tracing::Span::current().record("error", tracing::field::display(&error));
                    Error::Boot(cause)
                }
            };
            let required = &self.config.profiles.0.iter()
                .find(|(name, _)| name == &session.body.profile)
                .ok_or(Error::Boot("profile unavailable"))?
                .1.preconditions;
            let mut delivery = Delivery::begin(session, required, headers)?;
            let mut pod = if session.pod.is_some() {
                let pod = session
                    .line
                    .unless_retired(async { Ok(self.pods.get_opt(&name).await?) })
                    .await?
                    .ok_or(Error::Boot("pod missing"))?;
                record("warm", &pod);
                pod
            } else {
                let (pod, mut secret) = session
                    .line
                    .unless_retired(self.manifests(session, &name))
                    .await?;
                // Record before create so a lost create response still leaves a reapable pod name.
                if let Some(stored) = self
                    .sessions
                    .lock()
                    .expect("session registry poisoned")
                    .get_mut(key)
                    .filter(|s| !s.is_retiring())
                {
                    stored.pod = Some(name.clone());
                } else {
                    return Err(Error::Boot("session retiring"));
                }
                let pod = match self.creates.create(&PostParams::default(), &pod).await {
                    Ok(pod) => pod,
                    Err(error) => {
                        if !matches!(&error, kube::Error::Api(status) if matches!(status.code, 400 | 401 | 403 | 404 | 422))
                            && let Some(stored) = self
                                .sessions
                                .lock()
                                .expect("session registry poisoned")
                                .get_mut(key)
                        {
                            stored.held_until = Some(tokio::time::Instant::now() + CREATE_HOLD);
                        }
                        return Err(kubernetes("pod create failed")(error));
                    }
                };
                record("cold", &pod);
                secret.metadata.owner_references = Some(vec![
                    pod.controller_owner_ref(&())
                        .ok_or(Error::Boot("pod owner reference missing"))?,
                ]);
                // Kubernetes collects a Secret that commits after its owner pod is gone.
                session
                    .line
                    .unless_retired(async {
                        self.secrets
                            .create(&PostParams::default(), &secret)
                            .await
                            .map_err(kubernetes("config secret create failed"))
                    })
                    .await?;
                pod
            };
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            let healthy = async { loop {
                let fetch_seconds = self
                    .config
                    .jails
                    .as_ref()
                    .ok_or(Error::Boot("jail unavailable"))?
                    .fetch_timeout_seconds;
                // A failed init is terminal even if a stale listener answers health.
                if fetch_finished(&pod).is_some_and(|finished| finished.exit_code != 0) {
                    return Err(Error::Boot("fetch failed"));
                }
                if !required.is_empty()
                    && let Some(message) = jail_terminated(&pod).and_then(|t| t.message.as_deref())
                    && let Ok(unconfirmed) = serde_json::from_str::<preconditions::Unconfirmed>(message)
                    && let Some(failures) = unconfirmed.failures(required)
                {
                    return Err(Error::Preconditions(failures));
                }
                if let Some(address) = self.address(&pod)? {
                    // A Ready pod can precede the jail listener or the guest's ping. Only
                    // these startup states are retried; auth and other failures propagate.
                    match self
                        .send(reqwest::Method::GET, address.join("healthz")?, None)
                        .await
                    {
                        Ok(response) => {
                            let id = &session.body.session_id;
                            match delivery.health(response, id, required).await? {
                                Health::Ready => {
                                    if matches!(delivery, Delivery::Recovered) {
                                        preconditions::unused(headers);
                                    }
                                    return Ok(address);
                                }
                                Health::Starting => {}
                                Health::Awaiting => {
                                    boot_window(&pod, fetch_seconds, now())?;
                                    if matches!(delivery, Delivery::Recovered) {
                                        preconditions::verify(required, headers, Stage::Verify, now())
                                            .map_err(Error::Preconditions)?;
                                    }
                                    self.deliver(&address, id, required, headers).await.map_err(|error| match error {
                                        Error::Preconditions(_) => error,
                                        other => {
                                            tracing::Span::current().record("error", tracing::field::display(other));
                                            Error::Preconditions(preconditions::delivery_failed(required))
                                        }
                                    })?;
                                    delivery = Delivery::Delivered;
                                }
                            }
                        }
                        Err(Error::Http {
                            connect: true,
                            timeout: false,
                        }) => {}
                        Err(error) => return Err(error),
                    }
                }
                // Age expires only a still-unhealthy startup, never a healthy warm VM.
                boot_window(&pod, fetch_seconds, now())?;
                tick.tick().await;
                pod = self
                    .pods
                    .get_opt(&name)
                    .await?
                    .ok_or(Error::Boot("pod missing"))?;
            } };
            let address = session.line.unless_retired(healthy).await?;
            if let Some(stored) = self
                .sessions
                .lock()
                .expect("session registry poisoned")
                .get_mut(key)
                .filter(|s| !s.is_retiring())
            {
                stored.body.state = SessionState::Ready;
            } else {
                return Err(Error::Boot("session retiring"));
            }
            Ok(address)
        }
        .instrument(tracing::info_span!(
            target: crate::config::Category::VmLifecycle.target(), "vm_runner.boot",
            telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmLifecycle),
            vm_runner.session_id = session.body.session_id,
            vm_runner.boot.kind = tracing::field::Empty,
            k8s.pod.uid = tracing::field::Empty,
            error = tracing::field::Empty
        ))
        .await;
        let cause = match &result {
            Err(Error::Boot(cause)) => *cause,
            Err(Error::Preconditions(failures)) => {
                let list =
                    serde_json::to_string(failures).unwrap_or_else(|error| format!("{error:?}"));
                tracing::warn!(name: "vm_runner.boot.preconditions_failed", target: crate::config::Category::VmLifecycle.target(), {
                    telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmLifecycle),
                    vm_runner.session_id = %session.body.session_id,
                    count = failures.len(),
                    preconditions = %list,
                }, "preconditions failed");
                "precondition_failed"
            }
            _ => return result,
        };
        let at = now();
        let observed = tokio::time::Instant::now();
        let (registered, grace) = {
            let mut sessions = self.sessions.lock().expect("session registry poisoned");
            let stored = sessions.get_mut(key).ok_or(Error::NotFound)?;
            stored.retire(EndReason::BootFailure);
            stored.cause = Some(cause);
            let registered = stored.pod.is_some();
            let grace = stored.retiring.and_then(EndReason::grace);
            self.drop_retired_jobs(&sessions);
            (registered, grace)
        };
        // The entry is retired and its create has settled, so a close need not wait for this cleanup.
        drop(starting);
        if registered && let Ok(Some(pod)) = self.pods.get_opt(&name).await {
            self.remember_pod_end(key, Some(&pod));
        }
        let gone = !registered
            || match delete_pod(&self.pods, &name, grace).await {
                Ok(gone) => gone,
                Err(error) => {
                    tracing::warn!(name: "vm_runner.boot.cleanup_failed", target: crate::config::Category::VmLifecycle.target(), {
                                telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmLifecycle),
                                vm_runner.session_id = %session.body.session_id,
                                %error,
                            }, "boot-failure pod cleanup failed; reaper retries");
                    false
                }
            };
        if gone {
            let ended = {
                let mut sessions = self.sessions.lock().expect("session registry poisoned");
                remove_retired(&mut sessions, key, at, observed)
            };
            if let Some(ended) = ended {
                ended.emit();
            }
        }
        result
    }
    pub(super) async fn manifests(
        &self,
        session: &Session,
        name: &str,
    ) -> Result<(Pod, Secret), Error> {
        let jails = self
            .config
            .jails
            .as_ref()
            .ok_or(Error::Boot("jail unavailable"))?;
        let profile = &self
            .config
            .profiles
            .0
            .iter()
            .find(|(n, _)| n == &session.body.profile)
            .ok_or(Error::Boot("profile unavailable"))?
            .1;
        let shape = &self
            .config
            .shapes
            .0
            .iter()
            .find(|(n, _)| n == &profile.shape)
            .ok_or(Error::Boot("shape unavailable"))?
            .1;
        let caller = session.subject.as_deref().ok_or(Error::Protocol)?;
        #[derive(Deserialize)]
        struct Claims {
            sub: String,
            iss: String,
            aud: Vec<String>,
        }
        let token = read(&jails.token_file).await?;
        let token = std::str::from_utf8(&token)?;
        let claims = jsonwebtoken::dangerous::insecure_decode::<Claims>(token.trim())?.claims;
        if claims.sub != jails.controller_subject
            || !claims.aud.contains(&jails.controller_audience)
            || !self
                .config
                .auth
                .issuers
                .iter()
                .any(|i| i.issuer == claims.iss)
        {
            return Err(Error::Token);
        }
        let mut files = BTreeMap::new();
        let mut telemetry = serde_json::to_value(&self.config.telemetry)?;
        if let Some(t) = self.config.telemetry.as_ref().and_then(|t| t.otlp.as_ref()) {
            for (key, filename, path) in [
                ("caBundleFile", "otlp-ca", &t.ca_bundle_file),
                ("headersFile", "otlp-headers", &t.headers_file),
            ] {
                if let Some(path) = path {
                    files.insert(
                        filename.to_string(),
                        k8s_openapi::ByteString(read(path).await?),
                    );
                    telemetry["otlp"][key] = json!(format!("/config/{filename}"));
                }
            }
        }
        let mut jail_config = serde_json::to_value(jails)?;
        jail_config["tokenFile"] = json!("/kube/token");
        let settings = jail_config.as_object_mut().ok_or(Error::Protocol)?;
        if profile.preconditions.is_empty() {
            settings.remove("preconditionWaitSeconds");
        }
        if !profile.models_enabled() {
            settings.remove("models");
        } else if jails.models.is_some() {
            // The guest subject is the caller's service account as `namespace:name`.
            let subject = caller
                .strip_prefix("system:serviceaccount:")
                .ok_or(Error::Protocol)?;
            jail_config["models"]["subject"] = json!(subject);
        }
        let config = json!({"listen":"0.0.0.0:8080", "jails":jail_config, "auth":{"audience":jails.controller_audience, "subjects":[jails.controller_subject],
            "issuers":[{"issuer":claims.iss,"caFile":"/kube/ca.crt","tokenFile":"/kube/token"}]},
            "profiles":{&session.body.profile:profile}, "shapes":{&profile.shape:shape},
            "budget":{"memoryMiB":shape.pod_memory(),"perCaller":{"running":1}}, "telemetry":telemetry});
        files.insert(
            "config.json".into(),
            k8s_openapi::ByteString(serde_json::to_vec(&config)?),
        );
        let hash = subject_hash(caller);
        let compute =
            json!({"cpu":shape.vcpus.to_string(), "memory":format!("{}Mi", shape.pod_memory())});
        let mut compute_requests = compute.clone();
        if let Some(cpu) = jails.cpu_request_milli {
            compute_requests["cpu"] = json!(format!("{}m", cpu.get()));
        }
        let mut requests = compute_requests.clone();
        let mut limits = compute.clone();
        for resources in [&mut requests, &mut limits] {
            resources["smarter-devices/kvm"] = json!("1");
            resources["smarter-devices/net_tun"] = json!("1");
        }
        let mut pod = json!({"apiVersion":"v1", "kind":"Pod", "metadata":{"name":name,
            "labels":{SESSION:session.body.session_id, PROFILE:session.body.profile,SUBJECT_HASH:hash},
            "annotations":{SUBJECT:caller, NAME:session.body.name, CREATED:session.created.to_string(), ACTIVE:now().to_string()}},
            "spec":{"restartPolicy":"Never", "activeDeadlineSeconds":profile.max_seconds, "terminationGracePeriodSeconds":60, "serviceAccountName":"vm-runner-jail", "automountServiceAccountToken":false,
                "securityContext":{"fsGroup":1000, "seccompProfile":{"type":"RuntimeDefault"}, "sysctls":[
                    {"name":"net.ipv4.ip_forward","value":"0"}, {"name":"net.ipv4.ip_unprivileged_port_start","value":"0"}, {"name":"net.ipv4.conf.all.rp_filter","value":"1"}, {"name":"net.ipv4.conf.default.rp_filter","value":"1"}]},
                "initContainers":[{"name":"fetch", "image":jails.image, "args":["fetch-image","--digest",profile.image,"--cache","/images"], "resources":{"requests":compute_requests,"limits":compute},
                    "securityContext":{"runAsUser":0,"runAsGroup":1000,"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}},
                    "volumeMounts":[{"name":"images","mountPath":"/images"}]}],
                "containers":[{"name":"jail","image":jails.image,"args":["jail","--config","/config/config.json","--profile",session.body.profile,"--session",session.body.session_id],
                    "env":[{"name":"OTEL_RESOURCE_ATTRIBUTES","value":format!("vm_runner.subject={caller}")}],
                    "securityContext":{"runAsUser":0,"runAsGroup":1000,"privileged":false,"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true,"capabilities":{"drop":["ALL"],"add":["NET_ADMIN","SETUID","SETGID"]}},
                    "resources":{"requests":requests,"limits":limits}, "readinessProbe":{"tcpSocket":{"port":8080},"periodSeconds":1},
                    "volumeMounts":[{"name":"images","mountPath":"/images","readOnly":true},{"name":"runtime","mountPath":"/run/vm-runner"},{"name":"console","mountPath":"/run/vm-runner/console"},{"name":"config","mountPath":"/config","readOnly":true},{"name":"api","mountPath":"/kube","readOnly":true}]}],
                "volumes":[{"name":"images","hostPath":{"path":jails.image_cache_host_path,"type":"DirectoryOrCreate"}},
                    {"name":"runtime","emptyDir":{"sizeLimit":format!("{}Mi",u64::from(shape.disk.get())+64)}},
                    {"name":"console","emptyDir":{"sizeLimit":"16Mi"}},
                    {"name":"config","secret":{"secretName":name,"defaultMode":256}},
                    {"name":"api","projected":{"defaultMode":256,"sources":[{"serviceAccountToken":{"path":"token","expirationSeconds":3600}},{"configMap":{"name":"kube-root-ca.crt","items":[{"key":"ca.crt","path":"ca.crt"}]}}]}}]}});
        if let Some(models) = jails.models.as_ref().filter(|_| profile.models_enabled()) {
            // 0440 root:1000 under the pod's fsGroup, like `/kube/token`; the jail rereads it per
            // connection, so cert-manager's rotation reaches running jails without a restart.
            let spec = &mut pod["spec"];
            spec["volumes"].as_array_mut().ok_or(Error::Protocol)?.push(json!(
                {"name":"models-tls","secret":{"secretName":models.client_cert_secret,"defaultMode":256}}));
            spec["containers"][0]["volumeMounts"]
                .as_array_mut()
                .ok_or(Error::Protocol)?
                .push(json!(
                {"name":"models-tls","mountPath":crate::egress::models::TLS_DIR,"readOnly":true}));
        }
        let pod = serde_json::from_value(pod)?;
        Ok((
            pod,
            Secret {
                metadata: kube::api::ObjectMeta {
                    name: Some(name.into()),
                    ..Default::default()
                },
                data: Some(files),
                ..Default::default()
            },
        ))
    }
}
