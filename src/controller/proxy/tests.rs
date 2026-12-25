#![cfg(unix)]
use super::*;
mod cancel;
mod line;
mod preconditions;
mod resilience;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use http_body_util::{BodyExt, Full};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicUsize, Ordering};
pub(super) const SUBJECT: &str = "system:serviceaccount:dekopon:default";
type Captures = Arc<Mutex<Vec<Value>>>;
pub(crate) struct Fixture {
    pub(super) controller: Arc<Controller>,
    kube: Client,
    pub(crate) tasks: tokio::task::JoinSet<()>,
    _files: tempfile::TempDir,
    captured: Captures,
    pods: Arc<Mutex<HashMap<String, Value>>>,
    unplaced: Arc<Mutex<HashSet<String>>>,
    // A deleted pod stays, terminating, until the test takes it out of `pods`.
    lingers: Arc<std::sync::atomic::AtomicBool>,
    graces: Arc<Mutex<Vec<Value>>>,
    calls: Arc<AtomicUsize>,
    create_pause: Arc<tokio::sync::Semaphore>,
    create_started: Arc<tokio::sync::Notify>,
    // The first Kubernetes request that matches never gets an answer; later ones do.
    kube_stall: Arc<Mutex<Option<(&'static str, &'static str)>>>,
    kube_status: Arc<AtomicUsize>,
    health_status: Arc<AtomicUsize>,
    pod_status: Arc<Mutex<Option<Value>>>,
}
impl Fixture {
    pub(super) async fn new() -> Self {
        Self::setup(None).await
    }
    pub(crate) async fn with_jail(
        endpoint: poem::endpoint::BoxEndpoint<'static, poem::Response>,
        token: String,
        auth: crate::config::Auth,
    ) -> Self {
        Self::setup(Some((endpoint, token, auth))).await
    }
    async fn setup(
        jail: Option<(
            poem::endpoint::BoxEndpoint<'static, poem::Response>,
            String,
            crate::config::Auth,
        )>,
    ) -> Self {
        let files = tempfile::tempdir().unwrap();
        let token = format!("{}.{}.AA", URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256"}"#), URL_SAFE_NO_PAD.encode(json!({"sub":"system:serviceaccount:runner:controller","iss":"https://kubernetes.default.svc","aud":["vm-runner-jail"]}).to_string()));
        let token = jail.as_ref().map_or(token, |(_, token, _)| token.clone());
        let token_file = files.path().join("token");
        tokio::fs::write(&token_file, &token).await.unwrap();
        let mut config: Config =
            serde_yaml_ng::from_str(include_str!("../../../examples/vm-runner.yaml")).unwrap();
        config.profiles.0[0].1.idle_seconds = 300;
        let again: Config =
            serde_yaml_ng::from_str(include_str!("../../../examples/vm-runner.yaml")).unwrap();
        let big = again.profiles.0.into_iter().next().unwrap().1;
        config.profiles.0.push(("big".into(), big));
        config.jails = Some(serde_json::from_value(json!({"namespace":"jails","image":format!("runner@sha256:{}", "a".repeat(64)),"imageCacheHostPath":"/var/cache/images","controllerAudience":"vm-runner-jail","controllerSubject":"system:serviceaccount:runner:controller","tokenFile":token_file})).unwrap());
        if let Some((_, _, auth)) = &jail {
            config.auth = auth.clone();
        }
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captures = Arc::clone(&captured);
        let (service, mut mock) = tower_test::mock::pair::<
            hyper::Request<kube::client::Body>,
            hyper::Response<kube::client::Body>,
        >();
        let mut tasks = tokio::task::JoinSet::new();
        let create_pause = Arc::new(tokio::sync::Semaphore::new(1));
        let pause = Arc::clone(&create_pause);
        let create_started = Arc::new(tokio::sync::Notify::new());
        let started = Arc::clone(&create_started);
        let kube_stall = Arc::new(Mutex::new(None::<(&'static str, &'static str)>));
        let stalls = Arc::clone(&kube_stall);
        let kube_status = Arc::new(AtomicUsize::new(200));
        let kube_code = Arc::clone(&kube_status);
        let pod_status = Arc::new(Mutex::new(None::<Value>));
        let current_status = Arc::clone(&pod_status);
        let pods = Arc::new(Mutex::new(HashMap::<String, Value>::new()));
        let cluster = Arc::clone(&pods);
        let unplaced = Arc::new(Mutex::new(HashSet::<String>::new()));
        let waiting_for_a_node = Arc::clone(&unplaced);
        let lingers = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let terminating = Arc::clone(&lingers);
        let graces = Arc::new(Mutex::new(Vec::new()));
        let given = Arc::clone(&graces);
        tasks.spawn(async move {
            let mut exchanges = tokio::task::JoinSet::new();
            while let Some((request, send)) = mock.next_request().await {
                let captures = Arc::clone(&captures);
                let pause = Arc::clone(&pause);
                let started = Arc::clone(&started);
                let kube_code = Arc::clone(&kube_code);
                let stalls = Arc::clone(&stalls);
                let current_status = Arc::clone(&current_status);
                let cluster = Arc::clone(&cluster);
                let waiting_for_a_node = Arc::clone(&waiting_for_a_node);
                let terminating = Arc::clone(&terminating);
                let given = Arc::clone(&given);
                exchanges.spawn(async move {
                    let method = request.method().clone();
                    let uri = request.uri().clone();
                    let name = uri.path().rsplit('/').next().unwrap().to_owned();
                    let body = request.into_body().collect().await.unwrap().to_bytes();
                    if method == "DELETE" {
                        let options: Value = serde_json::from_slice(&body).unwrap();
                        given.lock().unwrap().push(options["gracePeriodSeconds"].clone());
                    }
                    let stalled = stalls.lock().unwrap().take_if(|(stalled, resource)| {
                        method == *stalled && uri.path().contains(&format!("/{resource}"))
                    });
                    if stalled.is_some() {
                        std::future::pending::<()>().await;
                    }
                    let mut status = 200;
                    let code = kube_code.load(Ordering::SeqCst);
                    if method == "GET" && code == 0 {
                        send.send_error(std::io::Error::from(std::io::ErrorKind::TimedOut));
                        return;
                    }
                    let failed = |status: u16| {
                        let reason = if status == 404 { "NotFound" } else { "ServiceUnavailable" };
                        json!({"kind":"Status","apiVersion":"v1","code":status,"status":"Failure","reason":reason,"message":reason})
                    };
                    let response = match method.as_str() {
                        "GET" if code != 200 => {
                            status = u16::try_from(code).unwrap();
                            failed(status)
                        }
                        "POST" if name == "pods" => {
                            started.notify_one();
                            let _permit = pause.acquire().await.unwrap();
                            let mut pod: Value = serde_json::from_slice(&body).unwrap();
                            captures.lock().unwrap().push(pod.clone());
                            pod["metadata"]["uid"] = json!("pod-uid");
                            pod["metadata"]["resourceVersion"] = json!("10");
                            pod["metadata"]["creationTimestamp"] = serde_json::to_value(k8s_openapi::jiff::Timestamp::now()).unwrap();
                            let name = pod["metadata"]["name"].as_str().unwrap().to_owned();
                            cluster.lock().unwrap().insert(name, pod.clone());
                            pod
                        }
                        "POST" if name == "secrets" => {
                            let secret: Value = serde_json::from_slice(&body).unwrap();
                            assert_eq!(secret["metadata"]["ownerReferences"][0]["uid"], "pod-uid");
                            captures.lock().unwrap().push(secret.clone());
                            if let Some(pod) = cluster.lock().unwrap().get_mut(secret["metadata"]["name"].as_str().unwrap()) {
                                pod["status"] = json!({"podIP":"127.0.0.1","phase":"Running","conditions":[{"type":"Ready","status":"True"}]});
                            }
                            secret
                        }
                        "GET" if name == "pods" => {
                            let items: Vec<_> = cluster.lock().unwrap().values().cloned().collect();
                            json!({"apiVersion":"v1","kind":"PodList","metadata":{},"items":items})
                        }
                        _ => {
                            let mut cluster = cluster.lock().unwrap();
                            match (method.as_str(), cluster.get_mut(&name)) {
                                (_, None) => { status = 404; failed(404) }
                                ("GET", Some(pod)) => {
                                    if let Some(status) = &*current_status.lock().unwrap() {
                                        pod["status"] = status.clone();
                                    }
                                    let mut pod = pod.clone();
                                    if waiting_for_a_node.lock().unwrap().contains(&name) {
                                        pod["status"] = json!({"phase":"Pending"});
                                    }
                                    pod
                                }
                                ("DELETE", Some(pod)) if terminating.load(Ordering::SeqCst) => {
                                    pod["metadata"]["deletionTimestamp"] = json!("2026-09-26T00:00:00Z");
                                    pod.clone()
                                }
                                ("DELETE", Some(_)) => cluster.remove(&name).unwrap(),
                                _ => panic!("unexpected Kubernetes method"),
                            }
                        }
                    };
                    send.send_response(hyper::Response::builder().status(status).body(kube::client::Body::from(response.to_string().into_bytes())).unwrap());
                });
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let health_status = Arc::new(AtomicUsize::new(200));
        let health = Arc::clone(&health_status);
        if let Some((endpoint, _, _)) = jail {
            tasks.spawn(async move {
                poem::Server::new_with_acceptor(crate::caller::DropsHungUp(
                    poem::listener::TcpAcceptor::from_tokio(listener).unwrap(),
                ))
                .run(endpoint)
                .await
                .unwrap();
            });
        } else {
            let started = Arc::clone(&pods);
            tasks.spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let token_file = token_file.clone();
                let counter = Arc::clone(&counter);
                let health = Arc::clone(&health);
                let started = Arc::clone(&started);
                let service = hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                    let token_file = token_file.clone();
                    let counter = Arc::clone(&counter);
                    let health = Arc::clone(&health);
                    let started = Arc::clone(&started);
                    async move {
                        let session = request.headers()[crate::preconditions::SESSION].to_str().unwrap();
                        assert!(started.lock().unwrap().contains_key(&format!("vm-runner-{session}")));
                        let token = tokio::fs::read_to_string(token_file).await.unwrap();
                        assert_eq!(request.headers()["authorization"], format!("Bearer {}", token.trim()));
                        let mut response = hyper::Response::builder();
                        let body = match request.uri().path() {
                            "/healthz" => { response = response.status(u16::try_from(health.load(Ordering::SeqCst)).unwrap()); "ok".into() },
                            "/exec" => {
                                assert!(!request.headers().contains_key(crate::preconditions::HEADER));
                                let bytes = request.into_body().collect().await.unwrap().to_bytes();
                                let body: Value = serde_json::from_slice(&bytes).unwrap();
                                assert_eq!(body["argv"], json!(["echo","ok"]));
                                assert_eq!(body["stdin"], "input");
                                assert!((230_000..=240_000).contains(&body["deadlineMs"].as_u64().unwrap()));
                                if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                                    json!({"outcome":"executed","exitCode":0,"stdout":"ok","stderr":"","truncated":false,"timedOut":false}).to_string()
                                } else { json!({"outcome":"executed","exitCode":7,"stdout":"x".repeat(65537),"stderr":"err","truncated":false,"timedOut":false}).to_string() }
                            }
                            _ => panic!("unexpected jail route: {}", request.uri()),
                        };
                        Ok::<_, std::convert::Infallible>(response.body(Full::new(hyper::body::Bytes::from(body)).boxed()).unwrap())
                    }
                });
                connections.spawn(async move {
                    let _disconnected = hyper::server::conn::http1::Builder::new().keep_alive(false).serve_connection(hyper_util::rt::TokioIo::new(stream), service).await;
                });
            }
        });
        }
        let kube = Client::new(service, "jails");
        let mut controller = Controller::new(Arc::new(config), kube.clone())
            .await
            .unwrap();
        controller.jail_port = port;
        Self {
            controller: Arc::new(controller),
            kube,
            tasks,
            _files: files,
            captured,
            pods,
            unplaced,
            lingers,
            graces,
            calls,
            create_pause,
            create_started,
            kube_stall,
            kube_status,
            health_status,
            pod_status,
        }
    }
    async fn restart(&mut self) {
        let mut restarted = Controller::new(Arc::clone(&self.controller.config), self.kube.clone())
            .await
            .unwrap();
        restarted.jail_port = self.controller.jail_port;
        self.controller = Arc::new(restarted);
    }
    pub(crate) async fn api_endpoint(
        &self,
        fixture: &crate::tests::Fixture,
    ) -> poem::endpoint::BoxEndpoint<'static, poem::Response> {
        use poem::EndpointExt;
        crate::endpoint(
            Arc::new(crate::State {
                auth: crate::Authenticator::new(fixture.config.auth.clone())
                    .await
                    .unwrap(),
                config: Arc::clone(&self.controller.config),
                controller: Some(Arc::clone(&self.controller)),
            }),
            Arc::new(tokio::sync::Semaphore::new(1)),
            Arc::new(Mutex::new(crate::RequestRollups::new())),
        )
        .map_to_response()
        .boxed()
    }
    pub(crate) fn set_max_file_mib(&mut self, mib: u32) {
        let controller = Arc::get_mut(&mut self.controller).unwrap();
        let config = Arc::get_mut(&mut controller.config).unwrap();
        config.jails.as_mut().unwrap().max_file_mib = std::num::NonZeroU32::new(mib).unwrap();
    }
    pub(crate) fn declare(&mut self, required: crate::config::Requirements, allow: Vec<String>) {
        let controller = Arc::get_mut(&mut self.controller).unwrap();
        let profile = &mut Arc::get_mut(&mut controller.config).unwrap().profiles.0[0].1;
        profile.preconditions = required;
        profile.egress.allow = allow;
    }
    pub(crate) fn vms(&self) -> usize {
        self.controller.sessions.lock().unwrap().len()
    }
    // Reserves the VM `travel.{name}`, and starts nothing.
    fn reserved(&self, name: &str) -> String {
        let vm = format!("travel.{name}");
        let claimed = self.controller.claim(SUBJECT, &vm, Use::Command);
        claimed.unwrap().key.clone()
    }
    // Reserves `travel.default` as the session that a test's jail was started for.
    pub(crate) fn reserve_as(&self, session: &str) {
        let key = self.reserved("default");
        let mut sessions = self.controller.sessions.lock().unwrap();
        let mut stored = sessions.remove(&key).unwrap();
        stored.body.session_id = session.into();
        sessions.insert(session.into(), stored);
    }
    async fn exec(&self, vm: &str) -> Result<ExecResult, Error> {
        let (_connected, caller) = Caller::connect();
        self.exec_as(SUBJECT, vm, caller).await
    }
    async fn exec_as(&self, subject: &str, vm: &str, caller: Caller) -> Result<ExecResult, Error> {
        let mut request = poem::Request::default();
        request.extensions_mut().insert(caller);
        request.extensions_mut().insert(Admitted {
            arrived: Instant::now(),
            permit: Arc::new(
                Arc::new(tokio::sync::Semaphore::new(1))
                    .try_acquire_owned()
                    .unwrap(),
            ),
        });
        self.controller.exec(subject, vm, exec(), &request).await
    }
    // Moves the end of the VM's last use back.
    fn age(&self, id: &str, seconds: u64) {
        let mut sessions = self.controller.sessions.lock().unwrap();
        sessions.get_mut(id).unwrap().active = now() - seconds;
    }
}
const VM: &str = "travel.default";
fn exec() -> Exec {
    Exec {
        argv: vec!["echo".into(), "ok".into()],
        stdin: Some("input".into()),
        deadline_ms: 240_000,
    }
}
fn ran(result: Result<ExecResult, Error>) -> Executed {
    match result.unwrap() {
        ExecResult::Executed(done) => done,
        ExecResult::NotExecuted(refused) => panic!("{}", refused.reason),
    }
}
#[tokio::test]
async fn a_command_starts_its_callers_vm_once_and_another_caller_of_that_name_gets_a_vm_of_their_own()
 {
    let mut f = Fixture::new().await;
    assert_eq!(ran(f.exec(VM).await).stdout, "ok");
    assert_eq!(f.captured.lock().unwrap().len(), 2, "one pod, one Secret");
    let token_file = &f.controller.config.jails.as_ref().unwrap().token_file;
    let old = tokio::fs::read_to_string(token_file).await.unwrap();
    let rotated = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","kid":"rotated"}"#),
        old.split_once('.').unwrap().1
    );
    tokio::fs::write(token_file, rotated).await.unwrap();
    let done = ran(f.exec(VM).await);
    assert_eq!(
        (
            done.exit_code,
            done.stdout.len(),
            done.stderr.as_str(),
            done.truncated,
            done.timed_out
        ),
        (7, 65536, "err", true, false)
    );
    assert_eq!(f.captured.lock().unwrap().len(), 2);
    let (_connected, caller) = Caller::connect();
    f.exec_as("system:serviceaccount:dekopon:other", VM, caller)
        .await
        .unwrap();
    assert_eq!(f.captured.lock().unwrap().len(), 4);
    assert_eq!(f.controller.sessions.lock().unwrap().len(), 2);
    f.tasks.shutdown().await;
}
#[tokio::test]
async fn pod_spec_golden_has_0400_credentials_readonly_root_60s_grace_console_limit_and_net_tun() {
    let mut f = Fixture::new().await;
    ran(f.exec(VM).await);
    {
        let captured = f.captured.lock().unwrap();
        assert_eq!(captured.len(), 2);
        let pod = &captured[0];
        let c = &pod["spec"]["containers"][0];
        assert_eq!(c["resources"]["requests"], c["resources"]["limits"]);
        assert_eq!(
            c["resources"]["limits"],
            json!({"cpu":"1","memory":"1152Mi","smarter-devices/kvm":"1","smarter-devices/net_tun":"1"})
        );
        assert_eq!(
            c["securityContext"]["capabilities"],
            json!({"drop":["ALL"],"add":["NET_ADMIN","SETUID","SETGID"]})
        );
        assert_eq!(pod["spec"]["securityContext"]["fsGroup"], 1000);
        assert_eq!(c["securityContext"]["allowPrivilegeEscalation"], false);
        assert_eq!(c["securityContext"]["readOnlyRootFilesystem"], true);
        assert_eq!(pod["spec"]["terminationGracePeriodSeconds"], 60);
        assert_eq!(pod["spec"]["activeDeadlineSeconds"], 1800);
        for volume in pod["spec"]["volumes"].as_array().unwrap() {
            for kind in ["secret", "projected", "configMap"] {
                if let Some(source) = volume.get(kind) {
                    assert_eq!(source["defaultMode"], 0o400);
                }
            }
        }
        assert_eq!(
            pod["spec"]["volumes"][2],
            json!({"name":"console","emptyDir":{"sizeLimit":"16Mi"}})
        );
        assert!(
            c["volumeMounts"]
                .as_array()
                .unwrap()
                .contains(&json!({"name":"console","mountPath":"/run/vm-runner/console"}))
        );
        assert_eq!(
            pod["spec"]["securityContext"]["seccompProfile"]["type"],
            "RuntimeDefault"
        );
        assert_eq!(pod["spec"]["automountServiceAccountToken"], false);
        assert_eq!(pod["spec"]["serviceAccountName"], "vm-runner-jail");
        assert_eq!(pod["spec"]["volumes"][1]["emptyDir"]["sizeLimit"], "4160Mi");
        assert_eq!(c["volumeMounts"][0]["readOnly"], true);
        assert_eq!(c["readinessProbe"]["tcpSocket"]["port"], 8080);
        assert_eq!(
            pod["spec"]["initContainers"][0]["resources"]["requests"],
            pod["spec"]["initContainers"][0]["resources"]["limits"]
        );
        assert_eq!(
            pod["metadata"]["annotations"][super::super::SUBJECT],
            SUBJECT
        );
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, SUBJECT.as_bytes());
        let expected: String = digest.as_ref()[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            pod["metadata"]["labels"]["vm-runner/subject-hash"],
            expected
        );
        let bytes = STANDARD
            .decode(captured[1]["data"]["config.json"].as_str().unwrap())
            .unwrap();
        let config: Config = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            config.auth.subjects,
            ["system:serviceaccount:runner:controller"]
        );
        assert_eq!(config.auth.audience, "vm-runner-jail");
        assert_eq!(
            config.jails.as_ref().unwrap().controller_subject,
            "system:serviceaccount:runner:controller"
        );
        assert!(config.conflicts().is_empty());
    }
    f.tasks.shutdown().await;
}
#[tokio::test]
async fn jail_cpu_reservation_applies_to_fetch_and_jail_without_lowering_limits() {
    let mut f = Fixture::new().await;
    let config = Arc::get_mut(&mut Arc::get_mut(&mut f.controller).unwrap().config).unwrap();
    config.jails.as_mut().unwrap().cpu_request_milli =
        Some(std::num::NonZeroU32::new(250).unwrap());
    config.shapes.0[0].1.memory = std::num::NonZeroU32::new(512).unwrap();
    assert!(config.conflicts().is_empty());
    ran(f.exec(VM).await);
    let captured = f.captured.lock().unwrap();
    assert_eq!(captured.len(), 2);
    let pod = &captured[0];
    let fetch = &pod["spec"]["initContainers"][0]["resources"];
    let jail = &pod["spec"]["containers"][0]["resources"];
    assert_eq!(fetch["requests"], json!({"cpu":"250m","memory":"640Mi"}));
    assert_eq!(fetch["limits"], json!({"cpu":"1","memory":"640Mi"}));
    assert_eq!(
        jail["requests"],
        json!({"cpu":"250m","memory":"640Mi","smarter-devices/kvm":"1","smarter-devices/net_tun":"1"})
    );
    assert_eq!(
        jail["limits"],
        json!({"cpu":"1","memory":"640Mi","smarter-devices/kvm":"1","smarter-devices/net_tun":"1"})
    );
    let config_json = STANDARD
        .decode(captured[1]["data"]["config.json"].as_str().unwrap())
        .unwrap();
    let guest_config: Value = serde_json::from_slice(&config_json).unwrap();
    for controllers_own in ["cpuRequestMilli", "maxFileMiB"] {
        assert!(guest_config["jails"].get(controllers_own).is_none());
    }
    let parsed_guest: Config = serde_json::from_slice(&config_json).unwrap();
    assert!(parsed_guest.conflicts().is_empty());
}

#[tokio::test]
async fn invalid_token_never_dispatches_exec_but_keeps_the_reservation() {
    let mut f = Fixture::new().await;
    let file = &f.controller.config.jails.as_ref().unwrap().token_file;
    let token = format!(
        "{}.{}.AA",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256"}"#),
        URL_SAFE_NO_PAD.encode(
            json!({"sub":SUBJECT,"iss":"https://kubernetes.default.svc","aud":["vm-runner-jail"]})
                .to_string()
        )
    );
    tokio::fs::write(file, token).await.unwrap();
    assert!(matches!(f.exec(VM).await, Err(Error::Token)));
    assert_eq!(f.calls.load(Ordering::SeqCst), 0);
    let id = f.reserved("default");
    assert_eq!(f.controller.sessions.lock().unwrap().len(), 1);
    assert!(f.controller.current(&id).is_ok());
    f.tasks.shutdown().await;
}
#[tokio::test]
async fn reap_cannot_free_quota_or_orphan_a_pod_while_create_is_in_flight() {
    use futures_util::FutureExt;
    let mut f = Fixture::new().await;
    let id = f.reserved("default");
    let hold = f.create_pause.acquire().await.unwrap();
    let (result, ()) = tokio::join!(f.exec(VM), async {
        f.create_started.notified().await;
        assert!(f.controller.reap(u64::MAX).now_or_never().is_some());
        let sessions = f.controller.sessions.lock().unwrap();
        assert_eq!(sessions.len(), 1);
        assert!(sessions[&id].line.is_starting() && sessions[&id].is_retiring());
        drop(hold);
    });
    assert!(matches!(result, Err(Error::Boot(_))));
    assert_eq!(f.calls.load(Ordering::SeqCst), 0);
    assert!(
        !f.controller.sessions.lock().unwrap()[&id]
            .line
            .is_starting()
    );
    f.controller.reap(u64::MAX).await;
    assert!(f.controller.sessions.lock().unwrap().is_empty());
    f.tasks.shutdown().await;
}
#[tokio::test]
async fn models_route_mounts_the_client_cert_secret_0400_and_writes_the_caller_subject() {
    let mut f = Fixture::new().await;
    let config = Arc::get_mut(&mut Arc::get_mut(&mut f.controller).unwrap().config).unwrap();
    config.jails.as_mut().unwrap().models = Some(
        serde_json::from_value(json!({"upstream":"https://dekopon.dekopon.svc.cluster.local:9090","clientCertSecret":"vm-runner-jail-models-tls"}))
            .unwrap(),
    );
    assert!(config.conflicts().is_empty());
    ran(f.exec(VM).await);
    let captured = f.captured.lock().unwrap();
    let pod = &captured[0];
    assert!(pod["spec"]["volumes"].as_array().unwrap().contains(&json!(
        {"name":"models-tls","secret":{"secretName":"vm-runner-jail-models-tls","defaultMode":0o400}}
    )));
    assert!(
        pod["spec"]["containers"][0]["volumeMounts"]
            .as_array()
            .unwrap()
            .contains(&json!({"name":"models-tls","mountPath":"/models-tls","readOnly":true}))
    );
    let bytes = STANDARD
        .decode(captured[1]["data"]["config.json"].as_str().unwrap())
        .unwrap();
    let guest: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        guest["jails"]["models"],
        json!({"upstream":"https://dekopon.dekopon.svc.cluster.local:9090","clientCertSecret":"vm-runner-jail-models-tls","subject":"dekopon:default"})
    );
    let parsed: Config = serde_json::from_slice(&bytes).unwrap();
    assert!(parsed.conflicts().is_empty());
}
#[tokio::test]
async fn without_models_the_pod_and_jail_config_are_unchanged() {
    let f = Fixture::new().await;
    ran(f.exec(VM).await);
    let captured = f.captured.lock().unwrap();
    assert!(!captured[0].to_string().contains("models"));
    let bytes = STANDARD
        .decode(captured[1]["data"]["config.json"].as_str().unwrap())
        .unwrap();
    let guest: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(guest["jails"].get("models").is_none());
}
#[tokio::test]
async fn a_refused_login_is_a_400_before_any_vm_boots_or_command_runs() {
    use crate::egress::push::{
        HEADER,
        tests::{bearer, header},
    };
    let mut auth = crate::tests::Fixture::new().await;
    let mut f = Fixture::new().await;
    let client = poem::test::TestClient::new(f.api_endpoint(&auth).await);
    let response = client
        .post(format!("/v1/sessions/{VM}/exec"))
        .header(
            "Authorization",
            format!("Bearer {}", auth.token(&auth.claims(), "ec")),
        )
        .header(
            HEADER,
            header(&bearer("made-up", "api.example", &Value::Null)),
        )
        .body_json(&json!({"argv":["echo","ok"],"stdin":"input","deadlineMs":1000}))
        .send()
        .await;
    response.assert_status(poem::http::StatusCode::BAD_REQUEST);
    response
        .assert_json(json!({"outcome":"not_executed","reason":"invalid_request","message":"egress push refused: a token names no paths"}))
        .await;
    assert!(f.captured.lock().unwrap().is_empty());
    assert_eq!(f.calls.load(Ordering::SeqCst), 0);
    f.tasks.shutdown().await;
    auth.tasks.shutdown().await;
}
