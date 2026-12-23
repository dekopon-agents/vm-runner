use super::*;
mod budget;
use http_body_util::BodyExt;
use serde_json::{Value, json};

type Mock = tower_test::mock::Handle<
    hyper::Request<kube::client::Body>,
    hyper::Response<kube::client::Body>,
>;
fn config() -> Arc<Config> {
    let mut config: Config =
        serde_yaml_ng::from_str(include_str!("../../examples/vm-runner.yaml")).unwrap();
    config.jails = Some(
        serde_json::from_value(json!({
            "namespace":"jails", "image":"runner@sha256:abc", "imageCacheHostPath":"/images",
            "controllerAudience":"vm-runner-jail", "controllerSubject":"system:serviceaccount:test:controller", "tokenFile":"/token"
        }))
        .unwrap(),
    );
    Arc::new(config)
}
async fn reply(mock: &mut Mock, method: &str, path: &str, value: Value) {
    let (request, send) = mock.next_request().await.unwrap();
    assert_eq!(request.method(), method);
    assert_eq!(request.uri().path(), path);
    let _body = request.into_body().collect().await.unwrap();
    send.send_response(
        hyper::Response::builder()
            .header("content-type", "application/json")
            .body(kube::client::Body::from(
                serde_json::to_vec(&value).unwrap(),
            ))
            .unwrap(),
    );
}
pub(crate) fn pod() -> Value {
    json!({"apiVersion":"v1", "kind":"Pod", "metadata":{
        "name":"jail-rebuilt", "creationTimestamp":"2026-09-25T00:00:00Z",
        "labels":{"vm-runner/session":"019591f2-439b-7000-8000-000000000001", "vm-runner/profile":"travel",
        "vm-runner/subject-hash":subject_hash("system:serviceaccount:dekopon:default")},
        "annotations":{"vm-runner/subject":"system:serviceaccount:dekopon:default", "vm-runner/name":"default", "vm-runner/created":"100", "vm-runner/active":"200"}
    }, "spec":{"containers":[{"name":"jail", "image":"runner@sha256:abc", "resources":{"limits":{"memory":"1152Mi"}}}]},
    "status":{"phase":"Running", "podIP":"127.0.0.1"}})
}
async fn gone(mock: &mut Mock, method: &str, path: &str) {
    let (request, send) = mock.next_request().await.unwrap();
    assert_eq!(request.method(), method);
    assert_eq!(request.uri().path(), path);
    send.send_response(hyper::Response::builder().status(404).body(kube::client::Body::from(
        json!({"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","message":"gone","code":404}).to_string().into_bytes()
    )).unwrap());
}
pub(crate) async fn setup(items: Vec<Value>) -> (Controller, Mock) {
    let (service, mut mock) = tower_test::mock::pair();
    let (controller, ()) = tokio::join!(
        Controller::new(config(), Client::new(service, "jails")),
        reply(
            &mut mock,
            "GET",
            "/api/v1/namespaces/jails/pods",
            json!({"apiVersion":"v1","kind":"PodList","metadata":{},"items":items})
        )
    );
    (settled(controller.unwrap()), mock)
}
pub(crate) fn settled(controller: Controller) -> Controller {
    Controller {
        settled_at: tokio::time::Instant::now(),
        ..controller
    }
}
fn create(profile: &str, name: Option<&str>) -> Create {
    Create {
        profile: profile.into(),
        name: name.map(str::to_owned),
    }
}
const SUBJECT_VALUE: &str = "system:serviceaccount:dekopon:default";
const POD_PATH: &str = "/api/v1/namespaces/jails/pods/jail-rebuilt";

async fn session_client(
    config: Config,
    controller: Arc<Controller>,
) -> poem::test::TestClient<impl poem::Endpoint> {
    let state = crate::State {
        auth: crate::Authenticator::new(config.auth.clone())
            .await
            .unwrap(),
        config: Arc::new(config),
        controller: Some(controller),
    };
    poem::test::TestClient::new(crate::endpoint(
        Arc::new(state),
        Arc::new(tokio::sync::Semaphore::new(1)),
        Arc::new(Mutex::new(crate::RequestRollups::new(
            crate::Origin::Controller,
        ))),
    ))
}

async fn reply_close_delete(mock: &mut Mock, status: u16, body: &Value) {
    let (request, send) = mock.next_request().await.unwrap();
    assert_eq!(request.method(), "DELETE");
    assert_eq!(request.uri().to_string(), format!("{POD_PATH}?"));
    assert!(request.headers().get("x-dekopon-vm-subject").is_none());
    let bytes = request.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["gracePeriodSeconds"],
        1
    );
    send.send_response(
        hyper::Response::builder()
            .status(status)
            .body(kube::client::Body::from(serde_json::to_vec(body).unwrap()))
            .unwrap(),
    );
}

#[tokio::test]
async fn controller_telemetry_round_trips_into_strict_jail_config() {
    use base64::Engine;
    let mut config = config();
    let telemetry: crate::config::Telemetry = serde_yaml_ng::from_str(
        "detail:\n  default: full\n  categories:\n    egress.exchange: drip\nomit:\n  headers: [Authorization, x-token*]\n  queryKeys: [apiKey, source*]",
    ).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let token_file = directory.path().join("token");
    let token = format!(
        "{}.{}.AA",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256"}"#),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            json!({
                "sub":"system:serviceaccount:test:controller",
                "iss":"https://kubernetes.default.svc", "aud":["vm-runner-jail"]
            })
            .to_string()
        )
    );
    tokio::fs::write(&token_file, token).await.unwrap();
    let mutable = Arc::get_mut(&mut config).unwrap();
    mutable.telemetry = Some(telemetry);
    mutable.jails.as_mut().unwrap().token_file = token_file;
    let (service, mut mock) = tower_test::mock::pair();
    let (controller, ()) = tokio::join!(
        Controller::new(config, Client::new(service, "jails")),
        reply(
            &mut mock,
            "GET",
            "/api/v1/namespaces/jails/pods",
            json!({"apiVersion":"v1","kind":"PodList","metadata":{},"items":[]})
        )
    );
    let controller = controller.unwrap();
    let Created::New(Json(body), _) = controller
        .create(SUBJECT_VALUE, create("travel", None))
        .unwrap()
    else {
        panic!("new session")
    };
    let (_, session) = controller.session(SUBJECT_VALUE, &body.session_id).unwrap();
    let (_, secret) = controller.manifests(&session, "jail-test").await.unwrap();
    let files = secret.data.unwrap();
    let jail: Config = serde_yaml_ng::from_slice(&files["config.json"].0).unwrap();
    let encoded = serde_json::to_value(jail.telemetry.as_ref().unwrap()).unwrap();
    assert_eq!(
        jail.telemetry
            .as_ref()
            .unwrap()
            .detail
            .level(crate::config::Category::EgressExchange),
        crate::config::Detail::Drip
    );
    assert_eq!(
        jail.telemetry
            .as_ref()
            .unwrap()
            .detail
            .level(crate::config::Category::VmExec),
        crate::config::Detail::Full
    );
    assert!(jail.telemetry.as_ref().unwrap().otlp.is_none());
    assert_eq!(
        encoded["omit"]["headers"],
        json!(["authorization", "x-token*"])
    );
    assert_eq!(encoded["omit"]["queryKeys"], json!(["apikey", "source*"]));
}
#[tokio::test]
async fn stuck_delete_ends_the_session_only_when_the_pod_is_gone() {
    use tracing::instrument::WithSubscriber;
    use tracing_subscriber::layer::SubscriberExt;
    let (controller, mut mock) = setup(vec![pod()]).await;
    let exporter = opentelemetry_sdk::logs::InMemoryLogExporter::default();
    let provider = opentelemetry_sdk::logs::SdkLoggerProvider::builder()
        .with_simple_exporter(exporter.clone())
        .build();
    let dispatch =
        tracing::Dispatch::new(tracing_subscriber::registry().with(
            opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge::new(&provider),
        ));
    let mut observed = pod();
    observed["metadata"]["uid"] = json!("pod-uid-1");
    observed["status"]["phase"] = json!("Failed");
    observed["status"]["containerStatuses"] = json!([{
        "name":"jail", "ready":false, "restartCount":0,
        "state":{"terminated":{"exitCode":42, "reason":"OOMKilled"}}
    }]);
    tokio::join!(
        controller.reap(1901).with_subscriber(dispatch.clone()),
        async {
            reply(&mut mock, "GET", POD_PATH, observed).await;
            reply(&mut mock, "DELETE", POD_PATH, pod()).await;
        }
    );
    let mut terminating = pod();
    terminating["metadata"]["deletionTimestamp"] = json!("2026-09-26T00:00:00Z");
    tokio::join!(
        controller.reap(1902).with_subscriber(dispatch.clone()),
        reply(&mut mock, "GET", POD_PATH, terminating)
    );
    assert!(
        mock.poll_request().is_pending(),
        "retry must not delete an already terminating pod"
    );
    assert!(
        exporter
            .get_emitted_logs()
            .unwrap()
            .iter()
            .all(|log| log.record.event_name() != Some("vm_runner.session.ended"))
    );
    tokio::join!(
        controller.reap(1903).with_subscriber(dispatch),
        gone(&mut mock, "GET", POD_PATH)
    );
    let logs = exporter.get_emitted_logs().unwrap();
    let ended: Vec<_> = logs
        .iter()
        .filter(|log| log.record.event_name() == Some("vm_runner.session.ended"))
        .collect();
    assert_eq!(ended.len(), 1);
    for (key, value) in [
        (
            "k8s.pod.name",
            opentelemetry::logs::AnyValue::from("jail-rebuilt"),
        ),
        (
            "k8s.pod.uid",
            opentelemetry::logs::AnyValue::from("pod-uid-1"),
        ),
        (
            "k8s.pod.phase",
            opentelemetry::logs::AnyValue::from("Failed"),
        ),
        (
            "vm_runner.jail.terminated_reason",
            opentelemetry::logs::AnyValue::from("OOMKilled"),
        ),
        (
            "vm_runner.jail.exit_code",
            opentelemetry::logs::AnyValue::Int(42),
        ),
    ] {
        assert!(
            ended[0]
                .record
                .attributes_iter()
                .any(|(k, v)| k.as_str() == key && v == &value),
            "missing {key}"
        );
    }
    provider.shutdown().unwrap();
}
#[tokio::test]
async fn failed_first_read_never_uses_post_delete_retry_status() {
    use tracing::instrument::WithSubscriber;
    use tracing_subscriber::layer::SubscriberExt;
    let (controller, mut mock) = setup(vec![pod()]).await;
    let exporter = opentelemetry_sdk::logs::InMemoryLogExporter::default();
    let provider = opentelemetry_sdk::logs::SdkLoggerProvider::builder()
        .with_simple_exporter(exporter.clone())
        .build();
    let dispatch =
        tracing::Dispatch::new(tracing_subscriber::registry().with(
            opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge::new(&provider),
        ));
    tokio::join!(
        controller.reap(1901).with_subscriber(dispatch.clone()),
        async {
            let (request, send) = mock.next_request().await.unwrap();
            assert_eq!(request.method(), "GET");
            assert_eq!(request.uri().path(), POD_PATH);
            send.send_response(hyper::Response::builder().status(503)
            .body(kube::client::Body::from(json!({"kind":"Status","apiVersion":"v1","status":"Failure","reason":"ServiceUnavailable","message":"read failed","code":503}).to_string().into_bytes())).unwrap());
            reply(&mut mock, "DELETE", POD_PATH, pod()).await;
        }
    );
    let mut terminating = pod();
    terminating["metadata"]["uid"] = json!("too-late-uid");
    terminating["metadata"]["deletionTimestamp"] = json!("2026-09-26T00:00:00Z");
    terminating["status"]["phase"] = json!("Failed");
    terminating["status"]["containerStatuses"] = json!([{
        "name":"jail", "ready":false, "restartCount":0,
        "state":{"terminated":{"exitCode":42,"reason":"OOMKilled"}}
    }]);
    tokio::join!(
        controller.reap(1902).with_subscriber(dispatch.clone()),
        reply(&mut mock, "GET", POD_PATH, terminating)
    );
    assert!(
        mock.poll_request().is_pending(),
        "retry must not delete a terminating pod"
    );
    assert!(
        exporter
            .get_emitted_logs()
            .unwrap()
            .iter()
            .all(|log| log.record.event_name() != Some("vm_runner.session.ended"))
    );
    tokio::join!(
        controller.reap(1903).with_subscriber(dispatch),
        gone(&mut mock, "GET", POD_PATH)
    );
    let ended: Vec<_> = exporter
        .get_emitted_logs()
        .unwrap()
        .into_iter()
        .filter(|log| log.record.event_name() == Some("vm_runner.session.ended"))
        .collect();
    assert_eq!(ended.len(), 1);
    assert!(
        ended[0]
            .record
            .attributes_iter()
            .any(|(key, value)| key.as_str() == "k8s.pod.name"
                && value == &opentelemetry::logs::AnyValue::from("jail-rebuilt"))
    );
    for absent in [
        "k8s.pod.uid",
        "k8s.pod.phase",
        "vm_runner.jail.terminated_reason",
        "vm_runner.jail.exit_code",
    ] {
        assert!(
            !ended[0]
                .record
                .attributes_iter()
                .any(|(key, _)| key.as_str() == absent),
            "unexpected {absent}"
        );
    }
    provider.shutdown().unwrap();
}

async fn until_boot_returns<T>(
    boot: impl std::future::Future<Output = T>,
    responder: impl std::future::Future<Output = ()>,
) -> T {
    let mut boot = std::pin::pin!(boot);
    tokio::select! {
        result = &mut boot => result,
        () = responder => boot.await,
    }
}

#[tokio::test]
async fn a_rejected_pod_create_ends_the_session_as_a_boot_failure_and_frees_its_name() {
    let (controller, mut mock, _files) = cold_setup().await;
    let Created::New(Json(body), _) = controller
        .create(SUBJECT_VALUE, create("travel", None))
        .unwrap()
    else {
        panic!("new session")
    };
    let (key, session) = controller.session(SUBJECT_VALUE, &body.session_id).unwrap();
    let pod_path = format!(
        "/api/v1/namespaces/jails/pods/vm-runner-{}",
        body.session_id
    );
    let result = until_boot_returns(controller.boot(&key, &session), async {
        let (request, send) = mock.next_request().await.unwrap();
        assert_eq!(request.method(), "POST");
        assert_eq!(request.uri().path(), "/api/v1/namespaces/jails/pods");
        send.send_response(hyper::Response::builder().status(403)
            .body(kube::client::Body::from(json!({"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","message":"create refused","code":403}).to_string().into_bytes())).unwrap());
        gone(&mut mock, "GET", &pod_path).await;
        gone(&mut mock, "DELETE", &pod_path).await;
    })
    .await;
    assert!(matches!(result, Err(super::proxy::Error::Boot(_))));
    assert!(controller.sessions.lock().unwrap().is_empty());
    let Created::New(Json(again), _) = controller
        .create(SUBJECT_VALUE, create("travel", None))
        .unwrap()
    else {
        panic!("new session")
    };
    assert_ne!(again.session_id, body.session_id);
}

fn status_response(status: u16, body: &Value) -> hyper::Response<kube::client::Body> {
    hyper::Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(kube::client::Body::from(body.to_string().into_bytes()))
        .unwrap()
}

#[tokio::test]
async fn an_unconfirmed_pod_create_holds_its_entry_and_quota_until_a_late_create_cannot_commit_and_deletes_the_late_pod()
 {
    const LIMITED: &str = "system:serviceaccount:dekopon:limited";
    let status = |code: u16, reason: &str| {
        Some((
            code,
            json!({"kind":"Status","apiVersion":"v1","status":"Failure","reason":reason,"message":"unconfirmed","code":code}),
        ))
    };
    for answer in [
        None,
        status(504, "Timeout"),
        status(429, "TooManyRequests"),
        status(409, "AlreadyExists"),
        Some((502, json!({"message":"upstream request timeout"}))),
    ] {
        let (mut controller, mut mock, _files) = cold_setup().await;
        Arc::get_mut(&mut controller.config)
            .unwrap()
            .budget
            .per_caller
            .running = std::num::NonZeroU32::MIN;
        let Created::New(Json(body), _) =
            controller.create(LIMITED, create("travel", None)).unwrap()
        else {
            panic!("new session")
        };
        let (key, session) = controller.session(LIMITED, &body.session_id).unwrap();
        let pod_path = format!(
            "/api/v1/namespaces/jails/pods/vm-runner-{}",
            body.session_id
        );
        tokio::time::pause();
        let before = tokio::time::Instant::now();
        let result = until_boot_returns(controller.boot(&key, &session), async {
            let (request, send) = mock.next_request().await.unwrap();
            assert_eq!(request.method(), "POST");
            assert_eq!(request.uri().path(), "/api/v1/namespaces/jails/pods");
            match &answer {
                None => send.send_error(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "read timeout",
                )),
                Some((code, body)) => send.send_response(status_response(*code, body)),
            }
            gone(&mut mock, "GET", &pod_path).await;
            gone(&mut mock, "DELETE", &pod_path).await;
        })
        .await;
        assert!(
            matches!(result, Err(super::proxy::Error::Boot("pod create failed"))),
            "{answer:?}"
        );
        let held_until = {
            let sessions = controller.sessions.lock().unwrap();
            let held = &sessions[&key];
            assert!(matches!(held.retiring, Some(EndReason::BootFailure)));
            assert!(!held.line.is_starting());
            held.held_until.unwrap()
        };
        assert!(
            held_until.duration_since(before) > Duration::from_secs(60),
            "{answer:?}"
        );
        assert!(matches!(
            controller.create(LIMITED, create("travel", None)).unwrap(),
            Created::Refused(Json(NotExecuted {
                reason: Failure::Quota,
                sessions_in_use: Some(1),
                ..
            }))
        ));
        tokio::join!(
            controller.reap(now() + 3600),
            gone(&mut mock, "GET", &pod_path)
        );
        assert!(
            controller.sessions.lock().unwrap().contains_key(&key),
            "a wall-clock jump must not end the hold"
        );
        let mut late = pod();
        late["metadata"]["name"] = json!(format!("vm-runner-{}", body.session_id));
        let deleted = std::cell::Cell::new(false);
        until_boot_returns(controller.reap(now()), async {
            reply(&mut mock, "GET", &pod_path, late.clone()).await;
            reply(&mut mock, "DELETE", &pod_path, late.clone()).await;
            deleted.set(true);
        })
        .await;
        assert!(deleted.get(), "the late pod must be deleted");
        assert!(controller.sessions.lock().unwrap().contains_key(&key));
        tokio::time::advance(held_until - tokio::time::Instant::now() - Duration::from_secs(1))
            .await;
        tokio::join!(controller.reap(now()), async {
            let (request, send) = mock.next_request().await.unwrap();
            assert_eq!(request.method(), "GET");
            assert_eq!(request.uri().path(), pod_path);
            tokio::time::advance(Duration::from_secs(2)).await;
            send.send_response(status_response(404, &json!({"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","message":"gone","code":404})));
        });
        assert!(
            controller.sessions.lock().unwrap().contains_key(&key),
            "a 404 requested before the deadline must not end the hold"
        );
        tokio::join!(controller.reap(now()), gone(&mut mock, "GET", &pod_path));
        assert!(controller.sessions.lock().unwrap().is_empty());
        assert!(mock.poll_request().is_pending());
        let Created::New(Json(again), _) =
            controller.create(LIMITED, create("travel", None)).unwrap()
        else {
            panic!("new session")
        };
        assert_ne!(again.session_id, body.session_id);
        tokio::time::resume();
    }
}

#[tokio::test]
async fn a_pod_create_answered_with_a_gateway_timeout_is_not_resent_and_holds_the_entry() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let requests = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = Arc::clone(&requests);
    let server = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut chunk = [0; 4096];
            let header_end = loop {
                let read = stream.read(&mut chunk).await.unwrap();
                assert_ne!(read, 0, "client closed mid-request");
                request.extend_from_slice(&chunk[..read]);
                if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                    break end + 4;
                }
            };
            let head = String::from_utf8_lossy(&request[..header_end]).to_ascii_lowercase();
            let length: usize = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .map_or(0, |value| value.trim().parse().unwrap());
            while request.len() < header_end + length {
                let read = stream.read(&mut chunk).await.unwrap();
                assert_ne!(read, 0, "client closed mid-body");
                request.extend_from_slice(&chunk[..read]);
            }
            let line = head.split(['?', ' ']).take(2).collect::<Vec<_>>().join(" ");
            let (status, reason) = {
                let mut seen = seen.lock().unwrap();
                seen.push(line.clone());
                let posts = seen.iter().filter(|r| r.starts_with("post ")).count();
                match line.as_str() {
                    "get /api/v1/namespaces/jails/pods" => (200, "OK"),
                    "post /api/v1/namespaces/jails/pods" if posts == 1 => (504, "Timeout"),
                    "post /api/v1/namespaces/jails/pods" => (403, "Forbidden"),
                    _ => (404, "NotFound"),
                }
            };
            let body = if status == 200 {
                json!({"apiVersion":"v1","kind":"PodList","metadata":{},"items":[]})
            } else {
                json!({"kind":"Status","apiVersion":"v1","status":"Failure","reason":reason,"message":line,"code":status})
            }
            .to_string();
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
        }
    });
    let (config, _files) = cold_config().await;
    let controller = Controller::new(config, kube::Config::new(url.parse().unwrap()))
        .await
        .unwrap();
    let Created::New(Json(body), _) = controller
        .create(SUBJECT_VALUE, create("travel", None))
        .unwrap()
    else {
        panic!("new session")
    };
    let (key, session) = controller.session(SUBJECT_VALUE, &body.session_id).unwrap();
    let result = controller.boot(&key, &session).await;
    server.abort();
    assert!(matches!(
        result,
        Err(super::proxy::Error::Boot("pod create failed"))
    ));
    let pod_path = format!(
        "/api/v1/namespaces/jails/pods/vm-runner-{}",
        body.session_id
    );
    assert_eq!(
        *requests.lock().unwrap(),
        [
            "get /api/v1/namespaces/jails/pods".to_owned(),
            "post /api/v1/namespaces/jails/pods".to_owned(),
            format!("get {pod_path}"),
            format!("delete {pod_path}"),
        ]
    );
    let sessions = controller.sessions.lock().unwrap();
    assert!(sessions[&key].held_until.is_some());
    assert!(matches!(
        sessions[&key].retiring,
        Some(EndReason::BootFailure)
    ));
}

#[tokio::test]
async fn a_recorded_pod_kubernetes_no_longer_has_ends_the_session_as_a_boot_failure() {
    let (controller, mut mock) = setup(vec![pod()]).await;
    let session = controller.sessions.lock().unwrap()["jail-rebuilt"].clone();
    let result = until_boot_returns(controller.boot("jail-rebuilt", &session), async {
        gone(&mut mock, "GET", POD_PATH).await;
        gone(&mut mock, "GET", POD_PATH).await;
        gone(&mut mock, "DELETE", POD_PATH).await;
    })
    .await;
    assert!(matches!(
        result,
        Err(super::proxy::Error::Boot("pod missing"))
    ));
    assert!(controller.sessions.lock().unwrap().is_empty());
}

async fn fail(mock: &mut Mock, method: &str, path: &str) {
    let (request, send) = mock.next_request().await.unwrap();
    assert_eq!(request.method(), method);
    assert_eq!(request.uri().path(), path);
    send.send_response(hyper::Response::builder().status(500).body(kube::client::Body::from(
        json!({"kind":"Status","apiVersion":"v1","status":"Failure","reason":"InternalError","message":"failure","code":500}).to_string().into_bytes()
    )).unwrap());
}

#[tokio::test]
async fn a_failed_cleanup_delete_keeps_the_boot_failure_and_leaves_the_reservation_to_the_reaper() {
    let (controller, mut mock, _files) = cold_setup().await;
    let Created::New(Json(body), _) = controller
        .create(SUBJECT_VALUE, create("travel", None))
        .unwrap()
    else {
        panic!("new session")
    };
    let (key, session) = controller.session(SUBJECT_VALUE, &body.session_id).unwrap();
    let pod_path = format!(
        "/api/v1/namespaces/jails/pods/vm-runner-{}",
        body.session_id
    );
    let result = until_boot_returns(controller.boot(&key, &session), async {
        let (request, send) = mock.next_request().await.unwrap();
        assert_eq!(request.method(), "POST");
        send.send_response(status_response(403, &json!({"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","message":"create refused","code":403})));
        gone(&mut mock, "GET", &pod_path).await;
        fail(&mut mock, "DELETE", &pod_path).await;
    })
    .await;
    assert!(matches!(result, Err(super::proxy::Error::Boot(_))));
    assert!(controller.sessions.lock().unwrap()[&key].is_retiring());
}

#[tokio::test]
async fn a_recorded_pod_that_disappears_while_booting_ends_the_session_as_a_boot_failure() {
    let (controller, mut mock) = setup(vec![pod()]).await;
    let session = controller.sessions.lock().unwrap()["jail-rebuilt"].clone();
    let mut starting = pod();
    starting["metadata"]["creationTimestamp"] = json!(
        k8s_openapi::jiff::Timestamp::from_second(i64::try_from(now()).unwrap())
            .unwrap()
            .to_string()
    );
    let result = until_boot_returns(controller.boot("jail-rebuilt", &session), async {
        reply(&mut mock, "GET", POD_PATH, starting).await;
        gone(&mut mock, "GET", POD_PATH).await;
        gone(&mut mock, "GET", POD_PATH).await;
        gone(&mut mock, "DELETE", POD_PATH).await;
    })
    .await;
    assert!(matches!(
        result,
        Err(super::proxy::Error::Boot("pod missing"))
    ));
    assert!(controller.sessions.lock().unwrap().is_empty());
}

async fn cold_config() -> (Arc<Config>, tempfile::TempDir) {
    use base64::Engine;
    let directory = tempfile::tempdir().unwrap();
    let token_file = directory.path().join("token");
    let token = format!("{}.{}.AA",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256"}"#),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json!({
            "sub":"system:serviceaccount:test:controller", "iss":"https://kubernetes.default.svc",
            "aud":["vm-runner-jail"]
        }).to_string()));
    tokio::fs::write(&token_file, token).await.unwrap();
    let mut config = config();
    Arc::get_mut(&mut config)
        .unwrap()
        .jails
        .as_mut()
        .unwrap()
        .token_file = token_file;
    (config, directory)
}
async fn cold_setup() -> (Controller, Mock, tempfile::TempDir) {
    let (config, directory) = cold_config().await;
    let (service, mut mock) = tower_test::mock::pair();
    let (controller, ()) = tokio::join!(
        Controller::new(config, Client::new(service, "jails")),
        reply(
            &mut mock,
            "GET",
            "/api/v1/namespaces/jails/pods",
            json!({"apiVersion":"v1","kind":"PodList","metadata":{},"items":[]})
        )
    );
    (controller.unwrap(), mock, directory)
}

#[tokio::test]
async fn cold_boot_records_created_uid_even_if_secret_fails_and_on_success() {
    use opentelemetry::trace::TracerProvider;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tracing::instrument::WithSubscriber;
    use tracing_subscriber::layer::SubscriberExt;
    for secret_fails in [true, false] {
        let (mut controller, mut mock, _files) = cold_setup().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        controller.jail_port = listener.local_addr().unwrap().port();
        let Created::New(Json(body), _) = controller
            .create(SUBJECT_VALUE, create("travel", None))
            .unwrap()
        else {
            panic!("new session")
        };
        let (key, session) = controller.session(SUBJECT_VALUE, &body.session_id).unwrap();
        let exporter = opentelemetry_sdk::trace::InMemorySpanExporter::default();
        let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
            .with_simple_exporter(exporter.clone())
            .build();
        let dispatch = tracing::Dispatch::new(
            tracing_subscriber::registry()
                .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("cold-test"))),
        );
        let name = format!("vm-runner-{}", body.session_id);
        let path = "/api/v1/namespaces/jails/pods";
        let result = until_boot_returns(
            controller.boot(&key, &session).with_subscriber(dispatch),
            async {
                tokio::join!(
            async {
                let (request, send) = mock.next_request().await.unwrap();
                assert_eq!(request.method(), "POST");
                assert_eq!(request.uri().path(), path);
                let mut pod: Value = serde_json::from_slice(
                    &request.into_body().collect().await.unwrap().to_bytes(),
                )
                .unwrap();
                assert_eq!(pod["metadata"]["name"], name);
                pod["metadata"]["uid"] = json!("cold-uid");
                pod["metadata"]["resourceVersion"] = json!("10");
                pod["status"] = json!({"phase":"Running","podIP":"127.0.0.1",
                    "conditions":[{"type":"Ready","status":"True"}]});
                send.send_response(hyper::Response::new(kube::client::Body::from(
                    pod.to_string().into_bytes(),
                )));
                let (request, send) = mock.next_request().await.unwrap();
                assert_eq!(request.method(), "POST");
                assert_eq!(request.uri().path(), "/api/v1/namespaces/jails/secrets");
                let secret: Value = serde_json::from_slice(
                    &request.into_body().collect().await.unwrap().to_bytes(),
                )
                .unwrap();
                assert_eq!(secret["metadata"]["ownerReferences"][0]["uid"], "cold-uid");
                if secret_fails {
                    send.send_response(hyper::Response::builder().status(500)
                        .body(kube::client::Body::from(json!({"kind":"Status","apiVersion":"v1","status":"Failure","reason":"InternalError","message":"secret failure","code":500}).to_string().into_bytes())).unwrap());
                    let pod_path = format!("{path}/{name}");
                    reply(&mut mock, "GET", &pod_path, pod.clone()).await;
                    reply(&mut mock, "DELETE", &pod_path, pod).await;
                } else {
                    send.send_response(hyper::Response::new(kube::client::Body::from(
                        secret.to_string().into_bytes(),
                    )));
                }
            },
            async {
                if !secret_fails {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let mut bytes = [0; 1024];
                    let count = stream.read(&mut bytes).await.unwrap();
                    assert!(
                        std::str::from_utf8(&bytes[..count])
                            .unwrap()
                            .starts_with("GET /healthz ")
                    );
                    stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await
                        .unwrap();
                }
            }
                );
            },
        )
        .await;
        if secret_fails {
            assert!(matches!(result, Err(super::proxy::Error::Boot(_))));
            assert!(controller.sessions.lock().unwrap()[&key].is_retiring());
        } else {
            assert!(result.is_ok());
        }
        let spans = exporter.get_finished_spans().unwrap();
        let boot = spans
            .iter()
            .find(|span| span.name == "vm_runner.boot")
            .unwrap();
        for (key, value) in [("vm_runner.boot.kind", "cold"), ("k8s.pod.uid", "cold-uid")] {
            assert!(
                boot.attributes
                    .iter()
                    .any(|kv| kv.key.as_str() == key && kv.value.as_str() == value),
                "missing {key} when secret_fails={secret_fails}"
            );
        }
        provider.shutdown().unwrap();
    }
}

#[tokio::test]
async fn warm_boot_failure_carries_cause_and_pod_status_to_once_only_end() {
    use opentelemetry::trace::TracerProvider;
    use tracing::instrument::WithSubscriber;
    use tracing_subscriber::layer::SubscriberExt;
    let (controller, mut mock) = setup(vec![pod()]).await;
    let logs = opentelemetry_sdk::logs::InMemoryLogExporter::default();
    let log_provider = opentelemetry_sdk::logs::SdkLoggerProvider::builder()
        .with_simple_exporter(logs.clone())
        .build();
    let spans = opentelemetry_sdk::trace::InMemorySpanExporter::default();
    let span_provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
        .with_simple_exporter(spans.clone())
        .build();
    let dispatch = tracing::Dispatch::new(
        tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(span_provider.tracer("boot-test")))
            .with(
                opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge::new(
                    &log_provider,
                ),
            ),
    );
    let session = controller.sessions.lock().unwrap()["jail-rebuilt"].clone();
    let mut failed = pod();
    failed["metadata"]["uid"] = json!("failed-uid");
    failed["status"]["phase"] = json!("Failed");
    failed["status"]["initContainerStatuses"] = json!([{
        "name":"fetch", "image":"guest", "imageID":"guest", "ready":false, "restartCount":0,
        "state":{"terminated":{"exitCode":7, "reason":"Error"}}
    }]);
    failed["status"]["containerStatuses"] = json!([{
        "name":"jail", "ready":false, "restartCount":0,
        "state":{"terminated":{"exitCode":42, "reason":"OOMKilled"}}
    }]);
    let result = tokio::join!(
        controller
            .boot("jail-rebuilt", &session)
            .with_subscriber(dispatch.clone()),
        async {
            reply(&mut mock, "GET", POD_PATH, failed.clone()).await;
            reply(&mut mock, "GET", POD_PATH, failed).await;
            gone(&mut mock, "DELETE", POD_PATH).await;
        }
    )
    .0;
    assert!(matches!(
        result,
        Err(super::proxy::Error::Boot("fetch failed"))
    ));
    controller.reap(1901).with_subscriber(dispatch).await;
    let ended: Vec<_> = logs
        .get_emitted_logs()
        .unwrap()
        .into_iter()
        .filter(|log| log.record.event_name() == Some("vm_runner.session.ended"))
        .collect();
    assert_eq!(ended.len(), 1);
    for (key, value) in [
        ("error", opentelemetry::logs::AnyValue::from("fetch failed")),
        (
            "k8s.pod.uid",
            opentelemetry::logs::AnyValue::from("failed-uid"),
        ),
        (
            "k8s.pod.phase",
            opentelemetry::logs::AnyValue::from("Failed"),
        ),
        (
            "vm_runner.jail.exit_code",
            opentelemetry::logs::AnyValue::Int(42),
        ),
    ] {
        assert!(
            ended[0]
                .record
                .attributes_iter()
                .any(|(k, v)| k.as_str() == key && v == &value),
            "missing {key}"
        );
    }
    let boot = spans.get_finished_spans().unwrap();
    let boot = boot
        .iter()
        .find(|span| span.name == "vm_runner.boot")
        .unwrap();
    for (key, value) in [
        ("vm_runner.boot.kind", "warm"),
        ("k8s.pod.uid", "failed-uid"),
    ] {
        assert!(
            boot.attributes
                .iter()
                .any(|kv| kv.key.as_str() == key && kv.value.as_str() == value),
            "missing {key}"
        );
    }
    log_provider.shutdown().unwrap();
    span_provider.shutdown().unwrap();
}

#[tokio::test]
async fn session_lifecycle_and_health_are_typed_logs_with_detail() {
    use tracing::instrument::WithSubscriber;
    use tracing_subscriber::layer::SubscriberExt;
    let (controller, _mock) = setup(vec![]).await;
    let exporter = opentelemetry_sdk::logs::InMemoryLogExporter::default();
    let provider = opentelemetry_sdk::logs::SdkLoggerProvider::builder()
        .with_simple_exporter(exporter.clone())
        .build();
    let dispatch =
        tracing::Dispatch::new(tracing_subscriber::registry().with(
            opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge::new(&provider),
        ));
    let id = tracing::dispatcher::with_default(&dispatch, || {
        let Created::New(Json(session), _) = controller
            .create(SUBJECT_VALUE, create("travel", None))
            .unwrap()
        else {
            panic!("new session")
        };
        controller.health();
        session.session_id
    });
    let created = controller.sessions.lock().unwrap()[&id].created;
    controller
        .reap(created + 1801)
        .with_subscriber(dispatch)
        .await;
    let logs = exporter.get_emitted_logs().unwrap();
    provider.shutdown().unwrap();
    assert!(!logs.is_empty(), "no logs emitted");
    for event in [
        "vm_runner.session.started",
        "vm_runner.session.ended",
        "telemetry.health",
    ] {
        assert_eq!(
            logs.iter()
                .filter(|log| log.record.event_name() == Some(event))
                .count(),
            1,
            "{event}"
        );
    }
    assert!(logs.iter().all(|log| {
        log.record.attributes_iter().any(|(key, value)| {
            key.as_str() == "telemetry.detail"
                && value == &opentelemetry::logs::AnyValue::from("full")
        })
    }));
    let ended = logs
        .iter()
        .find(|log| log.record.event_name() == Some("vm_runner.session.ended"))
        .unwrap();
    assert!(
        ended
            .record
            .attributes_iter()
            .any(
                |(key, value)| key.as_str() == "vm_runner.session.end_reason"
                    && value == &opentelemetry::logs::AnyValue::from("max_seconds")
            )
    );
    let health = logs
        .iter()
        .find(|log| log.record.event_name() == Some("telemetry.health"))
        .unwrap();
    assert!(
        health
            .record
            .attributes_iter()
            .any(|(key, value)| key.as_str() == "rollup.interval_ms"
                && value == &opentelemetry::logs::AnyValue::Int(60_000))
    );
    assert!(
        health
            .record
            .attributes_iter()
            .any(
                |(key, value)| key.as_str() == "vm_runner.session.live.count"
                    && value == &opentelemetry::logs::AnyValue::Int(1)
            )
    );
}

#[tokio::test]
async fn named_sessions_are_lazy_subject_scoped_and_profile_consistent() {
    let (controller, _mock) = setup(vec![]).await;
    let Created::New(Json(first), _) = controller
        .create(SUBJECT_VALUE, create("travel", None))
        .unwrap()
    else {
        panic!("new session")
    };
    assert_eq!(first.name, "default");
    assert_eq!(
        uuid::Uuid::parse_str(&first.session_id)
            .unwrap()
            .get_version_num(),
        7
    );
    let Created::Existing(Json(same), _) = controller
        .create(SUBJECT_VALUE, create("travel", Some("default")))
        .unwrap()
    else {
        panic!("existing session")
    };
    assert_eq!(same.session_id, first.session_id);
    controller
        .sessions
        .lock()
        .unwrap()
        .get_mut(&first.session_id)
        .unwrap()
        .active = 1;
    assert!(matches!(
        controller
            .create(SUBJECT_VALUE, create("travel", None))
            .unwrap(),
        Created::Existing(..)
    ));
    assert!(controller.sessions.lock().unwrap()[&first.session_id].active > 1);
    assert!(matches!(
        controller
            .create(SUBJECT_VALUE, create("other", None))
            .unwrap(),
        Created::Conflict(_)
    ));
    assert!(matches!(
        controller
            .create(
                "system:serviceaccount:other:default",
                create("travel", None)
            )
            .unwrap(),
        Created::New(..)
    ));
    assert!(
        controller
            .sessions
            .lock()
            .unwrap()
            .values()
            .all(|s| s.pod.is_none())
    );
    for name in ["", "UPPER", "-prefix", "has space"] {
        assert!(matches!(
            controller
                .create(SUBJECT_VALUE, create("travel", Some(name)))
                .unwrap(),
            Created::Refused(Json(NotExecuted {
                reason: Failure::BadName,
                ..
            }))
        ));
    }
}
#[tokio::test]
async fn quota_and_bad_profile_refusals_preserve_the_registry() {
    let (controller, _mock) = setup(vec![]).await;
    let subject = "system:serviceaccount:other:default";
    assert!(matches!(
        controller.create(subject, create("missing", None)).unwrap(),
        Created::Refused(Json(NotExecuted {
            reason: Failure::BadProfile,
            ..
        }))
    ));
    assert!(matches!(
        controller.create(subject, create("travel", None)).unwrap(),
        Created::New(..)
    ));
    assert!(matches!(
        controller
            .create(subject, create("travel", Some("second")))
            .unwrap(),
        Created::New(..)
    ));
    assert!(matches!(
        controller
            .create(subject, create("travel", Some("third")))
            .unwrap(),
        Created::Refused(Json(NotExecuted {
            reason: Failure::Quota,
            ..
        }))
    ));
    assert_eq!(controller.sessions.lock().unwrap().len(), 2);
}
async fn without_times(listed: poem::test::TestResponse) -> Value {
    listed.assert_status_is_ok();
    let mut listed: Value = listed.0.into_body().into_json().await.unwrap();
    for vm in listed.as_array_mut().unwrap() {
        for key in ["ageSeconds", "idleSeconds", "endsInSeconds"] {
            assert!(vm.as_object_mut().unwrap().remove(key).unwrap().is_u64());
        }
    }
    listed
}
#[tokio::test]
async fn only_the_verified_subject_can_list_or_close_its_sessions_and_quota_waits_for_pod_absence()
{
    use crate::tests::Fixture;
    use poem::http::StatusCode;

    let mut fixture = Fixture::new().await;
    let subject = "system:serviceaccount:other:default";
    fixture.config.auth.subjects.push(subject.into());
    let mut other_claims = fixture.claims();
    other_claims["sub"] = json!(subject);
    let caller = format!("Bearer {}", fixture.token(&fixture.claims(), "ec"));
    let other = format!("Bearer {}", fixture.token(&other_claims, "ec"));
    let existing = pod();
    let id = existing["metadata"]["labels"]["vm-runner/session"]
        .as_str()
        .unwrap();
    let path = format!("/v1/sessions/{id}");
    let (mut controller, mut mock) = setup(vec![existing.clone()]).await;
    Arc::get_mut(&mut controller.config).unwrap().budget.memory =
        std::num::NonZeroU64::new(1152 * 9).unwrap();
    let client = session_client(fixture.config, Arc::new(controller)).await;
    let reserve = |authorization: &str, name: &str| {
        client
            .post("/v1/sessions")
            .header("Authorization", authorization)
            .body_json(&json!({"profile":"travel","name":name}))
    };
    let owned = reserve(&caller, "second").send().await;
    owned.assert_status(StatusCode::CREATED);
    let owned_id = owned
        .0
        .headers()
        .get(SESSION_HEADER)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    reserve(&other, "foreign")
        .send()
        .await
        .assert_status(StatusCode::CREATED);

    let listed = client
        .get("/v1/sessions")
        .header("Authorization", &caller)
        .header("x-dekopon-vm-subject", subject)
        .send()
        .await;
    assert_eq!(
        without_times(listed).await,
        json!([
            {"sessionId":id,"name":"default","profile":"travel","state":"pending","memoryMiB":1152},
            {"sessionId":owned_id,"name":"second","profile":"travel","state":"pending","memoryMiB":1152}
        ])
    );

    for candidate in [path.as_str(), "/v1/sessions/missing"] {
        let response = client
            .delete(candidate)
            .header("Authorization", &other)
            .header("x-dekopon-vm-subject", SUBJECT_VALUE)
            .send()
            .await;
        response.assert_status(StatusCode::NOT_FOUND);
        response
            .assert_json(json!({"error":"unknown_session"}))
            .await;
    }

    let close = client.delete(&path).header("Authorization", &caller).send();
    tokio::pin!(close);
    let kubernetes = async {
        reply(&mut mock, "GET", POD_PATH, existing.clone()).await;
        reply_close_delete(&mut mock, 200, &existing).await;
        let mut terminating = existing.clone();
        terminating["metadata"]["deletionTimestamp"] = json!("2026-09-25T00:00:01Z");
        reply(&mut mock, "GET", POD_PATH, terminating).await;

        let quota = reserve(&caller, "next").send().await;
        quota.assert_status(StatusCode::BAD_REQUEST);
        let mut quota: Value = quota.0.into_body().into_json().await.unwrap();
        let message = quota.as_object_mut().unwrap().remove("message").unwrap();
        assert!(message.as_str().unwrap().contains("default, closing"));
        assert_eq!(
            quota,
            json!({"outcome":"not_executed","reason":"quota","sessionsInUse":2,"maxSessions":2})
        );
        let listed = client
            .get("/v1/sessions")
            .header("Authorization", &caller)
            .send()
            .await;
        assert_eq!(
            without_times(listed).await,
            json!([
                {"sessionId":id,"name":"default","profile":"travel","state":"down","reason":"closed","memoryMiB":1152},
                {"sessionId":owned_id,"name":"second","profile":"travel","state":"pending","memoryMiB":1152}
            ])
        );

        gone(&mut mock, "GET", POD_PATH).await;
    };
    tokio::select! {
        biased;
        response = &mut close => panic!("DELETE answered before the pod's 404: {:?}", response.0.status()),
        () = kubernetes => {}
    }
    close.await.assert_status(StatusCode::NO_CONTENT);
    reserve(&caller, "next")
        .send()
        .await
        .assert_status(StatusCode::CREATED);

    client
        .delete(format!("/v1/sessions/{owned_id}"))
        .header("Authorization", &caller)
        .send()
        .await
        .assert_status(StatusCode::NO_CONTENT);
    assert!(
        mock.poll_request().is_pending(),
        "unexpected Kubernetes request"
    );
    fixture.tasks.shutdown().await;
}

#[tokio::test]
async fn close_returns_502_with_session_delete_failed_when_kubernetes_rejects_the_delete() {
    use crate::tests::Fixture;
    use poem::http::StatusCode;

    let mut fixture = Fixture::new().await;
    let token = fixture.token(&fixture.claims(), "ec");
    let existing = pod();
    let id = existing["metadata"]["labels"]["vm-runner/session"]
        .as_str()
        .unwrap();
    let (controller, mut mock) = setup(vec![existing.clone()]).await;
    let client = session_client(fixture.config, Arc::new(controller)).await;
    let (response, ()) = tokio::join!(
        client
            .delete(format!("/v1/sessions/{id}"))
            .header("Authorization", format!("Bearer {token}"))
            .send(),
        async {
            reply(&mut mock, "GET", POD_PATH, existing.clone()).await;
            reply_close_delete(
                &mut mock,
                503,
                &json!({
                    "kind":"Status", "apiVersion":"v1", "status":"Failure",
                    "reason":"ServiceUnavailable", "message":"delete unavailable", "code":503
                }),
            )
            .await;
        }
    );
    response.assert_status(StatusCode::BAD_GATEWAY);
    response
        .assert_json(json!({"error":"session_delete_failed"}))
        .await;
    assert!(mock.poll_request().is_pending());
    fixture.tasks.shutdown().await;
}

#[tokio::test]
async fn close_returns_504_with_session_delete_timeout_and_reserves_the_session_for_the_reaper() {
    use crate::tests::Fixture;
    use poem::http::StatusCode;

    let mut fixture = Fixture::new().await;
    let token = fixture.token(&fixture.claims(), "ec");
    let existing = pod();
    let id = existing["metadata"]["labels"]["vm-runner/session"]
        .as_str()
        .unwrap();
    let (controller, mut mock) = setup(vec![existing.clone()]).await;
    let controller = Arc::new(controller);
    let client = session_client(fixture.config, Arc::clone(&controller)).await;
    let close = client
        .delete(format!("/v1/sessions/{id}"))
        .header("Authorization", format!("Bearer {token}"))
        .send();
    tokio::pin!(close);
    let requests = async {
        reply(&mut mock, "GET", POD_PATH, existing.clone()).await;
        reply_close_delete(&mut mock, 200, &existing).await;
        mock.next_request().await.unwrap()
    };
    let (poll, response) = tokio::select! {
        _ = &mut close => panic!("close finished before polling Kubernetes"),
        exchange = requests => exchange,
    };
    assert_eq!(poll.method(), "GET");
    assert_eq!(poll.uri().to_string(), POD_PATH);
    tokio::time::pause();
    tokio::time::advance(CLOSE_TIMEOUT).await;
    tokio::time::resume();
    let refusal = tokio::time::timeout(Duration::from_secs(2), close)
        .await
        .unwrap();
    refusal.assert_status(StatusCode::GATEWAY_TIMEOUT);
    refusal
        .assert_json(json!({"error":"session_delete_timeout"}))
        .await;
    drop(response);
    assert_eq!(controller.sessions.lock().unwrap().len(), 1);
    tokio::join!(controller.reap(now()), gone(&mut mock, "GET", POD_PATH));
    assert!(controller.sessions.lock().unwrap().is_empty());
    fixture.tasks.shutdown().await;
}

#[tokio::test]
async fn close_requests_one_second_grace_for_an_already_terminating_pod() {
    let mut terminating = pod();
    terminating["metadata"]["deletionTimestamp"] = json!("2026-09-25T00:01:00Z");
    terminating["metadata"]["deletionGracePeriodSeconds"] = json!(60);
    let id = terminating["metadata"]["labels"]["vm-runner/session"]
        .as_str()
        .unwrap();
    let (controller, mut mock) = setup(vec![terminating.clone()]).await;
    let (result, ()) = tokio::join!(controller.close(SUBJECT_VALUE, id), async {
        reply(&mut mock, "GET", POD_PATH, terminating.clone()).await;
        reply_close_delete(&mut mock, 200, &terminating).await;
        gone(&mut mock, "GET", POD_PATH).await;
    });
    assert!(result.is_ok());
    assert!(controller.sessions.lock().unwrap().is_empty());
    assert!(mock.poll_request().is_pending());
}

#[tokio::test]
async fn rebuild_recovers_named_sessions_and_reaper_deletes_expired_pods() {
    let (controller, mut mock) = setup(vec![pod()]).await;
    let body = controller.sessions.lock().unwrap()["jail-rebuilt"]
        .body
        .clone();
    assert_eq!(body.session_id, "019591f2-439b-7000-8000-000000000001");
    controller.reap(499).await;
    assert_eq!(controller.sessions.lock().unwrap().len(), 1);
    tokio::join!(controller.reap(500), async {
        reply(&mut mock, "GET", POD_PATH, pod()).await;
        reply(&mut mock, "DELETE", POD_PATH, pod()).await;
    });
    assert!(
        controller
            .sessions
            .lock()
            .unwrap()
            .values()
            .all(|s| s.is_retiring())
    );
    tokio::join!(controller.reap(501), gone(&mut mock, "GET", POD_PATH));
    assert!(controller.sessions.lock().unwrap().is_empty());
}
#[tokio::test]
async fn rebuild_deletes_terminal_pods_instead_of_leaking_them() {
    let (service, mut mock) = tower_test::mock::pair();
    let mut terminal = pod();
    terminal["status"]["phase"] = json!("Failed");
    let (controller, ()) = tokio::join!(
        Controller::new(config(), Client::new(service, "jails")),
        async {
            reply(
                &mut mock,
                "GET",
                "/api/v1/namespaces/jails/pods",
                json!({"apiVersion":"v1","kind":"PodList","metadata":{},"items":[terminal]}),
            )
            .await;
            reply(&mut mock, "DELETE", POD_PATH, pod()).await;
        }
    );
    let controller = controller.unwrap();
    assert_eq!(controller.sessions.lock().unwrap().len(), 1);
    assert!(
        controller
            .sessions
            .lock()
            .unwrap()
            .values()
            .all(|s| s.is_retiring())
    );
}
#[tokio::test]
async fn rebuilt_already_deleting_pod_keeps_listed_status_until_once_only_end() {
    use tracing::instrument::WithSubscriber;
    use tracing_subscriber::layer::SubscriberExt;
    let mut deleting = pod();
    deleting["metadata"]["deletionTimestamp"] = json!("2026-09-26T00:00:00Z");
    deleting["metadata"]["uid"] = json!("listed-uid");
    deleting["status"]["phase"] = json!("Failed");
    let (controller, mut mock) = setup(vec![deleting.clone()]).await;
    let exporter = opentelemetry_sdk::logs::InMemoryLogExporter::default();
    let provider = opentelemetry_sdk::logs::SdkLoggerProvider::builder()
        .with_simple_exporter(exporter.clone())
        .build();
    let dispatch =
        tracing::Dispatch::new(tracing_subscriber::registry().with(
            opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge::new(&provider),
        ));
    let mut later = deleting;
    later["metadata"]["uid"] = json!("wrong-later-uid");
    later["status"]["phase"] = json!("Running");
    tokio::join!(
        controller.reap(499).with_subscriber(dispatch.clone()),
        reply(&mut mock, "GET", POD_PATH, later)
    );
    assert!(mock.poll_request().is_pending());
    tokio::join!(
        controller.reap(500).with_subscriber(dispatch.clone()),
        gone(&mut mock, "GET", POD_PATH)
    );
    controller.reap(501).with_subscriber(dispatch).await;
    let ended: Vec<_> = exporter
        .get_emitted_logs()
        .unwrap()
        .into_iter()
        .filter(|log| log.record.event_name() == Some("vm_runner.session.ended"))
        .collect();
    assert_eq!(ended.len(), 1);
    for (key, value) in [
        ("k8s.pod.uid", "listed-uid"),
        ("k8s.pod.phase", "Failed"),
        ("vm_runner.session.end_reason", "terminal"),
    ] {
        assert!(ended[0].record.attributes_iter().any(|(k, v)| k.as_str() == key
            && v == &opentelemetry::logs::AnyValue::from(value)), "missing {key}");
    }
    provider.shutdown().unwrap();
}

#[tokio::test]
async fn rebuild_tolerates_terminal_pods_deleted_since_listing() {
    let (service, mut mock) = tower_test::mock::pair();
    let mut terminal = pod();
    terminal["status"]["phase"] = json!("Succeeded");
    let (controller, ()) = tokio::join!(
        Controller::new(config(), Client::new(service, "jails")),
        async {
            reply(
                &mut mock,
                "GET",
                "/api/v1/namespaces/jails/pods",
                json!({"apiVersion":"v1","kind":"PodList","metadata":{},"items":[terminal]}),
            )
            .await;
            gone(&mut mock, "DELETE", POD_PATH).await;
        }
    );
    assert!(controller.unwrap().sessions.lock().unwrap().is_empty());
}
#[tokio::test]
async fn rebuild_keeps_the_oldest_named_session_and_deletes_duplicates_in_any_list_order() {
    for reversed in [false, true] {
        let (service, mut mock) = tower_test::mock::pair();
        let first = pod();
        let mut duplicate = pod();
        duplicate["metadata"]["name"] = json!("jail-duplicate");
        // Newer pod deliberately has the earlier-sorting UUID and pod name.
        duplicate["metadata"]["creationTimestamp"] = json!("2026-09-26T00:00:00Z");
        duplicate["metadata"]["labels"]["vm-runner/session"] =
            json!("019591f2-439b-7000-8000-000000000000");
        let items = if reversed {
            vec![duplicate.clone(), first]
        } else {
            vec![first, duplicate.clone()]
        };
        let (controller, ()) = tokio::join!(
            Controller::new(config(), Client::new(service, "jails")),
            async {
                reply(
                    &mut mock,
                    "GET",
                    "/api/v1/namespaces/jails/pods",
                    json!({"apiVersion":"v1","kind":"PodList","metadata":{},"items":items}),
                )
                .await;
                reply(
                    &mut mock,
                    "DELETE",
                    "/api/v1/namespaces/jails/pods/jail-duplicate",
                    duplicate,
                )
                .await;
            }
        );
        let controller = controller.unwrap();
        let Created::Existing(Json(session), _) = controller
            .create(SUBJECT_VALUE, create("travel", None))
            .unwrap()
        else {
            panic!("recovered session")
        };
        assert_eq!(session.session_id, "019591f2-439b-7000-8000-000000000001");
        assert_eq!(controller.sessions.lock().unwrap().len(), 2);
        tokio::join!(
            controller.reap(499),
            gone(
                &mut mock,
                "GET",
                "/api/v1/namespaces/jails/pods/jail-duplicate"
            )
        );
        assert_eq!(controller.sessions.lock().unwrap().len(), 1);
    }
}
#[test]
fn jails_configuration_reports_all_invalid_fields() {
    let mut config = config();
    let jails = Arc::get_mut(&mut config).unwrap().jails.as_mut().unwrap();
    jails.namespace.clear();
    jails.image.clear();
    jails.controller_audience = "vm-runner".into();
    jails.controller_subject = "not-a-service-account".into();
    jails.token_file = "relative".into();
    jails.image_cache_host_path = "relative".into();
    assert_eq!(
        config.conflicts(),
        [
            "namespace",
            "image",
            "imageCacheHostPath",
            "tokenFile",
            "controllerAudience",
            "controllerSubject"
        ]
        .map(crate::config::Conflict::Jails)
    );
}
#[test]
fn jail_cpu_request_must_be_nonzero_and_fit_every_used_shape() {
    let mut config = config();
    let config = Arc::get_mut(&mut config).unwrap();
    let jails = config.jails.as_mut().unwrap();
    jails.image = format!("runner@sha256:{}", "a".repeat(64));
    let mut serialized = serde_json::to_value(&*jails).unwrap();
    serialized["cpuRequestMilli"] = json!(0);
    assert!(serde_json::from_value::<crate::config::Jails>(serialized).is_err());
    jails.cpu_request_milli = Some(std::num::NonZeroU32::new(1001).unwrap());
    assert_eq!(
        config.conflicts(),
        [crate::config::Conflict::Jails("cpuRequestMilli")]
    );
    config.jails.as_mut().unwrap().cpu_request_milli =
        Some(std::num::NonZeroU32::new(1000).unwrap());
    assert!(config.conflicts().is_empty());
    config.jails.as_mut().unwrap().cpu_request_milli =
        Some(std::num::NonZeroU32::new(250).unwrap());
    assert!(config.conflicts().is_empty());
}

#[tokio::test]
async fn maximum_lifetime_reaps_even_an_active_session() {
    let mut active = pod();
    active["metadata"]["annotations"]["vm-runner/active"] = json!("1899");
    let (controller, mut mock) = setup(vec![active]).await;
    tokio::join!(controller.reap(1900), async {
        reply(&mut mock, "GET", POD_PATH, pod()).await;
        reply(&mut mock, "DELETE", POD_PATH, pod()).await;
    });
    assert!(
        controller
            .sessions
            .lock()
            .unwrap()
            .values()
            .all(|s| s.is_retiring())
    );
    tokio::join!(controller.reap(1901), gone(&mut mock, "GET", POD_PATH));
    assert!(controller.sessions.lock().unwrap().is_empty());
}
#[tokio::test]
async fn terminating_pods_count_toward_quota_but_never_satisfy_create_or_get_until_gone() {
    let mut terminating = pod();
    terminating["metadata"]["deletionTimestamp"] = json!("2026-09-26T00:00:00Z");
    let (controller, mut mock) = setup(vec![terminating.clone()]).await;
    let Created::New(Json(new), _) = controller
        .create(SUBJECT_VALUE, create("travel", None))
        .unwrap()
    else {
        panic!("terminating is not live")
    };
    assert_ne!(new.session_id, "019591f2-439b-7000-8000-000000000001");
    assert!(matches!(
        controller
            .create(SUBJECT_VALUE, create("travel", Some("second")))
            .unwrap(),
        Created::Refused(Json(NotExecuted {
            reason: Failure::Quota,
            ..
        }))
    ));
    tokio::join!(
        controller.reap(499),
        reply(&mut mock, "GET", POD_PATH, terminating)
    );
    assert_eq!(controller.sessions.lock().unwrap().len(), 2);
    tokio::join!(controller.reap(499), gone(&mut mock, "GET", POD_PATH));
    assert!(matches!(
        controller
            .create(SUBJECT_VALUE, create("travel", Some("second")))
            .unwrap(),
        Created::New(..)
    ));
}
#[test]
fn models_route_reports_every_invalid_field_and_rejects_unknown_keys() {
    let mut config = config();
    let config = Arc::get_mut(&mut config).unwrap();
    let jails = config.jails.as_mut().unwrap();
    jails.image = format!("runner@sha256:{}", "a".repeat(64));
    jails.models = Some(
        serde_json::from_value(
            json!({"upstream":"http://dekopon:9090/v1","clientCertSecret":"","subject":"system:serviceaccount:dekopon:x"}),
        )
        .unwrap(),
    );
    assert_eq!(
        config.conflicts(),
        [
            "models.upstream",
            "models.clientCertSecret",
            "models.subject"
        ]
        .map(crate::config::Conflict::Jails)
    );
    assert!(
        serde_json::from_value::<crate::config::Models>(
            json!({"upstream":"https://dekopon:9090","clientCertSecret":"s","caFile":"/x"})
        )
        .is_err()
    );
}
