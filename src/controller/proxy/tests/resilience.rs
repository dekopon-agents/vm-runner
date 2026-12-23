use super::*;
use poem::{EndpointExt, IntoResponse};

#[tokio::test]
async fn kube_and_nonretryable_health_errors_keep_session_and_return_502_not_executed() {
    let mut f = Fixture::new().await;
    ran(f.exec(VM).await);
    let id = f.reserved("default");
    for (kube, health) in [(0, 200), (503, 200), (200, 401), (200, 408), (200, 500)] {
        f.kube_status.store(kube, Ordering::SeqCst);
        f.health_status.store(health, Ordering::SeqCst);
        let error = match f.exec(VM).await {
            Err(error) => error,
            _ => panic!("transient error must propagate"),
        };
        match &error {
            Error::Kubernetes(code) => assert_eq!(usize::from(*code), kube),
            Error::Status(code) => assert_eq!(usize::from(*code), health),
            other => panic!("wrong cause: {other}"),
        }
        let response = Refused::from(error).into_response();
        assert_eq!(response.status(), poem::http::StatusCode::BAD_GATEWAY);
        let body: Value = response.into_body().into_json().await.unwrap();
        assert_eq!(body["outcome"], "not_executed");
        assert!(!f.controller.sessions.lock().unwrap()[&id].is_retiring());
        assert_eq!(f.calls.load(Ordering::SeqCst), 1);
    }
    f.tasks.shutdown().await;
}

#[tokio::test]
async fn connection_refused_during_boot_waits_for_pod_failure_without_exec() {
    let mut f = Fixture::new().await;
    f.reserved("default");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    Arc::get_mut(&mut f.controller).unwrap().jail_port = listener.local_addr().unwrap().port();
    drop(listener);
    let f = Arc::new(f);
    let running = Arc::clone(&f);
    let execution = tokio::spawn(async move { running.exec(VM).await });
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    assert!(!execution.is_finished());
    *f.pod_status.lock().unwrap() = Some(json!({"phase":"Failed"}));
    let result = tokio::time::timeout(std::time::Duration::from_secs(4), execution)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(Error::Boot("pod terminated"))));
    assert_eq!(f.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn cold_jail_503_is_polled_before_a_single_exec() {
    let f = Fixture::new().await;
    let id = f.reserved("default");
    f.health_status.store(503, Ordering::SeqCst);
    let f = Arc::new(f);
    let running = Arc::clone(&f);
    let execution = tokio::spawn(async move { running.exec(VM).await });
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    assert!(!execution.is_finished());
    assert_eq!(f.calls.load(Ordering::SeqCst), 0);
    f.health_status.store(200, Ordering::SeqCst);
    ran(
        tokio::time::timeout(std::time::Duration::from_secs(4), execution)
            .await
            .unwrap()
            .unwrap(),
    );
    assert_eq!(f.calls.load(Ordering::SeqCst), 1);
    assert!(matches!(
        f.controller.sessions.lock().unwrap()[&id].body.state,
        SessionState::Ready
    ));
}

fn old_healthy_pod_status(exit_code: i32) -> Value {
    let finished =
        k8s_openapi::jiff::Timestamp::from_second(i64::try_from(now() - 61).unwrap()).unwrap();
    json!({
        "podIP":"127.0.0.1","phase":"Running",
        "conditions":[{"type":"Ready","status":"True"}],
        "initContainerStatuses":[{"name":"fetch","image":"guest","imageID":"guest","ready":false,"restartCount":0,
            "state":{"terminated":{"exitCode":exit_code,"finishedAt":finished}}}]
    })
}

#[tokio::test]
async fn warm_pod_older_than_boot_window_executes_once_without_recreating_pod() {
    let f = Fixture::new().await;
    ran(f.exec(VM).await);
    let id = f.reserved("default");
    let original_pod = f.controller.sessions.lock().unwrap()[&id].pod.clone();
    *f.pod_status.lock().unwrap() = Some(old_healthy_pod_status(0));
    ran(f.exec(VM).await);
    let session = &f.controller.sessions.lock().unwrap()[&id];
    assert!(!session.is_retiring());
    assert_eq!(session.pod, original_pod);
    assert_eq!(f.captured.lock().unwrap().len(), 2); // original pod and secret, no replacement
    assert_eq!(f.calls.load(Ordering::SeqCst), 2); // one exec per request
}

#[tokio::test]
async fn recovered_pod_older_than_boot_window_executes_once_without_recreating_pod() {
    let f = Fixture::new().await;
    ran(f.exec(VM).await);
    let id = f.reserved("default");
    // Rebuild reconstructs a Pending session pointing at the existing pod.
    let original_pod = {
        let mut sessions = f.controller.sessions.lock().unwrap();
        let session = sessions.get_mut(&id).unwrap();
        session.body.state = SessionState::Pending;
        session.pod.clone()
    };
    *f.pod_status.lock().unwrap() = Some(old_healthy_pod_status(0));
    ran(f.exec(VM).await);
    let session = &f.controller.sessions.lock().unwrap()[&id];
    assert!(matches!(session.body.state, SessionState::Ready));
    assert!(!session.is_retiring());
    assert_eq!(session.pod, original_pod);
    assert_eq!(f.captured.lock().unwrap().len(), 2);
    assert_eq!(f.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn failed_init_is_terminal_even_if_an_old_pod_answers_healthy() {
    use tracing::instrument::WithSubscriber;
    use tracing_subscriber::layer::SubscriberExt;
    let exporter = opentelemetry_sdk::logs::InMemoryLogExporter::default();
    let provider = opentelemetry_sdk::logs::SdkLoggerProvider::builder()
        .with_simple_exporter(exporter.clone())
        .build();
    let dispatch =
        tracing::Dispatch::new(tracing_subscriber::registry().with(
            opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge::new(&provider),
        ));
    let f = Fixture::new().await;
    ran(f.exec(VM).await);
    let id = f.reserved("default");
    *f.pod_status.lock().unwrap() = Some(old_healthy_pod_status(1));
    let result = f.exec(VM).with_subscriber(dispatch.clone()).await;
    assert!(matches!(result, Err(Error::Boot("fetch failed"))));
    f.controller.reap(now()).with_subscriber(dispatch).await;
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
            .any(
                |(key, value)| key.as_str() == "vm_runner.session.end_reason"
                    && value == &opentelemetry::logs::AnyValue::from("boot_failure")
            )
    );
    assert!(
        ended[0]
            .record
            .attributes_iter()
            .any(|(key, value)| key.as_str() == "telemetry.detail"
                && value == &opentelemetry::logs::AnyValue::from("full"))
    );
    provider.shutdown().unwrap();
    assert_eq!(f.calls.load(Ordering::SeqCst), 1);
    assert!(
        f.controller
            .sessions
            .lock()
            .unwrap()
            .get(&id)
            .is_none_or(|s| s.is_retiring())
    );
}

#[tokio::test]
async fn cold_jail_503_stops_at_boot_timeout_without_exec() {
    let f = Fixture::new().await;
    let id = f.reserved("default");
    f.health_status.store(503, Ordering::SeqCst);
    *f.pod_status.lock().unwrap() = Some(old_healthy_pod_status(0));
    let result = tokio::time::timeout(std::time::Duration::from_secs(4), f.exec(VM))
        .await
        .unwrap();
    assert!(matches!(result, Err(Error::Boot("startup timed out"))));
    assert_eq!(f.calls.load(Ordering::SeqCst), 0);
    assert!(
        f.controller
            .sessions
            .lock()
            .unwrap()
            .get(&id)
            .is_none_or(|s| s.is_retiring())
    );
}

#[tokio::test]
async fn terminal_pod_while_waiting_for_health_stops_without_exec() {
    let f = Fixture::new().await;
    f.reserved("default");
    f.health_status.store(503, Ordering::SeqCst);
    let f = Arc::new(f);
    let running = Arc::clone(&f);
    let execution = tokio::spawn(async move { running.exec(VM).await });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    *f.pod_status.lock().unwrap() = Some(json!({"phase":"Failed"}));
    let result = tokio::time::timeout(std::time::Duration::from_secs(4), execution)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(Error::Boot("pod terminated"))));
    assert_eq!(f.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn terminal_pod_evidence_retires_session_without_dispatch() {
    let mut f = Fixture::new().await;
    ran(f.exec(VM).await);
    let id = f.reserved("default");
    *f.pod_status.lock().unwrap() = Some(json!({"phase":"Failed"}));
    assert!(matches!(
        f.exec(VM).await,
        Err(Error::Boot("pod terminated"))
    ));
    assert!(f.controller.sessions.lock().unwrap()[&id].is_retiring());
    assert_eq!(f.calls.load(Ordering::SeqCst), 1);
    f.controller.reap(now()).await;
    assert!(f.controller.sessions.lock().unwrap().is_empty());
    f.tasks.shutdown().await;
}

#[tokio::test]
async fn an_answer_lost_after_the_command_was_sent_is_unknown_and_never_not_executed() {
    let mut auth = crate::tests::Fixture::new().await;
    let mut claims = auth.claims();
    claims["sub"] = json!("system:serviceaccount:runner:controller");
    claims["aud"] = json!(["vm-runner-jail"]);
    let token = auth.token(&claims, "ec");
    let answers = Arc::new(AtomicUsize::new(0));
    let sent = Arc::clone(&answers);
    let jail = poem::endpoint::make_sync(move |request: poem::Request| {
        if request.uri().path() == "/healthz" {
            return "ok".into_response();
        }
        match sent.fetch_add(1, Ordering::SeqCst) {
            0 => poem::http::StatusCode::BAD_GATEWAY.into_response(),
            1 => "{".into_response(),
            _ => poem::http::StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    });
    let mut f = Fixture::with_jail(jail.boxed(), token, auth.config.auth.clone()).await;
    for _ in 0..2 {
        let error = f.exec(VM).await.map(drop).unwrap_err();
        assert!(matches!(error, Error::Unknown(_)), "{error}");
        let response = Refused::from(error).into_response();
        assert_eq!(response.status(), poem::http::StatusCode::BAD_GATEWAY);
        let body: Value = response.into_body().into_json().await.unwrap();
        assert_eq!(body["outcome"], "unknown");
    }
    // The jail answers this one before it takes a command.
    let error = f.exec(VM).await.map(drop).unwrap_err();
    assert!(matches!(error, Error::Status(503)), "{error}");
    f.tasks.shutdown().await;
    auth.tasks.shutdown().await;
}
