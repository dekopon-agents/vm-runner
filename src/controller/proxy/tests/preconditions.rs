use super::*;
use crate::preconditions::{
    HEADER, SESSION, WAITING,
    tests::{entry, header, required},
};
use poem::{EndpointExt, IntoResponse, http::StatusCode, test::TestClient};
use std::{
    io::{Read, Seek},
    sync::OnceLock,
};
use tracing::instrument::WithSubscriber;

fn capture() -> (tracing::Dispatch, std::fs::File) {
    let file = tempfile::tempfile().unwrap();
    let writer = Arc::new(file.try_clone().unwrap());
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_span_events(tracing_subscriber::fmt::format::FmtSpan::CLOSE)
        .with_writer(writer)
        .finish();
    (tracing::Dispatch::new(subscriber), file)
}

fn records(mut file: std::fs::File) -> String {
    file.rewind().unwrap();
    let mut lines = String::new();
    file.read_to_string(&mut lines).unwrap();
    lines
}

fn configure(f: &mut Fixture) {
    let config = Arc::get_mut(&mut Arc::get_mut(&mut f.controller).unwrap().config).unwrap();
    config.profiles.0[0].1.preconditions = required();
    let jails = config.jails.as_mut().unwrap();
    assert_eq!(jails.precondition_wait_seconds, 30);
    jails.models = Some(
        serde_json::from_value(
            json!({"upstream":"https://models.example","clientCertSecret":"models-tls"}),
        )
        .unwrap(),
    );
}

#[tokio::test]
async fn precondition_refusals_list_all_failures_before_creating_a_pod() {
    let mut auth = crate::tests::Fixture::new().await;
    let mut f = Fixture::new().await;
    configure(&mut f);
    let client = TestClient::new(f.api_endpoint(&auth).await);
    let (dispatch, file) = capture();
    let now = now();
    let one = entry("one", now + 120);
    for (entries, first, second) in [
        (
            json!([entry("one", now + 5)]),
            ("one", "expires_too_soon", true),
            ("two", "missing", false),
        ),
        (
            json!([one, one, entry("two", now + 120), entry("extra", now + 120)]),
            ("one", "duplicate", false),
            ("extra", "undeclared", false),
        ),
    ] {
        let id = f.session();
        let url = format!("/v1/sessions/{id}/exec");
        let encoded = header(&entries);
        client
            .post(&url)
            .header(HEADER, &encoded)
            .body_json(&exec())
            .send()
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
        let response = client
            .post(url)
            .header(
                "Authorization",
                format!("Bearer {}", auth.token(&auth.claims(), "ec")),
            )
            .header(HEADER, &encoded)
            .body_json(&exec())
            .send()
            .with_subscriber(dispatch.clone())
            .await;
        response.assert_status_is_ok();
        let failures = [first,second].map(|(name,code,retryable)|json!({"name":name,"kind":"jwt","stage":"verify","code":code,"retryable":retryable}));
        response.assert_json(json!({"outcome":"not_executed","reason":"precondition_failed","preconditions":failures,"truncated":false})).await;
        assert!(f.controller.session(SUBJECT, &id).is_err());
        assert!(f.captured.lock().unwrap().is_empty());
        assert_eq!(f.calls.load(Ordering::SeqCst), 0);
    }
    let lines = records(file);
    assert_eq!(lines.matches("preconditions failed").count(), 2);
    for code in ["expires_too_soon", "missing", "duplicate", "undeclared"] {
        assert!(lines.contains(code), "{code}");
    }
    assert!(!lines.contains(one["value"].as_str().unwrap()));
    f.tasks.shutdown().await;
    auth.tasks.shutdown().await;
}

#[tokio::test]
async fn preconditions_are_only_sent_to_a_waiting_jail_even_after_recovery() {
    let mut auth = crate::tests::Fixture::new().await;
    let mut claims = auth.claims();
    claims["sub"] = json!("system:serviceaccount:runner:controller");
    claims["aud"] = json!(["vm-runner-jail"]);
    let token = auth.token(&claims, "ec");
    let bearer = format!("Bearer {token}");
    let id = Arc::new(OnceLock::<String>::new());
    let session = Arc::clone(&id);
    let (dispatch, file) = capture();
    let delivered = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&delivered);
    let expiry = now() + 180;
    let entries = json!([entry("one", expiry), entry("two", expiry)]);
    let wire = header(&entries);
    let expected = wire.clone();
    let jail = poem::endpoint::make(move |request: poem::Request| {
        let session = session.get().unwrap().clone();
        assert_eq!(request.header("Authorization"), Some(bearer.as_str()));
        let response = match request.uri().path() {
            "/healthz" => {
                assert!(request.header(HEADER).is_none());
                let builder = poem::Response::builder().header(SESSION, session);
                if count.load(Ordering::SeqCst) == 0 {
                    builder
                        .status(StatusCode::SERVICE_UNAVAILABLE)
                        .body(WAITING)
                } else {
                    builder.body("ok")
                }
            }
            "/preconditions" => {
                assert_eq!(request.header(SESSION), Some(session.as_str()));
                assert!(request.header(HEADER) == Some(expected.as_str()));
                count.fetch_add(1, Ordering::SeqCst);
                ().into_response()
            }
            "/exec" => {
                assert_eq!(count.load(Ordering::SeqCst), 1);
                assert!(request.header(HEADER).is_none());
                poem::web::Json(json!({"outcome":"executed","exitCode":0,"stdout":"","stderr":"","truncated":false})).into_response()
            }
            _ => panic!("unexpected jail request"),
        };
        async move { response }
    });
    let mut f = Fixture::with_jail(
        jail.map_to_response().boxed(),
        token,
        auth.config.auth.clone(),
    )
    .await;
    configure(&mut f);
    let session = f.session();
    id.set(session.clone()).unwrap();
    let client = TestClient::new(f.api_endpoint(&auth).await).default_header(
        "Authorization",
        format!("Bearer {}", auth.token(&auth.claims(), "ec")),
    );
    for (index, value) in [wire.as_str(), "malformed", "still-unused", wire.as_str()]
        .into_iter()
        .enumerate()
    {
        if index >= 2 {
            f.controller
                .sessions
                .lock()
                .unwrap()
                .get_mut(&session)
                .unwrap()
                .body
                .state = SessionState::Pending;
        }
        if index == 3 {
            delivered.store(0, Ordering::SeqCst);
        }
        let response = client
            .post(format!("/v1/sessions/{session}/exec"))
            .header(HEADER, value)
            .body_json(&exec())
            .send()
            .with_subscriber(dispatch.clone())
            .await;
        response.assert_status_is_ok();
        response.assert_json(json!({"outcome":"executed","exitCode":0,"stdout":"","stderr":"","truncated":false})).await;
        assert_eq!(delivered.load(Ordering::SeqCst), 1);
    }
    {
        let captured = f.captured.lock().unwrap();
        assert_eq!(captured.len(), 2);
        assert!(!captured[0].to_string().contains("models-tls"));
        let bytes = STANDARD
            .decode(captured[1]["data"]["config.json"].as_str().unwrap())
            .unwrap();
        let config: Config = serde_json::from_slice(&bytes).unwrap();
        assert!(config.jails.unwrap().models.is_none());
        assert_eq!(config.profiles.0[0].1.preconditions.len(), 2);
        let telemetry = records(file);
        assert_eq!(telemetry.matches("unused preconditions").count(), 2);
        for marker in [
            "precondition.verify",
            "receipt-one",
            "receipt-two",
            "verified",
            "jwt",
        ] {
            assert!(telemetry.contains(marker), "{marker}");
        }
        let records = format!(
            "{captured:?}{telemetry}{}",
            String::from_utf8(bytes).unwrap()
        );
        assert!(!records.contains(&wire));
        for entry in entries.as_array().unwrap() {
            assert!(!records.contains(entry["value"].as_str().unwrap()));
        }
    }
    f.tasks.shutdown().await;
    auth.tasks.shutdown().await;
}

#[tokio::test]
async fn preconditions_that_age_during_fetch_or_fail_delivery_retire_without_exec() {
    let mut auth = crate::tests::Fixture::new().await;
    let mut claims = auth.claims();
    claims["sub"] = json!("system:serviceaccount:runner:controller");
    claims["aud"] = json!(["vm-runner-jail"]);
    for slow in [true, false] {
        let id = Arc::new(OnceLock::<String>::new());
        let session = Arc::clone(&id);
        let posts = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&posts);
        let jail = poem::endpoint::make(move |request: poem::Request| {
            let session = session.get().unwrap().clone();
            let count = Arc::clone(&count);
            async move {
                match request.uri().path() {
                    "/healthz" => {
                        if slow {
                            tokio::time::sleep(Duration::from_secs(3)).await;
                        }
                        poem::Response::builder()
                            .status(StatusCode::SERVICE_UNAVAILABLE)
                            .header(SESSION, session)
                            .body(WAITING)
                    }
                    "/preconditions" => {
                        count.fetch_add(1, Ordering::SeqCst);
                        StatusCode::INTERNAL_SERVER_ERROR.into_response()
                    }
                    _ => panic!("no command may run"),
                }
            }
        });
        let mut f = Fixture::with_jail(
            jail.map_to_response().boxed(),
            auth.token(&claims, "ec"),
            auth.config.auth.clone(),
        )
        .await;
        configure(&mut f);
        let session = f.session();
        id.set(session.clone()).unwrap();
        let client = TestClient::new(f.api_endpoint(&auth).await);
        let exp = now() + if slow { 32 } else { 180 };
        let wire = header(&json!([entry("one", exp), entry("two", now() + 180)]));
        let response = client
            .post(format!("/v1/sessions/{session}/exec"))
            .header(
                "Authorization",
                format!("Bearer {}", auth.token(&auth.claims(), "ec")),
            )
            .header(HEADER, wire)
            .body_json(&exec())
            .send()
            .await;
        response.assert_status_is_ok();
        let code = if slow {
            "expires_too_soon"
        } else {
            "deliver_io"
        };
        let mut failures =
            vec![json!({"name":"one","kind":"jwt","stage":"deliver","code":code,"retryable":true})];
        if !slow {
            failures.push(
                json!({"name":"two","kind":"jwt","stage":"deliver","code":code,"retryable":true}),
            );
        }
        response.assert_json(json!({"outcome":"not_executed","reason":"precondition_failed","truncated":false,"preconditions":failures})).await;
        assert_eq!(posts.load(Ordering::SeqCst), usize::from(!slow));
        assert_eq!(f.captured.lock().unwrap().len(), 2);
        assert_eq!(f.patches.load(Ordering::SeqCst), 0);
        assert!(f.controller.session(SUBJECT, &session).is_err());
        f.tasks.shutdown().await;
    }
    auth.tasks.shutdown().await;
}

#[tokio::test]
async fn an_unconfigured_profile_ignores_even_a_malformed_precondition_header() {
    let mut f = Fixture::new().await;
    let id = f.session();
    let (dispatch, file) = capture();
    let mut headers = hyper::HeaderMap::new();
    headers.insert(HEADER, "invalid".parse().unwrap());
    let (_connected, caller) = Caller::connect();
    let response = f
        .controller
        .submit(SUBJECT, &id, &exec(), &headers, &caller)
        .with_subscriber(dispatch)
        .await
        .unwrap();
    assert!(matches!(response, ExecResponse::Pending(_)));
    assert_eq!(records(file).matches("unused preconditions").count(), 1);
    assert_eq!(f.calls.load(Ordering::SeqCst), 1);
    f.tasks.shutdown().await;
}
