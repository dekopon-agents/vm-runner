use super::*;

#[tokio::test]
async fn a_command_is_refused_with_the_reason_when_its_program_limit_or_size_is_wrong() {
    let mut f = Fixture::new().await;
    let token = f.token(&f.claims(), "ec");
    let client = TestClient::new(app(f.config).await.unwrap().0);
    let send = |body: Value| {
        client
            .post("/v1/sessions/travel.default/exec")
            .header("Authorization", format!("Bearer {token}"))
            .body_json(&body)
            .send()
    };
    for (body, said) in [
        (json!({"argv":[],"deadlineMs":1000}), "argv"),
        (json!({"argv":[""],"deadlineMs":1000}), "argv"),
        (json!({"argv":["true"],"deadlineMs":0}), "deadlineMs"),
        (json!({"argv":["true"],"deadlineMs":999}), "deadlineMs"),
        (json!({"argv":["true"],"deadlineMs":240_001}), "deadlineMs"),
    ] {
        let response = send(body).await;
        response.assert_status(StatusCode::BAD_REQUEST);
        let refused = response.json().await;
        let refused = refused.value().object();
        refused.get("outcome").assert_string("not_executed");
        refused.get("reason").assert_string("invalid_request");
        let message = refused.get("message").string().to_owned();
        assert!(message.contains(said), "{message}");
    }
    for deadline in [1000, 240_000] {
        send(json!({"argv":["true"],"deadlineMs":deadline}))
            .await
            .assert_status(StatusCode::SERVICE_UNAVAILABLE);
    }
    let stdin = "x".repeat(controller::proxy::BODY_LIMIT);
    let response = send(json!({"argv":["true"],"deadlineMs":1000,"stdin":stdin})).await;
    response.assert_status(StatusCode::PAYLOAD_TOO_LARGE);
    response
        .assert_json(json!({"outcome":"not_executed","reason":"request_too_large","message":
            "the request is larger than 1048512 bytes; copy the input in as a file and read it in the command"}))
        .await;
    let spec: Value = serde_yaml_ng::from_str(&openapi()).unwrap();
    let responses = &spec["paths"]["/v1/sessions/{vm}/exec"]["post"]["responses"];
    for status in ["400", "413", "502"] {
        assert!(responses[status]["content"]["application/json; charset=utf-8"].is_object());
    }
    f.tasks.shutdown().await;
}

#[tokio::test]
async fn a_close_or_a_stop_is_admitted_while_commands_and_reads_fill_their_bound() {
    let mut f = Fixture::new().await;
    let token = f.token(&f.claims(), "ec");
    let (controller, _mock) = controller::tests::setup(vec![]).await;
    let controller = Arc::new(controller);
    let work = controller.flights.admission(&poem::http::Method::POST, "");
    let every = u32::try_from(work.available_permits()).unwrap();
    let busy = work.acquire_many(every).await.unwrap();
    let state = State {
        auth: Authenticator::new(f.config.auth.clone()).await.unwrap(),
        config: Arc::new(f.config),
        controller: Some(Arc::clone(&controller)),
    };
    let client = TestClient::new(endpoint(
        Arc::new(state),
        Arc::new(tokio::sync::Semaphore::new(1)),
        Arc::new(std::sync::Mutex::new(RequestRollups::new())),
    ));
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        client
            .delete("/v1/sessions/travel.absent")
            .header("Authorization", format!("Bearer {token}"))
            .send()
            .await
            .assert_status(StatusCode::NOT_FOUND);
        client
            .post("/v1/sessions/travel.absent/stop")
            .header("Authorization", format!("Bearer {token}"))
            .send()
            .await
            .assert_status(StatusCode::CONFLICT);
    })
    .await
    .expect("ending a VM must not wait for a command or a read");
    drop(busy);
    f.tasks.shutdown().await;
}

#[test]
fn non_digest_images_are_config_conflicts_together_with_other_errors() {
    let mut config: Config =
        serde_yaml_ng::from_str(include_str!("../../examples/vm-runner.yaml")).unwrap();
    config.jails = Some(serde_json::from_value(json!({
        "namespace":"jails", "image":"runner:latest", "imageCacheHostPath":"/images",
        "controllerAudience":"vm-runner-jail", "controllerSubject":"system:serviceaccount:test:controller", "tokenFile":"/token"
    })).unwrap());
    assert_eq!(config.jails.as_ref().unwrap().fetch_timeout_seconds, 900);
    for image in [
        "guest:latest".to_string(),
        "guest@sha256:abc".into(),
        format!("guest@sha256:{}", "g".repeat(64)),
    ] {
        config.profiles.0[0].1.image = image;
        config.profiles.0[0].1.shape = "missing".into();
        let conflicts = config.conflicts();
        assert!(conflicts.contains(&config::Conflict::Jails("image")));
        assert!(conflicts.contains(&config::Conflict::Image("travel".into())));
        assert!(conflicts.contains(&config::Conflict::Shape("travel".into())));
    }
    config.jails.as_mut().unwrap().fetch_timeout_seconds = 0;
    assert!(
        config
            .conflicts()
            .contains(&config::Conflict::Jails("fetchTimeoutSeconds"))
    );
    assert!(config::digest_pinned(&format!(
        "ghcr.io/test/image@sha256:{}",
        "a".repeat(64)
    )));
}

#[tokio::test]
async fn shutdown_waits_for_every_vm_request_in_flight() {
    for method in [poem::http::Method::GET, poem::http::Method::DELETE] {
        let (controller, _mock) = controller::tests::setup(vec![]).await;
        let busy = controller
            .flights
            .admission(&method, "")
            .acquire_owned()
            .await
            .unwrap();
        let requests = Requests {
            admission: Arc::new(tokio::sync::Semaphore::new(1)),
            reaper_drain: Arc::new(tokio::sync::Semaphore::new(1)),
            controller: Some(Arc::new(controller)),
            rollups: Arc::new(std::sync::Mutex::new(RequestRollups::new())),
        };
        let drain = requests.drain();
        tokio::pin!(drain);
        assert!(futures_util::poll!(drain.as_mut()).is_pending(), "{method}");
        drop(busy);
        drain.await.unwrap();
    }
}
