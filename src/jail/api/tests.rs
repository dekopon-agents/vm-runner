use super::*;
use futures_util::FutureExt as _;
mod login;
mod stack;
use crate::jail::client::Error as GuestError;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

const CONTROLLER: &str = "system:serviceaccount:test:controller";

#[tokio::test]
async fn only_a_guest_that_wrote_its_disk_counts_as_settled() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("guest.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let guest = Guest::new(path);
    for (reply, settled) in [
        (Some(json!({"ok":true})), true),
        // A guest from before this request.
        (
            Some(json!({"outcome":"not_executed","reason":"invalid_request"})),
            false,
        ),
        (None, false),
    ] {
        let server = async {
            let (mut stream, frame) = request(listener.accept().await.unwrap().0).await;
            assert_eq!(frame, json!({"op":"settle"}));
            match reply {
                Some(reply) => guest::write_frame(&mut stream, &reply).await.unwrap(),
                None => tokio::time::sleep(Duration::from_millis(300)).await,
            }
        };
        let ((), result) = tokio::join!(server, guest.settle(Duration::from_millis(200)));
        assert_eq!(result.is_ok(), settled);
    }
}

#[test]
fn guest_measurements_are_recorded_and_only_the_time_limit_is_returned_to_the_controller() {
    use opentelemetry::trace::TracerProvider as _;
    use tracing_subscriber::prelude::*;
    for (frame, expected) in [
        (
            json!({"outcome":"executed","exitCode":0,"stdout":"ok","stderr":"","truncated":false}),
            None,
        ),
        (
            json!({"outcome":"executed","exitCode":0,"stdout":"ok","stderr":"","truncated":false,
            "durationMs":17,"timedOut":true,"cpuUs":43,"memoryPeakBytes":8192}),
            Some((43, 8192)),
        ),
    ] {
        let exporter = opentelemetry_sdk::trace::InMemorySpanExporter::default();
        let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
            .with_simple_exporter(exporter.clone())
            .build();
        let dispatch = tracing::Dispatch::new(
            tracing_subscriber::registry()
                .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("guest-test"))),
        );
        tracing::dispatcher::with_default(&dispatch, || {
            let span = tracing::info_span!(
                "vm_runner.exec",
                vm_runner.exec.outcome = tracing::field::Empty,
                vm_runner.exec.truncated = tracing::field::Empty,
                vm_runner.guest.exit_code = tracing::field::Empty,
                vm_runner.guest.duration_ms = tracing::field::Empty,
                vm_runner.guest.timed_out = tracing::field::Empty,
                vm_runner.guest.cpu_us = tracing::field::Empty,
                vm_runner.guest.memory.peak.bytes = tracing::field::Empty
            );
            let _entered = span.enter();
            let GuestTerminal::Executed(value) = serde_json::from_value(frame).unwrap() else {
                panic!("executed")
            };
            let Terminal::Executed(response) = value.into_response() else {
                panic!("executed")
            };
            assert_eq!(
                (
                    response.exit_code,
                    response.stdout.as_str(),
                    response.stderr.as_str(),
                    response.truncated,
                    response.timed_out
                ),
                (0, "ok", "", false, expected.is_some())
            );
        });
        provider.force_flush().unwrap();
        let spans = exporter.get_finished_spans().unwrap();
        let attrs = &spans[0].attributes;
        let field = |key: &str| {
            attrs
                .iter()
                .find(|a| a.key.as_str() == key)
                .map(|a| a.value.to_string())
        };
        assert_eq!(
            field("vm_runner.exec.outcome").as_deref(),
            Some("completed")
        );
        assert_eq!(
            field("vm_runner.guest.cpu_us"),
            expected.map(|(cpu, _)| cpu.to_string())
        );
        assert_eq!(
            field("vm_runner.guest.memory.peak.bytes"),
            expected.map(|(_, peak)| peak.to_string())
        );
        assert_eq!(
            field("vm_runner.guest.duration_ms").is_some(),
            expected.is_some()
        );
        assert_eq!(
            field("vm_runner.guest.timed_out"),
            Some(expected.is_some().to_string())
        );
    }
}

#[tokio::test]
async fn jail_refuses_a_c4_valid_non_controller_token_as_unknown_subject() {
    let fixture = crate::tests::Fixture::new().await;
    let mut claims = fixture.claims();
    claims["aud"] = json!(["vm-runner", "vm-runner-jail"]);
    let token = format!("Bearer {}", fixture.token(&claims, "ec"));
    let c4 = Authenticator::new(fixture.config.auth.clone())
        .await
        .unwrap();
    assert_eq!(
        c4.verify(Some(&token)).await.unwrap(),
        claims["sub"].as_str().unwrap()
    );
    let dir = tempfile::tempdir().unwrap();
    let (endpoint, requests, _state) = endpoint(
        fixture.config.auth,
        CONTROLLER.into(),
        Arc::new(Guest::new(dir.path().join("absent.sock"))),
        Logins::new(Vec::new()),
    )
    .await
    .unwrap();
    let response = poem::test::TestClient::new(endpoint)
        .post("/exec")
        .header("Authorization", token)
        .body_json(&json!({"argv":["true"],"deadlineMs":25000}))
        .send()
        .await;
    response.assert_status(StatusCode::UNAUTHORIZED);
    response
        .assert_json(json!({"error":"unauthorized","reason":"unknown_subject"}))
        .await;
    requests.drain().await.unwrap();
}

async fn request(
    stream: tokio::net::UnixStream,
) -> (BufReader<tokio::net::UnixStream>, serde_json::Value) {
    let mut stream = BufReader::new(stream);
    let mut hello = String::new();
    stream.read_line(&mut hello).await.unwrap();
    assert_eq!(hello, "CONNECT 1024\n");
    stream.write_all(b"OK 1234\n").await.unwrap();
    let value = serde_json::from_slice(&guest::read_frame(&mut stream).await.unwrap()).unwrap();
    (stream, value)
}

async fn ready_guest(guest: &Guest, listener: &tokio::net::UnixListener) {
    let peer = async {
        let (mut stream, value) = request(listener.accept().await.unwrap().0).await;
        assert_eq!(value, json!({"op":"ping"}));
        guest::write_frame(&mut stream, &json!({"ok":true}))
            .await
            .unwrap();
    };
    let (ready, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(guest.ready_with(&[]), peer)
    })
    .await
    .expect("one ping makes the guest ready");
    ready.unwrap();
}

#[tokio::test]
async fn healthz_returns_503_until_the_guest_is_ready() {
    let fixture = crate::tests::Fixture::new().await;
    let mut claims = fixture.claims();
    claims["sub"] = json!(CONTROLLER);
    claims["aud"] = json!(["vm-runner-jail"]);
    let token = format!("Bearer {}", fixture.token(&claims, "ec"));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("guest.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let guest = Arc::new(Guest::new(path));
    let (endpoint, requests, state) = endpoint(
        fixture.config.auth,
        CONTROLLER.into(),
        Arc::clone(&guest),
        Logins::new(Vec::new()),
    )
    .await
    .unwrap();
    let client = poem::test::TestClient::new(endpoint);
    let starting = client
        .get("/healthz")
        .header("Authorization", &token)
        .send()
        .await;
    starting.assert_status(StatusCode::SERVICE_UNAVAILABLE);
    starting.assert_text("starting").await;
    ready_guest(&guest, &listener).await;
    state.mark_ready();
    let ready = client
        .get("/healthz")
        .header("Authorization", &token)
        .send()
        .await;
    ready.assert_status_is_ok();
    ready.assert_text("ok").await;
    requests.drain().await.unwrap();
}

#[tokio::test]
async fn guest_streams_and_reason_are_capped_at_64_kib_with_truncated() {
    let fixture = crate::tests::Fixture::new().await;
    let mut claims = fixture.claims();
    claims["sub"] = json!(CONTROLLER);
    claims["aud"] = json!(["vm-runner-jail"]);
    let token = format!("Bearer {}", fixture.token(&claims, "ec"));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("guest.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let (endpoint, requests, _state) = endpoint(
        fixture.config.auth,
        CONTROLLER.into(),
        Arc::new(Guest::new(path)),
        Logins::new(Vec::new()),
    )
    .await
    .unwrap();
    let client = poem::test::TestClient::new(endpoint);
    let multibyte = format!("{}🦀", "x".repeat(65535));
    let cases = [
        (
            json!({"outcome":"executed","exitCode":0,"stdout":multibyte,"stderr":"s".repeat(65537),"truncated":false}),
            json!({"outcome":"executed","exitCode":0,"stdout":"x".repeat(65535),"stderr":"s".repeat(65536),"truncated":true,"timedOut":false}),
        ),
        (
            json!({"outcome":"not_executed","reason":multibyte}),
            json!({"outcome":"not_executed","reason":"x".repeat(65535),"truncated":true}),
        ),
    ];
    for (input, expected) in cases {
        let call = client
            .post("/exec")
            .header("Authorization", &token)
            .body_json(&json!({"argv":["true"],"deadlineMs":25000}))
            .send();
        let peer = async {
            let (mut stream, value) = request(listener.accept().await.unwrap().0).await;
            assert_eq!(value["op"], "exec");
            guest::write_frame(&mut stream, &input).await.unwrap();
        };
        let (response, ()) = tokio::join!(call, peer);
        response.assert_status_is_ok();
        response.assert_json(expected).await;
    }
    requests.drain().await.unwrap();
}

#[tokio::test]
async fn health_and_copies_answer_while_all_exec_admission_capacity_is_saturated() {
    let fixture = crate::tests::Fixture::new().await;
    let mut claims = fixture.claims();
    claims["sub"] = json!(CONTROLLER);
    claims["aud"] = json!(["vm-runner-jail"]);
    let token = format!("Bearer {}", fixture.token(&claims, "ec"));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("guest.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let (endpoint, requests, state) = endpoint(
        fixture.config.auth,
        CONTROLLER.into(),
        Arc::new(Guest::new(path)),
        Logins::new(Vec::new()),
    )
    .await
    .unwrap();
    state.mark_ready();
    let client = Arc::new(poem::test::TestClient::new(endpoint));
    let mut posts = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let client = Arc::clone(&client);
        let token = token.clone();
        posts.spawn(async move {
            client
                .post("/exec")
                .header("Authorization", token)
                .body_json(&json!({"argv":["true"],"deadlineMs":25000}))
                .send()
                .await
        });
    }
    let mut streams = Vec::new();
    for _ in 0..16 {
        let (stream, value) = request(listener.accept().await.unwrap().0).await;
        assert_eq!(value["op"], "exec");
        streams.push(stream);
    }
    tokio::select! {
        () = async {
            client.get("/healthz").header("Authorization", &token).send().await.assert_status_is_ok();
            let copy = client.get("/files").query("path", &"..").query("maxBytes", &9).header("Authorization", &token).send();
            let guest = async {
                let (mut stream, value) = request(listener.accept().await.unwrap().0).await;
                assert_eq!(value, json!({"op":"files.read","path":"..","maxBytes":9}));
                guest::write_frame(&mut stream, &json!({"outcome":"directory","entries":[{"name":"jail","type":"directory","bytes":4096}]})).await.unwrap();
            };
            let (listed, ()) = tokio::join!(copy, guest);
            listed.assert_status_is_ok();
            listed.assert_json(json!({"entries":[{"name":"jail","type":"directory","bytes":4096}]})).await;
        } => (),
        result = posts.join_next() => panic!("a copy queued behind exec: {:?}", result.unwrap().unwrap().0.status()),
    }
    for mut stream in streams {
        guest::write_frame(
            &mut stream,
            &json!({"outcome":"executed","exitCode":0,"stdout":"","stderr":"","truncated":false}),
        )
        .await
        .unwrap();
    }
    while let Some(result) = posts.join_next().await {
        result.unwrap().assert_status_is_ok();
    }
    requests.drain().await.unwrap();
}

#[tokio::test]
async fn a_command_reaches_the_guest_once_with_the_deadline_it_was_sent_with() {
    let fixture = crate::tests::Fixture::new().await;
    let wrong_audience = fixture.token(&fixture.claims(), "ec");
    let mut claims = fixture.claims();
    claims["aud"] = json!(["vm-runner-jail"]);
    claims["sub"] = json!(CONTROLLER);
    let token = fixture.token(&claims, "ec");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("guest.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let guest = Arc::new(Guest::new(path));
    ready_guest(&guest, &listener).await;
    let (endpoint, requests, state) = endpoint(
        fixture.config.auth,
        CONTROLLER.into(),
        guest,
        Logins::new(Vec::new()),
    )
    .await
    .unwrap();
    state.mark_ready();
    let client = poem::test::TestClient::new(endpoint);
    let post = |token: &str, deadline_ms: u32| {
        client
            .post("/exec")
            .header("Authorization", format!("Bearer {token}"))
            .body_json(&json!({"argv":["echo","ok"],"deadlineMs":deadline_ms}))
            .send()
    };
    client
        .get("/healthz")
        .send()
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
    post(&wrong_audience, 1)
        .await
        .assert_json(json!({"error":"unauthorized","reason":"audience"}))
        .await;
    post(&token, 240_001)
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    let peer = async {
        let (mut stream, frame) = request(listener.accept().await.unwrap().0).await;
        assert_eq!(
            frame,
            json!({"op":"exec","argv":["echo","ok"],"deadlineMs":240_000,"stdin":null,"env":null,"cwd":null})
        );
        guest::write_frame(&mut stream, &json!({"outcome":"executed","exitCode":-9,"stdout":"ok","stderr":"","truncated":false,"durationMs":1,"timedOut":true})).await.unwrap();
    };
    let (response, ()) = tokio::join!(post(&token, 240_000), peer);
    response
        .assert_json(json!({"outcome":"executed","exitCode":-9,"stdout":"ok","stderr":"","truncated":false,"timedOut":true}))
        .await;
    assert!(listener.accept().now_or_never().is_none());
    requests.drain().await.unwrap();
}

#[tokio::test]
async fn shutdown_ends_a_running_exec_without_an_answer_and_refuses_new_ones() {
    let mut fixture = crate::tests::Fixture::new().await;
    let mut claims = fixture.claims();
    claims["aud"] = json!(["vm-runner-jail"]);
    claims["sub"] = json!(CONTROLLER);
    let token = fixture.token(&claims, "ec");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("guest.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let guest = Arc::new(Guest::new(path));
    let (endpoint, requests, state) = endpoint(
        fixture.config.auth.clone(),
        CONTROLLER.into(),
        guest,
        Logins::new(Vec::new()),
    )
    .await
    .unwrap();
    let client = poem::test::TestClient::new(endpoint)
        .default_header("Authorization", format!("Bearer {token}"));
    let input = json!({"argv":["echo","ok"],"deadlineMs":25_000});
    let post = client.post("/exec").body_json(&input).send();
    let shutdown = async {
        let (mut stream, frame) = request(listener.accept().await.unwrap().0).await;
        assert_eq!(frame["op"], "exec");
        assert_eq!(frame["argv"], input["argv"]);
        state.stop();
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
    };
    let (response, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(post, shutdown)
    })
    .await
    .expect("shutdown must end the wait before the response deadline");
    response.assert_status(StatusCode::BAD_GATEWAY);

    client
        .post("/exec")
        .body_json(&input)
        .send()
        .await
        .assert_status(StatusCode::BAD_GATEWAY);
    assert!(listener.accept().now_or_never().is_none());
    requests.drain().await.unwrap();
    fixture.tasks.shutdown().await;
}

#[tokio::test]
#[ignore = "requires Chromium and a browse executable named by VM_RUNNER_BROWSE_SMOKE"]
async fn the_jail_api_keeps_named_browser_pages_independent_until_session_delete() {
    let mut auth = crate::tests::Fixture::new().await;
    let subject = "system:serviceaccount:runner:controller";
    let mut claims = auth.claims();
    claims["aud"] = json!(["vm-runner-jail"]);
    claims["sub"] = json!(subject);
    let token = auth.token(&claims, "ec");
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("guest.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let (jail, requests, state) = endpoint(
        auth.config.auth.clone(),
        subject.into(),
        Arc::new(Guest::new(socket)),
        Logins::new(Vec::new()),
    )
    .await
    .unwrap();
    state.mark_ready();
    let upstream = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = Arc::clone(&upstream);
    let jail = jail.before(move |req| {
        if req.method() == poem::http::Method::POST {
            assert_eq!(req.uri().to_string(), "/exec");
            assert!(req.header("x-dekopon-vm-subject").is_none());
            assert!(req.header("x-dekopon-vm-session").is_none());
            seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        async { Ok(req) }
    });
    let mut fixture = crate::controller::proxy::tests::Fixture::with_jail(
        jail.boxed(),
        token,
        auth.config.auth.clone(),
    )
    .await;
    let client = poem::test::TestClient::new(fixture.api_endpoint(&auth).await).default_header(
        "Authorization",
        format!("Bearer {}", auth.token(&auth.claims(), "ec")),
    );
    let session = "/v1/sessions/travel.default";
    let browse = std::env::var("VM_RUNNER_BROWSE_SMOKE").unwrap();
    let profile = format!("BROWSE_PROFILE={}/profile", dir.path().display());
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("BROWSE_PORT={}", port.local_addr().unwrap().port());
    drop(port);
    let pages = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", pages.local_addr().unwrap());
    fixture.tasks.spawn(async move {
        poem::Server::new_with_acceptor(poem::listener::TcpAcceptor::from_tokio(pages).unwrap())
            .run(poem::endpoint::make_sync(|req| {
                let heading = match req.uri().path() {
                    "/research-1" => "Research one",
                    "/research-2" => "Research two",
                    "/booking-1" => "Booking one",
                    "/booking-2" => "Booking two",
                    _ => "",
                };
                poem::web::Html(format!("<h1>{heading}</h1>"))
            }))
            .await
            .unwrap();
    });
    let [research_one, research_two, booking_one, booking_two] =
        ["research-1", "research-2", "booking-1", "booking-2"].map(|page| format!("{base}/{page}"));
    let commands: &[(&[&str], Option<&str>)] = &[
        (&["--tab", "research", "open", &research_one], None),
        (&["--tab", "booking", "open", &booking_one], None),
        (&["--tab", "research", "open", &research_two], None),
        (&["--tab", "booking", "text", "h1"], Some("Booking one\n")),
        (&["--tab", "booking", "open", &booking_two], None),
        (&["--tab", "research", "text", "h1"], Some("Research two\n")),
        (&["reset"], Some("browser stopped and profile deleted\n")),
    ];
    let mut results = Vec::new();
    for (args, _) in commands {
        let argv: Vec<_> = ["/usr/bin/env", &profile, &address, &browse]
            .into_iter()
            .chain(args.iter().copied())
            .collect();
        let body = json!({"argv":argv,"deadlineMs":240_000});
        let call = client
            .post(format!("{session}/exec"))
            .header("x-dekopon-vm-subject", "guest:forged")
            .body_json(&body)
            .send();
        let peer = async {
            let (mut relay, frame) = request(listener.accept().await.unwrap().0).await;
            assert_eq!(frame["argv"], json!(argv));
            let (mut forward, stream) = tokio::io::duplex(4096);
            guest::write_frame(&mut forward, &frame).await.unwrap();
            let (handled, transferred) = tokio::join!(
                guest::tests::serve_one(stream),
                tokio::io::copy_bidirectional(&mut relay, &mut forward)
            );
            handled.unwrap();
            transferred.unwrap();
        };
        let (response, ()) =
            tokio::time::timeout(Duration::from_secs(30), async { tokio::join!(call, peer) })
                .await
                .unwrap();
        response.assert_status_is_ok();
        results.push(
            response
                .0
                .into_body()
                .into_json::<serde_json::Value>()
                .await
                .unwrap(),
        );
    }

    for (result, (_, expected)) in results.iter().zip(commands) {
        assert_eq!(result["exitCode"], 0, "{result}");
        if let Some(expected) = expected {
            assert_eq!(result["stdout"], *expected);
        }
    }
    assert_eq!(
        upstream.load(std::sync::atomic::Ordering::Relaxed),
        commands.len()
    );
    assert!(listener.accept().now_or_never().is_none());
    client
        .delete(session)
        .send()
        .await
        .assert_status(StatusCode::NO_CONTENT);
    client
        .get("/v1/sessions")
        .send()
        .await
        .assert_json(json!({"sessions":[],"budget":{"memoryMiB":2304,"memoryInUseMiB":0,"sessionsInUse":0,"maxSessions":2}}))
        .await;
    requests.drain().await.unwrap();
    fixture.tasks.shutdown().await;
    auth.tasks.shutdown().await;
}

#[tokio::test]
async fn preconditions_wait_for_authenticated_single_delivery_and_guest_confirmation() {
    use crate::jail::delivery::Gate;
    use crate::preconditions::{
        HEADER, SESSION, WAITING,
        tests::{entry, header, required},
    };
    let mut fixture = crate::tests::Fixture::new().await;
    let mut claims = fixture.claims();
    claims["sub"] = json!(CONTROLLER);
    claims["aud"] = json!(["vm-runner-jail"]);
    let token = format!("Bearer {}", fixture.token(&claims, "ec"));
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("guest.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let guest = Arc::new(Guest::new(socket));
    let (gate, delivery) = Gate::new("session", required());
    let (endpoint, requests, state) = configured_endpoint(
        fixture.config.auth.clone(),
        CONTROLLER.into(),
        Arc::clone(&guest),
        Logins::new(Vec::new()),
        Some(gate),
    )
    .await
    .unwrap();
    let client = poem::test::TestClient::new(endpoint);
    let exp = jsonwebtoken::get_current_timestamp() + 120;
    let one = entry("one", exp);
    let two = entry("two", exp);
    let wire = header(&json!([one, two]));
    client
        .post("/preconditions")
        .header(SESSION, "session")
        .header(HEADER, &wire)
        .send()
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
    let client = client.default_header("Authorization", token);
    let waiting = client.get("/healthz").send().await;
    waiting.assert_status(StatusCode::SERVICE_UNAVAILABLE);
    waiting.assert_header(SESSION, "session");
    waiting.assert_text(WAITING).await;
    client
        .post("/exec")
        .body_json(&json!({"argv":["true"],"deadlineMs":1000}))
        .send()
        .await
        .assert_status(StatusCode::SERVICE_UNAVAILABLE);
    client
        .post("/preconditions")
        .header(SESSION, "another")
        .header(HEADER, &wire)
        .send()
        .await
        .assert_status(StatusCode::CONFLICT);
    client
        .post("/preconditions")
        .header(SESSION, "session")
        .header(HEADER, "invalid")
        .send()
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    let expired = client
        .post("/preconditions")
        .header(SESSION, "session")
        .header(HEADER, header(&json!([entry("one", exp - 115), two])))
        .send()
        .await;
    expired.assert_status(StatusCode::BAD_REQUEST);
    expired.assert_json(json!([{"name":"one","kind":"jwt","stage":"deliver","code":"expires_too_soon","retryable":true}])).await;
    let post = || {
        client
            .post("/preconditions")
            .header(SESSION, "session")
            .header(HEADER, &wire)
            .send()
    };
    let (response, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(post(), async {
            delivery.await.unwrap().write(dir.path()).await.unwrap()
        })
    })
    .await
    .unwrap();
    response.assert_status_is_ok();
    response.assert_text("").await;
    post().await.assert_status(StatusCode::CONFLICT);
    let drive = tokio::fs::read(dir.path().join("preconditions"))
        .await
        .unwrap();
    let expected = format!(
        "one {}\ntwo {}\n\n",
        one["value"].as_str().unwrap(),
        two["value"].as_str().unwrap()
    );
    assert!(drive.starts_with(expected.as_bytes()));
    assert_eq!(drive.len(), 4096);
    client
        .get("/healthz")
        .send()
        .await
        .assert_text("starting")
        .await;
    for (reply, missing) in [
        (json!({"ok":true}), json!([0, 1])),
        (json!({"ok":true,"preconditions":["one"]}), json!([1])),
        (json!({"ok":true,"preconditions":["two"]}), json!([0])),
    ] {
        let server = async {
            let (mut stream, frame) = request(listener.accept().await.unwrap().0).await;
            assert_eq!(frame, json!({"op":"ping"}));
            guest::write_frame(&mut stream, &reply).await.unwrap();
        };
        let names = ["one".to_owned(), "two".to_owned()];
        let ((), result) = tokio::join!(server, guest.ready_with(&names));
        let Err(GuestError::Preconditions(unconfirmed)) = result else {
            panic!("guest must confirm all files");
        };
        let log = dir.path().join("termination-log");
        crate::jail::delivery::report(&log, &unconfirmed).await;
        assert_eq!(
            tokio::fs::read_to_string(log).await.unwrap(),
            json!({"preconditions":missing}).to_string()
        );
        assert!(listener.accept().now_or_never().is_none());
    }
    state.mark_ready();
    let health = client.get("/healthz").send().await;
    health.assert_header(SESSION, "session");
    health.assert_text("ok").await;
    requests.drain().await.unwrap();
    fixture.tasks.shutdown().await;
}
