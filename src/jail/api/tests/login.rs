use super::*;
use crate::egress::{
    push::tests::{bearer, header},
    session::tests::MadeUp,
    tests::{EventServer, Proxy, answer},
};
use poem::{EndpointExt, endpoint::BoxEndpoint};
use tracing::{Dispatch, instrument::WithSubscriber};

const TOKEN: &str = "made-up-login-41c7";
const PUSH: &str = "x-dekopon-egress-push";
const PLACEHOLDER: &str = "Authorization: Bearer dekopon-placeholder.localhost\r\n";

fn observed(
    endpoint: impl Endpoint<Output = poem::Response> + 'static,
    dispatch: &Dispatch,
) -> BoxEndpoint<'static, poem::Response> {
    let dispatch = dispatch.clone();
    endpoint
        .around(move |endpoint, request| {
            let dispatch = dispatch.clone();
            async move { endpoint.call(request).with_subscriber(dispatch).await }
        })
        .boxed()
}

#[tokio::test]
async fn a_command_uses_a_login_that_reaches_the_upstream_and_nothing_else() {
    let server = EventServer::new().await;
    let logins = Logins::new(vec![format!("https://localhost:{}", server.port)]);
    let proxy = Proxy::with_logins(server.roots.clone(), server.port, logins.reader()).await;
    let mut auth = crate::tests::Fixture::new().await;
    let subject = "system:serviceaccount:runner:controller";
    let mut claims = auth.claims();
    claims["sub"] = json!(subject);
    claims["aud"] = json!(["vm-runner-jail"]);
    let jail_token = auth.token(&claims, "ec");
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("guest.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let (jail, requests, state) = endpoint(
        auth.config.auth.clone(),
        subject.into(),
        Arc::new(Guest::new(socket)),
        logins,
    )
    .await
    .unwrap();
    state.mark_ready();
    let mut f = crate::controller::proxy::tests::Fixture::with_jail(
        observed(jail, &proxy.dispatch),
        jail_token,
        auth.config.auth.clone(),
    )
    .await;
    f.reserve_as(SESSION);
    let client =
        poem::test::TestClient::new(observed(f.api_endpoint(&auth).await, &proxy.dispatch));
    let push = header(&bearer(TOKEN, "localhost", &json!(["/v1/messages"])));
    let exec = client
        .post("/v1/sessions/travel.default/exec")
        .header(
            "Authorization",
            format!("Bearer {}", auth.token(&auth.claims(), "ec")),
        )
        .header(PUSH, &push)
        .body_json(&json!({"argv":["claude","-p","hi"],"deadlineMs":25000}))
        .send();

    let guest = async {
        let (mut command, frame) = request(listener.accept().await.unwrap().0).await;
        let mut seen = frame.to_string();
        let mut stream = proxy
            .ask(server.port, "POST /v1/messages?beta=true", PLACEHOLDER)
            .await;
        let mut first = Vec::new();
        while !first.ends_with(b"event: one\n\n\r\n") {
            first.push(stream.read_u8().await.unwrap());
        }
        seen.push_str(&String::from_utf8(first).unwrap());
        server.resume.add_permits(1);
        let rest = answer(stream).await;
        assert!(rest.contains("event: two\n\n"), "{rest}");
        seen.push_str(&rest);
        for (target, headers) in [
            ("POST /v1/files", PLACEHOLDER),
            ("POST /v1/messages", ""),
            (
                "POST /v1/messages",
                "Authorization: Bearer somebody-else\r\n",
            ),
            ("POST /v1/messages", "x-api-key: somebody-else\r\n"),
        ] {
            let refused = answer(proxy.ask(server.port, target, headers).await).await;
            assert!(refused.starts_with("HTTP/1.1 403 "), "{target} {headers}");
            assert!(refused.ends_with("\r\n\r\negress refused: localhost"));
            seen.push_str(&refused);
        }
        guest::write_frame(
            &mut command,
            &json!({"outcome":"executed","exitCode":0,"stdout":seen,"stderr":"","truncated":false}),
        )
        .await
        .unwrap();
        seen
    };
    let (response, seen) =
        tokio::time::timeout(Duration::from_secs(20), async { tokio::join!(exec, guest) })
            .await
            .unwrap();
    response.assert_status_is_ok();
    let returned = format!("{:?}", response.0.headers());
    let returned = returned + &response.0.into_body().into_string().await.unwrap();
    assert!(returned.contains("event: two"));

    {
        let received = server.received.lock().unwrap();
        let [(target, headers)] = received.as_slice() else {
            panic!("one request, got {received:?}")
        };
        assert_eq!(target, "POST /v1/messages?beta=true");
        assert_eq!(headers["host"], format!("localhost:{}", server.port));
        let sent: Vec<_> = headers.get_all("authorization").iter().collect();
        assert_eq!(sent, [&format!("Bearer {TOKEN}")]);
    }
    requests.drain().await.unwrap();
    let (spans, telemetry) = proxy.finish_with_telemetry().await;
    let named = |name: &str| spans.iter().filter(|span| span.name == name).count();
    assert_eq!(
        named("vm_runner.exec"),
        2,
        "the controller's and the jail's"
    );
    let refused = Some(&"refused:credential".into());
    let refusals = spans
        .iter()
        .filter(|span| crate::tests::span_attribute(span, "egress.decision") == refused);
    assert_eq!(refusals.count(), 4);
    for (place, text) in [
        ("guest", &seen),
        ("caller", &returned),
        ("telemetry", &telemetry),
    ] {
        for secret in [TOKEN, &push] {
            assert!(!text.contains(secret), "{place} saw the login");
        }
    }
    f.tasks.shutdown().await;
    auth.tasks.shutdown().await;
}

#[tokio::test]
async fn the_jail_runs_a_command_whose_login_host_is_not_allowed_and_none_whose_login_names_no_paths()
 {
    let mut auth = crate::tests::Fixture::new().await;
    let mut claims = auth.claims();
    claims["sub"] = json!(CONTROLLER);
    claims["aud"] = json!(["vm-runner-jail"]);
    let token = auth.token(&claims, "ec");
    let (endpoint, requests, _state) = endpoint(
        auth.config.auth.clone(),
        CONTROLLER.into(),
        Arc::new(Guest::new("/absent.sock".into())),
        Logins::new(vec!["https://localhost".into()]),
    )
    .await
    .unwrap();
    let client = poem::test::TestClient::new(endpoint).default_header(SESSION_HEADER, SESSION);
    let exec = async |host: &str, paths: serde_json::Value| {
        client
            .post("/exec")
            .header("Authorization", format!("Bearer {token}"))
            .header(PUSH, header(&bearer(TOKEN, host, &paths)))
            .body_json(&json!({"argv":["true"],"deadlineMs":1000}))
            .send()
            .await
    };
    let response = exec("localhost", json!([])).await;
    response.assert_status(StatusCode::BAD_REQUEST);
    response
        .assert_text("egress push refused: a token names no paths")
        .await;
    // The absent guest leaves the started command's outcome unknown.
    exec("elsewhere.example", json!(["/"]))
        .await
        .assert_status(StatusCode::BAD_GATEWAY);
    requests.drain().await.unwrap();
    auth.tasks.shutdown().await;
}

const SITE_HEADER: &str = crate::preconditions::HEADER;

fn site_required() -> Requirements {
    serde_json::from_value(json!({
        "site":{"kind":"jwt","signIn":"/sessions/pass","cookie":"_site_session"},
        "down":{"kind":"jwt","signIn":"/down","cookie":"_site_session"},
        "silent":{"kind":"jwt","signIn":"/silent","cookie":"_site_session"},
        "echoes":{"kind":"jwt","signIn":"/echoes","cookie":"_site_session"},
        "stalls":{"kind":"jwt","signIn":"/stalls","cookie":"_site_session"},
    }))
    .unwrap()
}
fn brought(logins: &[(&str, &str, &str)]) -> String {
    let exp = jsonwebtoken::get_current_timestamp() + 200;
    let logins: Vec<_> = logins
        .iter()
        .map(|(name, person, origin)| {
            crate::preconditions::tests::entry_for(name, exp, &json!(origin), person)
        })
        .collect();
    crate::preconditions::tests::header(&json!(logins))
}

#[tokio::test]
async fn a_command_may_sign_its_vm_in_and_no_guest_trace_or_log_has_the_login_or_the_session() {
    let site = MadeUp::new().await;
    let origin = site.origin();
    let logins = Logins::new(Vec::new());
    let proxy = Proxy::with_logins(site.roots.clone(), site.port, logins.reader()).await;
    let mut auth = crate::tests::Fixture::new().await;
    let subject = "system:serviceaccount:runner:controller";
    let mut claims = auth.claims();
    claims["sub"] = json!(subject);
    claims["aud"] = json!(["vm-runner-jail"]);
    let jail_token = auth.token(&claims, "ec");
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("guest.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let mut required = site_required();
    let (jail, requests, state) = configured_endpoint(
        auth.config.auth.clone(),
        subject.into(),
        SESSION.into(),
        Arc::new(Guest::new(socket)),
        logins,
        Sites::new(site_required(), vec![origin.clone()]),
    )
    .await
    .unwrap();
    state.open(proxy.sign_ins());
    state.mark_ready();
    let mut f = crate::controller::proxy::tests::Fixture::with_jail(
        observed(jail, &proxy.dispatch),
        jail_token,
        auth.config.auth.clone(),
    )
    .await;
    required.0.retain(|(name, _)| name == "site");
    f.declare(required, vec![origin.clone()]);
    f.reserve_as(SESSION);
    let client =
        poem::test::TestClient::new(observed(f.api_endpoint(&auth).await, &proxy.dispatch))
            .default_header(
                "Authorization",
                format!("Bearer {}", auth.token(&auth.claims(), "ec")),
            );
    let command = async |header: Option<&str>| {
        let mut exec = client.post("/v1/sessions/travel.default/exec");
        if let Some(header) = header {
            exec = exec.header(SITE_HEADER, header);
        }
        let exec = exec.body_json(&json!({"argv":["browse"],"deadlineMs":20000}));
        exec.send()
            .await
            .0
            .into_body()
            .into_json::<serde_json::Value>()
            .await
            .unwrap()
    };
    // The command's own view of the site: everything it was given and everything it got back.
    let runs = async |header: Option<&str>, person: &str| {
        let guest = async {
            let (mut stream, frame) = request(listener.accept().await.unwrap().0).await;
            let ask = format!(
                "GET /home HTTP/1.1\r\nHost: localhost:{}\r\nConnection: close\r\n\r\n",
                site.port
            );
            let page = proxy.raw(site.port, ask.as_bytes()).await;
            let seen = format!("{frame}{}", String::from_utf8(page).unwrap());
            let reply = json!({"outcome":"executed","exitCode":0,"stdout":seen,"stderr":"","truncated":false});
            guest::write_frame(&mut stream, &reply).await.unwrap();
        };
        let (answer, ()) = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(command(header), guest)
        })
        .await
        .unwrap();
        let seen = answer["stdout"].as_str().unwrap().to_owned();
        assert!(seen.ends_with(&format!("hello {person}")), "{answer}");
        assert!(!seen.contains("secret-") && !seen.contains("eyJ"), "{seen}");
    };
    let refused = async |header: &str, failure: serde_json::Value| {
        let answer = command(Some(header)).await;
        assert_eq!(
            answer,
            json!({"outcome":"not_executed","reason":"precondition_failed","preconditions":[failure]})
        );
        assert!(
            listener.accept().now_or_never().is_none(),
            "no command may run"
        );
        assert_eq!(f.vms(), 1, "the VM stays");
    };
    let buyer = brought(&[("site", "buyer", &origin)]);
    runs(Some(&buyer), "buyer").await;
    assert_eq!(site.asked()[0].line, "POST /sessions/pass");
    runs(None, "buyer").await;
    refused(
        &buyer,
        json!({"name":"site","kind":"jwt","stage":"sign_in","code":"refused","retryable":false,
        "status":401,"message":"the login was already used"}),
    )
    .await;
    runs(None, "buyer").await;
    runs(Some(&brought(&[("site", "seller", &origin)])), "seller").await;
    refused(
        &brought(&[("down", "again", &origin)]),
        json!({"name":"down","kind":"jwt","stage":"sign_in","code":"refused","retryable":true,
        "status":503,"message":"back soon"}),
    )
    .await;
    refused(
        &brought(&[("echoes", "again", &origin)]),
        json!({"name":"echoes","kind":"jwt","stage":"sign_in","code":"refused","retryable":true,
        "status":500,"message":"{\"error\":\"no key for [login].\",\"sent\":\"Bearer [login]\"}"}),
    )
    .await;
    let asked = site.asked().len();
    refused(
        &brought(&[("site", "again", "https://elsewhere.example")]),
        json!({"name":"site","kind":"jwt","stage":"verify","code":"not_allowed","retryable":false,
        "message":"the login's aud must be one https origin that the profile opens"}),
    )
    .await;
    assert_eq!(site.asked().len(), asked, "nothing is sent");
    runs(None, "seller").await;

    requests.drain().await.unwrap();
    let (spans, telemetry) = proxy.finish_with_telemetry().await;
    let signs = spans
        .iter()
        .filter(|span| span.name == "precondition.sign_in");
    assert_eq!(signs.count(), 5);
    for secret in ["secret-", "eyJ", "already used", "back soon", &buyer] {
        assert!(!telemetry.contains(secret), "{secret}");
    }
    f.tasks.shutdown().await;
    auth.tasks.shutdown().await;
}

#[tokio::test]
async fn a_sign_in_takes_its_time_from_the_commands_limit_and_ends_with_its_caller() {
    let site = MadeUp::new().await;
    let origin = site.origin();
    let logins = Logins::new(Vec::new());
    let proxy = Proxy::with_logins(site.roots.clone(), site.port, logins.reader()).await;
    let mut auth = crate::tests::Fixture::new().await;
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("guest.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let (_endpoint, _requests, state) = configured_endpoint(
        auth.config.auth.clone(),
        CONTROLLER.into(),
        SESSION.into(),
        Arc::new(Guest::new(socket)),
        logins,
        Sites::new(site_required(), vec![origin.clone()]),
    )
    .await
    .unwrap();
    state.open(proxy.sign_ins());
    let run = async |logins: &[(&str, &str, &str)], deadline_ms: u32, caller: Caller| {
        let mut request = Request::default();
        let header = brought(logins).parse().unwrap();
        request.headers_mut().insert(SITE_HEADER, header);
        let logins = state.sites.brought(&request).unwrap();
        let input = ExecInput {
            argv: vec!["true".into()],
            stdin: None,
            deadline_ms,
        };
        state.run(input, &logins, &caller).await.unwrap()
    };
    let (_connected, caller) = Caller::connect();
    let all = [
        ("silent", "a", &*origin),
        ("down", "b", &origin),
        ("site", "c", &origin),
    ];
    let began = Instant::now();
    let Terminal::NotExecuted(refused) = run(&all, 1000, caller).await else {
        panic!("no command may run")
    };
    assert!((1000..5000).contains(&began.elapsed().as_millis()));
    let refused = serde_json::to_value(refused.preconditions).unwrap();
    assert_eq!(refused[0]["name"], "silent");
    for failure in refused.as_array().unwrap() {
        assert_eq!(failure["code"], "unreachable");
        assert_eq!(failure["retryable"], true);
    }
    assert_eq!(
        refused.as_array().unwrap().len(),
        3,
        "all of them are named"
    );

    let (connected, caller) = Caller::connect();
    let asked = site.asked().len();
    let hung_up = async {
        while site.asked().len() == asked {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        drop(connected);
    };
    let (ended, ()) = tokio::join!(run(&all[..1], 200_000, caller), hung_up);
    let Terminal::NotExecuted(ended) = ended else {
        panic!("no command may run")
    };
    assert_eq!(ended.reason, "cancelled");
    assert!(listener.accept().now_or_never().is_none());

    let (_connected, caller) = Caller::connect();
    let guest = async {
        let (_stream, frame) = request(listener.accept().await.unwrap().0).await;
        frame["deadlineMs"].as_u64().unwrap()
    };
    // This site answers at once and never ends its page.
    let last = [("stalls", "d", &*origin)];
    let left = tokio::select! {
        left = guest => left,
        _ = run(&last, 9000, caller) => panic!("the guest has not answered"),
    };
    assert!((5000..9000).contains(&left), "{left}");

    let input = ExecInput {
        argv: vec!["true".into()],
        stdin: None,
        deadline_ms: 1000,
    };
    let refused = state.dispatch(input, 0).await.err().unwrap();
    assert_eq!(refused.reason, "still_starting");
    let message = refused.message.unwrap();
    assert!(
        message.ends_with("send the command again without it"),
        "{message}"
    );
    assert!(
        listener.accept().now_or_never().is_none(),
        "no program may start"
    );
    proxy.finish_with_telemetry().await;
    auth.tasks.shutdown().await;
}

#[tokio::test]
async fn a_jail_does_nothing_for_a_command_or_copy_that_was_meant_for_another_vm() {
    let site = MadeUp::new().await;
    let origin = site.origin();
    let logins = Logins::new(Vec::new());
    let proxy = Proxy::with_logins(site.roots.clone(), site.port, logins.reader()).await;
    let mut auth = crate::tests::Fixture::new().await;
    let mut claims = auth.claims();
    claims["sub"] = json!("system:serviceaccount:runner:controller");
    claims["aud"] = json!(["vm-runner-jail"]);
    let token = auth.token(&claims, "ec");
    let dir = tempfile::tempdir().unwrap();
    let mut jails = Vec::new();
    for session in [SESSION, "01960000-0000-7000-8000-000000000002"] {
        let socket = dir.path().join(session);
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let (jail, _requests, state) = configured_endpoint(
            auth.config.auth.clone(),
            "system:serviceaccount:runner:controller".into(),
            session.into(),
            Arc::new(Guest::new(socket)),
            Logins::new(Vec::new()),
            Sites::new(site_required(), vec![origin.clone()]),
        )
        .await
        .unwrap();
        state.open(proxy.sign_ins());
        state.mark_ready();
        jails.push((jail, listener));
    }
    let [(own, guest), (other, others_guest)] = <[_; 2]>::try_from(jails).ok().unwrap();
    // Which jail has the VM's address by the time of its health check, and of what follows it.
    let taken = Arc::new([AtomicBool::new(true), AtomicBool::new(true)]);
    let now = Arc::clone(&taken);
    let (own, other) = (Arc::new(own), Arc::new(other));
    let address = poem::endpoint::make(move |request: Request| {
        let step = usize::from(request.uri().path() != "/healthz");
        let taken = now[step].load(std::sync::atomic::Ordering::SeqCst);
        let (own, other) = (Arc::clone(&own), Arc::clone(&other));
        async move {
            match taken {
                true => other.get_response(request).await,
                false => own.get_response(request).await,
            }
        }
    });
    let mut f = crate::controller::proxy::tests::Fixture::with_jail(
        address.boxed(),
        token,
        auth.config.auth.clone(),
    )
    .await;
    let mut required = site_required();
    required.0.retain(|(name, _)| name == "site");
    f.declare(required, vec![origin.clone()]);
    f.reserve_as(SESSION);
    let client = poem::test::TestClient::new(f.api_endpoint(&auth).await).default_header(
        "Authorization",
        format!("Bearer {}", auth.token(&auth.claims(), "ec")),
    );
    let login = brought(&[("site", "buyer", &origin)]);
    let command = || {
        let exec = client.post("/v1/sessions/travel.default/exec");
        let exec = exec.header(SITE_HEADER, &login);
        exec.body_json(&json!({"argv":["browse"],"deadlineMs":20000}))
            .send()
    };
    let refused = async |response: poem::test::TestResponse| {
        response.assert_status(StatusCode::BAD_GATEWAY);
        response
            .assert_json(json!({"outcome":"not_executed","reason":"runner_failed",
                "message":"another VM answered at this VM's address, so nothing was done and a login was not used; send it again"}))
            .await;
        assert!(site.asked().is_empty(), "the login was spent");
        assert!(others_guest.accept().now_or_never().is_none());
        assert_eq!(f.vms(), 1, "the VM stays");
    };
    let copy = async |method: poem::http::Method| {
        let copy = client.request(method, "/v1/sessions/travel.default/files?path=cart.csv");
        copy.header("Content-Length", 0).send().await
    };
    refused(command().await).await;
    taken[0].store(false, std::sync::atomic::Ordering::SeqCst);
    refused(command().await).await;
    refused(copy(poem::http::Method::GET).await).await;
    refused(copy(poem::http::Method::PUT).await).await;

    taken[1].store(false, std::sync::atomic::Ordering::SeqCst);
    let runs = async {
        let (mut stream, _frame) = request(guest.accept().await.unwrap().0).await;
        let reply =
            json!({"outcome":"executed","exitCode":0,"stdout":"","stderr":"","truncated":false});
        guest::write_frame(&mut stream, &reply).await.unwrap();
    };
    let (ran, ()) = tokio::join!(command(), runs);
    ran.assert_status_is_ok();
    assert_eq!(site.asked().len(), 1);
    f.tasks.shutdown().await;
    auth.tasks.shutdown().await;
}
