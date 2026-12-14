use super::*;
use crate::egress::{
    push::tests::{bearer, header},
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
    let client =
        poem::test::TestClient::new(observed(f.api_endpoint(&auth).await, &proxy.dispatch));
    let push = header(&bearer(TOKEN, "localhost", &json!(["/v1/messages"])));
    let exec = client
        .post(format!("/v1/sessions/{}/exec", f.session()))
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
    state.drain().await.unwrap();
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
    let (endpoint, requests, state) = endpoint(
        auth.config.auth.clone(),
        CONTROLLER.into(),
        Arc::new(Guest::new("/absent.sock".into())),
        Logins::new(vec!["https://localhost".into()]),
    )
    .await
    .unwrap();
    let client = poem::test::TestClient::new(endpoint);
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
    assert!(state.jobs.lock().unwrap().entries.is_empty());
    // The absent guest leaves the started command's outcome unknown.
    exec("elsewhere.example", json!(["/"]))
        .await
        .assert_status(StatusCode::ACCEPTED);
    assert_eq!(state.jobs.lock().unwrap().entries.len(), 1);
    requests.drain().await.unwrap();
    state.drain().await.unwrap();
    auth.tasks.shutdown().await;
}
