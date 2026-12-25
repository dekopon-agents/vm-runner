use super::*;
use crate::preconditions::{
    HEADER,
    tests::{entry, entry_for, header, required},
};
use poem::{EndpointExt, IntoResponse, http::StatusCode, test::TestClient};
use std::io::{Read, Seek};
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
    f.declare(required(), vec!["https://site.example".into()]);
    let config = Arc::get_mut(&mut Arc::get_mut(&mut f.controller).unwrap().config).unwrap();
    let jails = config.jails.as_mut().unwrap();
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
        (
            json!([
                entry_for("one", now + 120, &json!("https://elsewhere.example"), "one"),
                entry("two", now + 5)
            ]),
            ("one", "not_allowed", false),
            ("two", "expires_too_soon", true),
        ),
    ] {
        let url = format!("/v1/sessions/{VM}/exec");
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
        let failures = [first,second].map(|(name,code,retryable)| {
            let mut failure = json!({"name":name,"kind":"jwt","stage":"verify","code":code,"retryable":retryable});
            if code == "not_allowed" {
                failure["message"] = json!("the login's aud must be one https origin that the profile opens");
            }
            failure
        });
        response.assert_json(json!({"outcome":"not_executed","reason":"precondition_failed","preconditions":failures})).await;
        assert!(f.controller.sessions.lock().unwrap().is_empty());
        assert!(f.captured.lock().unwrap().is_empty());
        assert_eq!(f.calls.load(Ordering::SeqCst), 0);
    }
    let lines = records(file);
    assert_eq!(lines.matches("preconditions failed").count(), 3);
    for code in ["expires_too_soon", "missing", "duplicate", "undeclared"] {
        assert!(lines.contains(code), "{code}");
    }
    assert!(!lines.contains(one["value"].as_str().unwrap()));
    f.tasks.shutdown().await;
    auth.tasks.shutdown().await;
}

#[tokio::test]
async fn logins_go_with_the_command_and_a_vm_whose_sign_in_failed_stays() {
    let mut auth = crate::tests::Fixture::new().await;
    let mut claims = auth.claims();
    claims["sub"] = json!("system:serviceaccount:runner:controller");
    claims["aud"] = json!(["vm-runner-jail"]);
    let (dispatch, file) = capture();
    let came = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&came);
    let failure = json!({"name":"two","kind":"jwt","stage":"sign_in","code":"refused","retryable":true,
        "status":502,"message":"the site's own words"});
    let refused = json!({"outcome":"not_executed","reason":"precondition_failed","truncated":false,"preconditions":[failure]});
    let jail = poem::endpoint::make(move |request: poem::Request| {
        let logins: Vec<_> = request.headers().get_all(HEADER).iter().cloned().collect();
        let response = match request.uri().path() {
            "/healthz" => {
                assert!(logins.is_empty());
                "ok".into_response()
            }
            "/exec" => {
                let mut seen = seen.lock().unwrap();
                seen.push(logins);
                match seen.len() {
                    1 => poem::web::Json(refused.clone()).into_response(),
                    _ => poem::web::Json(json!({"outcome":"executed","exitCode":0,"stdout":"","stderr":"","truncated":false,"timedOut":false})).into_response(),
                }
            }
            path => panic!("unexpected jail request: {path}"),
        };
        async move { response }
    });
    let mut f = Fixture::with_jail(
        jail.map_to_response().boxed(),
        auth.token(&claims, "ec"),
        auth.config.auth.clone(),
    )
    .await;
    configure(&mut f);
    let client = TestClient::new(f.api_endpoint(&auth).await).default_header(
        "Authorization",
        format!("Bearer {}", auth.token(&auth.claims(), "ec")),
    );
    let expiry = now() + 180;
    let entries = json!([entry("one", expiry), entry("two", expiry)]);
    let all = header(&entries);
    // A running VM's jail judges what a command brings, whatever it is.
    for (index, given) in [vec![all.as_str()], vec![], vec!["v1.e30"], vec!["a", "b"]]
        .into_iter()
        .enumerate()
    {
        let mut command = client.post(format!("/v1/sessions/{VM}/exec"));
        for value in &given {
            command = command.header(HEADER, *value);
        }
        let response = command
            .body_json(&exec())
            .send()
            .with_subscriber(dispatch.clone())
            .await;
        response.assert_status_is_ok();
        if index == 0 {
            response
                .assert_json(json!({"outcome":"not_executed","reason":"precondition_failed","preconditions":[failure]}))
                .await;
        } else {
            response.assert_json(json!({"outcome":"executed","exitCode":0,"stdout":"","stderr":"","truncated":false,"timedOut":false})).await;
        }
        let came = came.lock().unwrap();
        assert_eq!(came.len(), index + 1);
        assert_eq!(came[index], given);
        assert!(came[index].iter().all(|value| !value.is_empty()));
    }
    {
        let captured = f.captured.lock().unwrap();
        assert_eq!(captured.len(), 2, "one pod and one Secret");
        assert!(!captured[0].to_string().contains("models-tls"));
        let bytes = STANDARD
            .decode(captured[1]["data"]["config.json"].as_str().unwrap())
            .unwrap();
        let config: Config = serde_json::from_slice(&bytes).unwrap();
        assert!(config.jails.unwrap().models.is_none());
        let site = config.profiles.0[0].1.preconditions.get("one").unwrap();
        assert_eq!(
            (&*site.sign_in, &*site.cookie),
            ("/sessions/pass", "_site_session")
        );
        let telemetry = records(file);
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
        for secret in [&all, "the site's own words"] {
            assert!(!records.contains(secret));
        }
        for entry in entries.as_array().unwrap() {
            assert!(!records.contains(entry["value"].as_str().unwrap()));
        }
    }
    f.tasks.shutdown().await;
    auth.tasks.shutdown().await;
}

#[tokio::test]
async fn an_unconfigured_profile_ignores_even_a_malformed_precondition_header() {
    let mut f = Fixture::new().await;
    let mut auth = crate::tests::Fixture::new().await;
    let (dispatch, file) = capture();
    let client = TestClient::new(f.api_endpoint(&auth).await);
    let response = client
        .post(format!("/v1/sessions/{VM}/exec"))
        .header(
            "Authorization",
            format!("Bearer {}", auth.token(&auth.claims(), "ec")),
        )
        .header(HEADER, "invalid")
        .body_json(&exec())
        .send()
        .with_subscriber(dispatch)
        .await;
    response.assert_status_is_ok();
    auth.tasks.shutdown().await;
    assert_eq!(records(file).matches("unused preconditions").count(), 1);
    assert_eq!(f.calls.load(Ordering::SeqCst), 1);
    f.tasks.shutdown().await;
}

#[tokio::test]
async fn preconditions_require_objects_and_collect_independent_faults_before_pod_creation() {
    let mut auth = crate::tests::Fixture::new().await;
    let mut f = Fixture::new().await;
    configure(&mut f);
    let client = TestClient::new(f.api_endpoint(&auth).await).default_header(
        "Authorization",
        format!("Bearer {}", auth.token(&auth.claims(), "ec")),
    );
    let now = now();
    let exp = now + 120;
    let one = entry("one", exp);
    let two = entry("two", exp);
    let mut claims = one.clone();
    claims["value"] = json!(format!(
        "{}.{}.AA",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256"}"#),
        URL_SAFE_NO_PAD.encode(json!([exp, now]).to_string())
    ));
    let mut partial = entry("one", now + 25);
    partial.as_object_mut().unwrap().remove("id");
    partial["kind"] = json!("other");
    for (bad, expected) in [
        (
            json!(["one", "jwt", one["value"], one["id"], exp]),
            vec![("", "malformed"), ("one", "missing")],
        ),
        (claims, vec![("one", "malformed")]),
        (
            partial,
            vec![
                ("one", "malformed"),
                ("one", "wrong_kind"),
                ("one", "expires_too_soon"),
            ],
        ),
    ] {
        let response = client
            .post(format!("/v1/sessions/{VM}/exec"))
            .header(HEADER, header(&json!([bad, two])))
            .body_json(&exec())
            .send()
            .await;
        response.assert_status_is_ok();
        assert!(f.captured.lock().unwrap().is_empty());
        let failures: Vec<_> = expected.into_iter().map(|(name,code)| json!({
            "name":name,"kind":"jwt","stage":"verify","code":code,"retryable":code=="expires_too_soon"
        })).collect();
        response.assert_json(json!({"outcome":"not_executed","reason":"precondition_failed","preconditions":failures})).await;
        assert!(f.controller.sessions.lock().unwrap().is_empty());
    }
    f.tasks.shutdown().await;
    auth.tasks.shutdown().await;
}

#[tokio::test]
async fn a_copy_in_that_would_need_a_login_to_start_its_vm_starts_nothing_and_names_the_way() {
    let mut auth = crate::tests::Fixture::new().await;
    let mut f = Fixture::new().await;
    configure(&mut f);
    let client = TestClient::new(f.api_endpoint(&auth).await).default_header(
        "Authorization",
        format!("Bearer {}", auth.token(&auth.claims(), "ec")),
    );
    let put = async || {
        client
            .put(format!("/v1/sessions/{VM}/files?path=cart.csv"))
            .header("Content-Length", 4)
            .body("cart")
            .send()
            .await
    };
    for reserved in [false, true] {
        if reserved {
            f.reserved("default");
        }
        let refused = put().await;
        refused.assert_status(StatusCode::CONFLICT);
        refused
            .assert_json(json!({"outcome":"not_executed","reason":"needs_command",
                "message":"this VM needs a login to start and a copy cannot carry one; run a command in it first, then copy"}))
            .await;
        assert_eq!(
            f.controller.sessions.lock().unwrap().len(),
            usize::from(reserved)
        );
        assert!(f.captured.lock().unwrap().is_empty());
    }
    f.tasks.shutdown().await;
    auth.tasks.shutdown().await;
}
