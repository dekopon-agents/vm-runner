use super::*;
use poem::{EndpointExt, IntoResponse};

#[tokio::test]
async fn a_caller_that_hangs_up_during_boot_never_reaches_the_jail() {
    let mut f = Fixture::new().await;
    let id = f.session();
    let hold = f.create_pause.acquire().await.unwrap();
    let (connected, caller) = Caller::connect();
    let command = exec();
    let headers = hyper::HeaderMap::new();
    let (result, ()) = tokio::join!(
        f.controller
            .submit(SUBJECT, &id, &command, &headers, &caller, Duration::ZERO),
        async {
            f.create_started.notified().await;
            drop(connected);
            drop(hold);
        }
    );
    assert!(matches!(
        result.unwrap(),
        ExecResponse::Complete(Json(ExecResult::NotExecuted(ref refused))) if refused.reason == "cancelled"
    ));
    assert_eq!(f.calls.load(Ordering::SeqCst), 0);
    assert!(f.controller.jobs.lock().unwrap().is_empty());
    assert!(matches!(
        f.controller.exec(SUBJECT, &id, &exec()).await.unwrap(),
        ExecResponse::Pending(_)
    ));
    assert_eq!(f.captured.lock().unwrap().len(), 2);
    f.tasks.shutdown().await;
}

#[tokio::test]
async fn a_caller_that_hangs_up_as_its_job_id_arrives_cancels_that_job_once() {
    let mut auth = crate::tests::Fixture::new().await;
    let (connected, caller) = Caller::connect();
    let connected = Arc::new(Mutex::new(Some(connected)));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let requests = Arc::clone(&seen);
    let jail = poem::endpoint::make(move |request: poem::Request| {
        let connected = Arc::clone(&connected);
        let requests = Arc::clone(&requests);
        async move {
            let path = request.uri().path().to_owned();
            if path == "/healthz" {
                return "ok".into_response();
            }
            requests.lock().unwrap().push(format!(
                "{} {} {}",
                request.method(),
                path,
                request.header("Authorization").unwrap()
            ));
            if path != "/exec" {
                return poem::web::Json(json!({"state":"cancelled"})).into_response();
            }
            // The 202 is on the wire before the hang-up, so only its body is still unread.
            let body = futures_util::stream::once(async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                drop(connected.lock().unwrap().take());
                Ok::<_, std::io::Error>(
                    json!({"outcome":"unknown","jobId":"remote-id"}).to_string(),
                )
            });
            poem::Response::builder()
                .status(poem::http::StatusCode::ACCEPTED)
                .body(poem::Body::from_bytes_stream(body))
        }
    });
    let mut claims = auth.claims();
    claims["sub"] = json!("system:serviceaccount:runner:controller");
    claims["aud"] = json!(["vm-runner-jail"]);
    let token = auth.token(&claims, "ec");
    let mut f = Fixture::with_jail(
        jail.map_to_response().boxed(),
        token.clone(),
        auth.config.auth.clone(),
    )
    .await;
    let id = f.session();
    let result = f
        .controller
        .submit(
            SUBJECT,
            &id,
            &exec(),
            &hyper::HeaderMap::new(),
            &caller,
            Duration::ZERO,
        )
        .await
        .unwrap();
    assert!(matches!(
        result,
        ExecResponse::Complete(Json(ExecResult::NotExecuted(ref refused))) if refused.reason == "cancelled"
    ));
    assert_eq!(
        *seen.lock().unwrap(),
        [
            format!("POST /exec Bearer {token}"),
            format!("DELETE /jobs/remote-id Bearer {token}")
        ]
    );
    assert!(f.controller.jobs.lock().unwrap().is_empty());
    f.tasks.shutdown().await;
    auth.tasks.shutdown().await;
}

#[tokio::test]
async fn a_caller_gone_before_a_received_job_id_is_read_still_cancels_that_job() {
    let mut auth = crate::tests::Fixture::new().await;
    let answered = Arc::new(tokio::sync::Notify::new());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (answering, requests) = (Arc::clone(&answered), Arc::clone(&seen));
    let jail = poem::endpoint::make_sync(move |request: poem::Request| {
        let path = request.uri().path().to_owned();
        if path == "/healthz" {
            return "ok".into_response();
        }
        requests
            .lock()
            .unwrap()
            .push(format!("{} {path}", request.method()));
        if path != "/exec" {
            return poem::web::Json(json!({"state":"cancelled"})).into_response();
        }
        answering.notify_one();
        poem::web::Json(json!({"outcome":"unknown","jobId":"remote-id"}))
            .with_status(poem::http::StatusCode::ACCEPTED)
            .into_response()
    });
    let mut claims = auth.claims();
    claims["sub"] = json!("system:serviceaccount:runner:controller");
    claims["aud"] = json!(["vm-runner-jail"]);
    let token = auth.token(&claims, "ec");
    let mut f = Fixture::with_jail(
        jail.map_to_response().boxed(),
        token,
        auth.config.auth.clone(),
    )
    .await;
    let id = f.session();
    let (connected, caller) = Caller::connect();
    let command = exec();
    let headers = hyper::HeaderMap::new();
    let mut submit =
        Box::pin(
            f.controller
                .submit(SUBJECT, &id, &command, &headers, &caller, Duration::ZERO),
        );
    tokio::select! {
        biased;
        () = answered.notified() => {}
        _ = &mut submit => panic!("the submit must still be waiting on the jail"),
    }
    // Nothing polls the submit while its 202 arrives, so it next runs with both events ready.
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(connected);
    assert!(matches!(
        submit.await.unwrap(),
        ExecResponse::Complete(Json(ExecResult::NotExecuted(ref refused))) if refused.reason == "cancelled"
    ));
    assert_eq!(
        *seen.lock().unwrap(),
        ["POST /exec", "DELETE /jobs/remote-id"]
    );
    assert!(f.controller.jobs.lock().unwrap().is_empty());
    f.tasks.shutdown().await;
    auth.tasks.shutdown().await;
}
