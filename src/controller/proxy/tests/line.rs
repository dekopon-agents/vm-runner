use super::{
    super::super::line::{Line, WAITING},
    *,
};
use poem::{
    EndpointExt, IntoResponse,
    http::StatusCode,
    test::{TestClient, TestResponse},
};
use tokio::{sync::Semaphore, task::JoinHandle};
use tracing::{Dispatch, instrument::WithSubscriber};

const HELD_MS: i64 = 300;
const JOB: &str = "job";
const HELD: &str = "held";

#[derive(Default)]
struct Jail {
    ran: Mutex<Vec<String>>,
    // The first request for each of these paths waits for the read gate; later ones answer at once.
    hold_first: Mutex<HashSet<&'static str>>,
    // Once set, a job answers its result, and a cancel says it had finished.
    job_done: std::sync::atomic::AtomicBool,
}
struct Stack {
    f: Fixture,
    auth: crate::tests::Fixture,
    client: Arc<TestClient<poem::endpoint::BoxEndpoint<'static, poem::Response>>>,
    jail: Arc<Jail>,
    gate: Arc<Semaphore>,
    read_gate: Arc<Semaphore>,
}
impl Stack {
    async fn new() -> Self {
        let auth = crate::tests::Fixture::new().await;
        let mut claims = auth.claims();
        claims["sub"] = json!("system:serviceaccount:runner:controller");
        claims["aud"] = json!(["vm-runner-jail"]);
        let jail = Arc::new(Jail::default());
        let gate = Arc::new(Semaphore::new(0));
        let read_gate = Arc::new(Semaphore::new(0));
        let (state, opened) = (Arc::clone(&jail), Arc::clone(&gate));
        let reads_opened = Arc::clone(&read_gate);
        let endpoint = poem::endpoint::make(move |mut request: poem::Request| {
            let (jail, gate) = (Arc::clone(&state), Arc::clone(&opened));
            let read_gate = Arc::clone(&reads_opened);
            async move {
                let path = request.uri().path().to_owned();
                if path == "/healthz" {
                    return "ok".into_response();
                }
                if request.method() == poem::http::Method::DELETE {
                    let done = jail.job_done.load(Ordering::SeqCst);
                    let state = if done { "finished" } else { "cancelled" };
                    return poem::web::Json(json!({"state":state})).into_response();
                }
                let held = jail.hold_first.lock().unwrap().take(path.as_str());
                if held.is_some() {
                    read_gate.acquire().await.unwrap().forget();
                }
                match path.as_str() {
                    "/exec" => {
                        let body: Value = request.take_body().into_json().await.unwrap();
                        let command = body["argv"][0].as_str().unwrap().to_owned();
                        jail.ran.lock().unwrap().push(command.clone());
                        if command == JOB {
                            return poem::web::Json(json!({"outcome":"unknown","jobId":"remote"}))
                                .with_status(StatusCode::ACCEPTED)
                                .into_response();
                        }
                        if command == HELD {
                            gate.acquire().await.unwrap().forget();
                        }
                        poem::web::Json(json!({"outcome":"executed","exitCode":0,"stdout":command,"stderr":"","truncated":false}))
                            .into_response()
                    }
                    "/artifacts" => poem::web::Json(json!([])).into_response(),
                    "/artifacts/file" => poem::Response::builder()
                        .header("sha256", "a".repeat(64))
                        .header("Content-Length", 6)
                        .body("abcdef"),
                    _ if jail.job_done.load(Ordering::SeqCst) => poem::web::Json(
                        json!({"outcome":"executed","exitCode":0,"stdout":JOB,"stderr":"","truncated":false}),
                    )
                    .into_response(),
                    _ => poem::web::Json(json!({"state":"running"})).into_response(),
                }
            }
        });
        let f = Fixture::with_jail(
            endpoint.map_to_response().boxed(),
            auth.token(&claims, "ec"),
            auth.config.auth.clone(),
        )
        .await;
        let token = auth.token(&auth.claims(), "ec");
        let client = TestClient::new(f.api_endpoint(&auth).await)
            .default_header("Authorization", format!("Bearer {token}"));
        Self {
            f,
            auth,
            client: Arc::new(client),
            jail,
            gate,
            read_gate,
        }
    }
    fn line(&self, id: &str) -> Arc<Line> {
        self.f.controller.session(SUBJECT, id).unwrap().1.line
    }
    fn command_in(&self, dispatch: Dispatch, id: &str, command: &str) -> JoinHandle<TestResponse> {
        let client = Arc::clone(&self.client);
        let path = format!("/v1/sessions/{id}/exec");
        let body = json!({"argv":[command],"deadlineMs":1000});
        tokio::spawn(
            async move { client.post(path).body_json(&body).send().await }
                .with_subscriber(dispatch),
        )
    }
    fn command(&self, id: &str, command: &str) -> JoinHandle<TestResponse> {
        self.command_in(Dispatch::none(), id, command)
    }
    fn get(&self, path: String, prefer: &'static str) -> JoinHandle<TestResponse> {
        let client = Arc::clone(&self.client);
        tokio::spawn(async move { client.get(path).header("Prefer", prefer).send().await })
    }
    fn delete(&self, path: String) -> JoinHandle<TestResponse> {
        let client = Arc::clone(&self.client);
        tokio::spawn(async move { client.delete(path).send().await })
    }
    fn close(&self, id: &str) -> JoinHandle<TestResponse> {
        self.delete(format!("/v1/sessions/{id}"))
    }
    async fn job(&self, id: &str) -> String {
        let response = answer(self.command(id, JOB)).await;
        response.assert_status(StatusCode::ACCEPTED);
        let body = response.json().await;
        body.value().object().get("jobId").string().to_owned()
    }
    fn ran(&self) -> Vec<String> {
        self.jail.ran.lock().unwrap().clone()
    }
    async fn stop(mut self) {
        self.f.tasks.shutdown().await;
        self.auth.tasks.shutdown().await;
    }
}
async fn until(ready: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !ready() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the awaited state never came");
}
async fn answer(request: JoinHandle<TestResponse>) -> TestResponse {
    tokio::time::timeout(Duration::from_secs(5), request)
        .await
        .expect("the request waited on something it must not wait for")
        .unwrap()
}
async fn executed(request: JoinHandle<TestResponse>, command: &str) {
    let response = answer(request).await;
    response.assert_status_is_ok();
    response
        .assert_json(json!({"outcome":"executed","exitCode":0,"stdout":command,"stderr":"","truncated":false}))
        .await;
}
async fn refused_with(request: JoinHandle<TestResponse>, reason: &str) {
    let response = answer(request).await;
    response.assert_status_is_ok();
    response
        .assert_json(json!({"outcome":"not_executed","reason":reason,"truncated":false}))
        .await;
}
struct Trace {
    exporter: opentelemetry_sdk::trace::InMemorySpanExporter,
    _provider: opentelemetry_sdk::trace::SdkTracerProvider,
    dispatch: Dispatch,
}
impl Trace {
    fn new() -> Self {
        use opentelemetry::trace::TracerProvider;
        use tracing_subscriber::layer::SubscriberExt;
        let exporter = opentelemetry_sdk::trace::InMemorySpanExporter::default();
        let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
            .with_simple_exporter(exporter.clone())
            .build();
        let dispatch = Dispatch::new(
            tracing_subscriber::registry()
                .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("line"))),
        );
        Self {
            exporter,
            _provider: provider,
            dispatch,
        }
    }
    fn lane_wait_ms(&self) -> i64 {
        let spans = self.exporter.get_finished_spans().unwrap();
        let [span] = spans
            .iter()
            .filter(|span| span.name == "vm_runner.exec")
            .collect::<Vec<_>>()[..]
        else {
            panic!("one exec span: {spans:?}")
        };
        match crate::tests::span_attribute(span, "vm_runner.exec.lane_wait_ms") {
            Some(opentelemetry::Value::I64(value)) => *value,
            other => panic!("no lane wait: {other:?}"),
        }
    }
}

#[tokio::test]
async fn one_vm_that_never_starts_delays_no_command_or_close_on_another() {
    let s = Stack::new().await;
    let (a, b) = (s.f.session(), s.f.named_session(Some("b")));
    s.f.unplaced
        .lock()
        .unwrap()
        .insert(format!("vm-runner-{a}"));
    let starting = s.command(&a, "a");
    until(|| s.f.captured.lock().unwrap().len() == 2).await;

    executed(s.command(&b, "b"), "b").await;
    answer(s.close(&b))
        .await
        .assert_status(StatusCode::NO_CONTENT);

    assert!(!starting.is_finished() && s.line(&a).is_starting());
    assert_eq!(s.ran(), ["b"]);
    answer(s.close(&a))
        .await
        .assert_status(StatusCode::NO_CONTENT);
    refused_with(starting, "boot_failure").await;
    assert!(s.f.pods.lock().unwrap().is_empty());
    assert!(s.f.controller.sessions.lock().unwrap().is_empty());
    s.stop().await;
}

#[tokio::test]
async fn two_commands_on_one_vm_run_in_order_and_each_span_carries_its_own_wait() {
    let s = Stack::new().await;
    let id = s.f.session();
    let (first, second) = (Trace::new(), Trace::new());
    let ahead = s.command_in(first.dispatch.clone(), &id, HELD);
    until(|| s.ran() == [HELD]).await;
    let behind = s.command_in(second.dispatch.clone(), &id, "second");
    tokio::time::sleep(Duration::from_millis(HELD_MS as u64 + 50)).await;
    assert_eq!(s.ran(), [HELD]);
    s.gate.add_permits(1);
    executed(ahead, HELD).await;
    executed(behind, "second").await;
    assert_eq!(s.ran(), [HELD, "second"]);
    assert!((0..HELD_MS).contains(&first.lane_wait_ms()));
    assert!(second.lane_wait_ms() >= HELD_MS);
    s.stop().await;
}

#[tokio::test]
async fn a_command_that_waits_for_admission_carries_that_wait_too() {
    let s = Stack::new().await;
    let id = s.f.session();
    let trace = Trace::new();
    let work = s.f.controller.flights.admission(&poem::http::Method::POST);
    let every = u32::try_from(work.available_permits()).unwrap();
    let busy = work.acquire_many(every).await.unwrap();
    let command = s.command_in(trace.dispatch.clone(), &id, "late");
    tokio::time::sleep(Duration::from_millis(HELD_MS as u64 + 50)).await;
    drop(busy);
    executed(command, "late").await;
    assert!(trace.lane_wait_ms() >= HELD_MS);
    s.stop().await;
}

#[tokio::test]
async fn a_caller_that_hangs_up_during_a_start_frees_the_line_and_the_next_command_joins_that_start()
 {
    let s = Stack::new().await;
    let id = s.f.session();
    let line = s.line(&id);
    s.f.unplaced
        .lock()
        .unwrap()
        .insert(format!("vm-runner-{id}"));
    let gone = s.command(&id, "gone");
    until(|| s.f.captured.lock().unwrap().len() == 2).await;
    assert!(!line.is_free());
    gone.abort();
    until(|| line.is_free()).await;
    assert!(line.is_starting());
    let drain = s.f.controller.flights.drain();
    assert!(futures_util::poll!(std::pin::pin!(drain)).is_pending());

    let trace = Trace::new();
    let next = s.command_in(trace.dispatch.clone(), &id, "next");
    tokio::time::sleep(Duration::from_millis(HELD_MS as u64 + 50)).await;
    assert!(line.is_starting() && !next.is_finished());
    s.f.unplaced.lock().unwrap().clear();
    executed(next, "next").await;
    assert_eq!(s.ran(), ["next"]);
    assert_eq!(s.f.captured.lock().unwrap().len(), 2, "one pod, one Secret");
    assert_eq!(
        s.f.patches.load(Ordering::SeqCst),
        1,
        "only the command that ran refreshes the VM's activity"
    );
    assert!(trace.lane_wait_ms() >= HELD_MS);
    tokio::time::timeout(Duration::from_secs(5), s.f.controller.flights.drain())
        .await
        .unwrap()
        .unwrap();
    s.stop().await;
}

#[tokio::test]
async fn a_close_during_a_pod_create_waits_for_it_and_leaves_no_pod_behind() {
    let s = Stack::new().await;
    let id = s.f.session();
    let hold = s.f.create_pause.acquire().await.unwrap();
    let starting = s.command(&id, "a");
    s.f.create_started.notified().await;
    let close = s.close(&id);
    until(|| s.f.controller.sessions.lock().unwrap()[&id].is_retiring()).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!close.is_finished());
    assert!(s.f.controller.sessions.lock().unwrap().contains_key(&id));
    drop(hold);
    answer(close).await.assert_status(StatusCode::NO_CONTENT);
    refused_with(starting, "boot_failure").await;
    assert!(s.f.pods.lock().unwrap().is_empty());
    assert!(s.f.controller.sessions.lock().unwrap().is_empty());
    assert!(s.ran().is_empty());
    s.stop().await;
}

#[tokio::test]
async fn a_close_deletes_a_warm_vm_and_its_job_while_the_next_commands_kubernetes_call_is_stalled()
{
    for call in ["GET", "PATCH"] {
        let s = Stack::new().await;
        let id = s.f.session();
        let job = s.job(&id).await;
        *s.f.kube_stall.lock().unwrap() = Some((call, "pods"));
        let stalled = s.command(&id, "stalled");
        until(|| s.f.kube_stall.lock().unwrap().is_none()).await;

        answer(s.close(&id))
            .await
            .assert_status(StatusCode::NO_CONTENT);
        assert!(s.f.pods.lock().unwrap().is_empty(), "{call}");
        assert!(s.f.controller.sessions.lock().unwrap().is_empty());
        match call {
            "GET" => refused_with(stalled, "boot_failure").await,
            _ => answer(stalled).await.assert_status(StatusCode::NOT_FOUND),
        }
        answer(s.get(format!("/v1/jobs/{job}"), ""))
            .await
            .assert_status(StatusCode::NOT_FOUND);
        assert_eq!(s.ran(), [JOB]);
        s.stop().await;
    }
}

#[tokio::test]
async fn a_close_interrupts_a_start_at_its_secret_create_and_does_not_wait_for_a_failed_starts_cleanup()
 {
    for (call, resource) in [("POST", "secrets"), ("DELETE", "pods")] {
        let s = Stack::new().await;
        let id = s.f.session();
        *s.f.pod_status.lock().unwrap() = Some(json!({"phase":"Failed"}));
        *s.f.kube_stall.lock().unwrap() = Some((call, resource));
        let starting = s.command(&id, "a");
        until(|| s.f.kube_stall.lock().unwrap().is_none()).await;
        assert_eq!(s.f.pods.lock().unwrap().len(), 1);

        answer(s.close(&id))
            .await
            .assert_status(StatusCode::NO_CONTENT);
        assert!(s.f.pods.lock().unwrap().is_empty(), "{call} {resource}");
        assert!(s.f.controller.sessions.lock().unwrap().is_empty());
        if call == "POST" {
            refused_with(starting, "boot_failure").await;
        } else {
            starting.abort();
        }
        assert!(s.ran().is_empty());
        s.stop().await;
    }
}

#[tokio::test]
async fn a_caller_that_hangs_up_while_its_vms_activity_update_is_stalled_frees_the_line() {
    let s = Stack::new().await;
    let id = s.f.session();
    executed(s.command(&id, "boot"), "boot").await;
    *s.f.kube_stall.lock().unwrap() = Some(("PATCH", "pods"));
    let gone = s.command(&id, "gone");
    until(|| s.f.kube_stall.lock().unwrap().is_none()).await;
    gone.abort();
    executed(s.command(&id, "next"), "next").await;
    assert_eq!(s.ran(), ["boot", "next"]);
    s.stop().await;
}

#[tokio::test]
async fn a_close_that_outlasts_its_limit_on_a_pod_create_keeps_the_entry_until_the_pod_is_gone() {
    let s = Stack::new().await;
    let id = s.f.session();
    let hold = s.f.create_pause.acquire().await.unwrap();
    let controller = Arc::clone(&s.f.controller);
    let session = id.clone();
    let starting = tokio::spawn(async move { controller.exec(SUBJECT, &session, &exec()).await });
    s.f.create_started.notified().await;
    tokio::time::pause();
    assert!(matches!(
        s.f.controller.close(SUBJECT, &id).await,
        Err(CloseError::Timeout)
    ));
    tokio::time::resume();
    s.f.controller.reap(now()).await;
    assert!(s.f.controller.sessions.lock().unwrap().contains_key(&id));
    drop(hold);
    assert!(matches!(
        starting.await.unwrap().unwrap(),
        ExecResponse::Complete(Json(ExecResult::NotExecuted(ref refused))) if refused.reason == "boot_failure"
    ));
    s.f.controller.reap(now()).await;
    assert!(s.f.pods.lock().unwrap().is_empty());
    assert!(s.f.controller.sessions.lock().unwrap().is_empty());
    s.stop().await;
}

#[tokio::test]
async fn a_close_ends_the_running_command_and_the_ones_in_line_behind_it() {
    let s = Stack::new().await;
    let id = s.f.session();
    let running = s.command(&id, HELD);
    until(|| s.ran() == [HELD]).await;
    let waiting = s.command(&id, "waiting");
    tokio::time::sleep(Duration::from_millis(50)).await;
    answer(s.close(&id))
        .await
        .assert_status(StatusCode::NO_CONTENT);
    for command in [running, waiting] {
        answer(command).await.assert_status(StatusCode::NOT_FOUND);
    }
    assert_eq!(s.ran(), [HELD]);
    assert!(s.f.pods.lock().unwrap().is_empty());
    s.stop().await;
}

#[tokio::test]
async fn a_full_line_refuses_at_once_leaves_other_vms_alone_and_reopens_when_a_waiter_hangs_up() {
    let s = Stack::new().await;
    let (a, b) = (s.f.session(), s.f.named_session(Some("b")));
    let running = s.command(&a, HELD);
    until(|| s.ran() == [HELD]).await;
    let work = s.f.controller.flights.admission(&poem::http::Method::POST);
    let free = work.available_permits();
    let mut waiting: Vec<_> = (0..WAITING).map(|_| s.command(&a, "waiting")).collect();
    until(|| work.available_permits() == free - WAITING).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    refused_with(s.command(&a, "refused"), "lane_full").await;
    executed(s.command(&b, "b"), "b").await;

    waiting.pop().unwrap().abort();
    until(|| work.available_permits() == free - WAITING + 1).await;
    waiting.push(s.command(&a, "waiting"));
    until(|| work.available_permits() == free - WAITING).await;
    s.gate.add_permits(1);
    executed(running, HELD).await;
    for command in waiting {
        executed(command, "waiting").await;
    }
    assert_eq!(s.ran().iter().filter(|c| *c == "waiting").count(), WAITING);
    assert!(!s.ran().contains(&"refused".to_owned()));
    s.stop().await;
}

#[tokio::test]
async fn one_vms_slow_reads_and_command_hold_no_read_on_another_and_no_cancel_on_their_own() {
    let s = Stack::new().await;
    let (a, b) = (s.f.session(), s.f.named_session(Some("b")));
    let (job_a, job_b) = (s.job(&a).await, s.job(&b).await);
    let files = |id: &str| format!("/v1/sessions/{id}/artifacts");
    let file = |id: &str| format!("/v1/sessions/{id}/artifacts/file");
    let job = |id: &str| format!("/v1/jobs/{id}");

    let running = s.command(&a, HELD);
    until(|| s.ran().contains(&HELD.to_owned())).await;
    for (path, held, other, prefer) in [
        ("/jobs/remote", job(&job_a), job(&job_b), "wait=20"),
        ("/artifacts/file", file(&a), file(&b), ""),
        ("/artifacts", files(&a), files(&b), ""),
    ] {
        s.jail.hold_first.lock().unwrap().insert(path);
        let slow = s.get(held, prefer);
        until(|| !s.jail.hold_first.lock().unwrap().contains(path)).await;
        answer(s.get(other, prefer)).await.assert_status_is_ok();
        if path == "/artifacts" {
            answer(s.delete(job(&job_a))).await.assert_status_is_ok();
        }
        assert!(!slow.is_finished() && !running.is_finished(), "{path}");
        s.read_gate.add_permits(1);
        answer(slow).await.assert_status_is_ok();
    }
    s.gate.add_permits(1);
    executed(running, HELD).await;
    s.stop().await;
}

#[tokio::test]
async fn a_full_read_line_refuses_with_a_way_on_and_a_hung_up_reader_gives_up_its_place() {
    let s = Stack::new().await;
    let id = s.f.session();
    executed(s.command(&id, "boot"), "boot").await;
    let path = format!("/v1/sessions/{id}/artifacts");
    s.jail.hold_first.lock().unwrap().insert("/artifacts");
    let work = s.f.controller.flights.admission(&poem::http::Method::GET);
    let idle = work.available_permits();
    let slow = s.get(path.clone(), "");
    until(|| s.jail.hold_first.lock().unwrap().is_empty()).await;
    let mut waiting: Vec<_> = (0..WAITING).map(|_| s.get(path.clone(), "")).collect();
    until(|| work.available_permits() == idle - 1 - WAITING).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let refused = answer(s.get(path.clone(), "")).await;
    refused.assert_status(StatusCode::SERVICE_UNAVAILABLE);
    refused
        .assert_text(
            "this session's line is full; send the request again when an earlier one has answered",
        )
        .await;
    waiting.pop().unwrap().abort();
    until(|| work.available_permits() == idle - WAITING).await;
    waiting.push(s.get(path, ""));
    s.read_gate.add_permits(1);
    answer(slow).await.assert_status_is_ok();
    for read in waiting {
        answer(read).await.assert_status_is_ok();
    }
    s.stop().await;
}

#[tokio::test]
async fn a_vm_is_never_idle_while_a_command_runs_and_its_idle_time_counts_from_the_answer() {
    let s = Stack::new().await;
    let id = s.f.session();
    let age = |seconds: u64| {
        let mut sessions = s.f.controller.sessions.lock().unwrap();
        sessions.get_mut(&id).unwrap().active = now() - seconds;
    };
    let idle = || s.f.controller.list(SUBJECT)[0].idle_seconds;
    let running = s.command(&id, HELD);
    until(|| s.ran() == [HELD]).await;
    age(301);
    s.f.controller.reap(now()).await;
    assert_eq!(idle(), 0);
    s.gate.add_permits(1);
    executed(running, HELD).await;
    assert!(idle() < 5);

    s.f.controller.reap(now() + 301).await;
    assert!(s.f.controller.session(SUBJECT, &id).is_err());
    s.stop().await;
}

fn listed(s: &Stack, name: &str) -> (u64, u64) {
    let listed = s.f.controller.list(SUBJECT);
    let vm = listed.iter().find(|vm| vm.name == name).unwrap();
    (vm.idle_seconds, vm.ends_in_seconds)
}
fn age(s: &Stack, id: &str, seconds: u64) {
    let mut sessions = s.f.controller.sessions.lock().unwrap();
    sessions.get_mut(id).unwrap().active = now() - seconds;
}
fn third_refused(s: &Stack) -> String {
    let created = s.f.controller.create(
        SUBJECT,
        Create {
            profile: "travel".into(),
            name: Some("third".into()),
        },
    );
    let Created::Refused(Json(refused)) = created.unwrap() else {
        panic!("a third VM must be refused")
    };
    refused.message.unwrap()
}
fn is_live(s: &Stack, id: &str) -> bool {
    s.f.controller.session(SUBJECT, id).is_ok()
}

#[tokio::test]
async fn an_unread_job_does_not_keep_its_vm_and_its_vm_is_suggested_for_closing_last() {
    let s = Stack::new().await;
    let (scout, buyer) = (
        s.f.named_session(Some("scout")),
        s.f.named_session(Some("buyer")),
    );
    executed(s.command(&scout, "quick"), "quick").await;
    let job = s.job(&buyer).await;
    let refused = || third_refused(&s);
    age(&s, &scout, 125);
    age(&s, &buyer, 185);
    let (idle, ends) = listed(&s, "buyer");
    assert!((185..190).contains(&idle));
    assert_eq!(idle + ends, 300);
    let message = refused();
    assert!(
        message.contains(
            "Yours: scout, idle 2 min; buyer, idle 3 min, may be running a command. Close scout, or"
        ),
        "{message}"
    );

    s.jail.job_done.store(true, Ordering::SeqCst);
    answer(s.get(format!("/v1/jobs/{job}"), ""))
        .await
        .assert_status_is_ok();
    age(&s, &buyer, 185);
    let message = refused();
    assert!(
        message.contains("Yours: buyer, idle 3 min; scout, idle 2 min. Close buyer, or"),
        "{message}"
    );

    s.jail.job_done.store(false, Ordering::SeqCst);
    s.job(&buyer).await;
    age(&s, &buyer, 301);
    s.f.controller.reap(now()).await;
    assert!(!is_live(&s, &buyer));
    assert!(is_live(&s, &scout));
    s.stop().await;
}

#[tokio::test]
async fn a_cancel_that_comes_after_the_command_ended_leaves_its_vm_suggested_last_until_the_read() {
    let s = Stack::new().await;
    let (scout, buyer) = (
        s.f.named_session(Some("scout")),
        s.f.named_session(Some("buyer")),
    );
    executed(s.command(&scout, "quick"), "quick").await;
    let job = format!("/v1/jobs/{}", s.job(&buyer).await);
    s.jail.job_done.store(true, Ordering::SeqCst);
    age(&s, &buyer, 200);
    let cancel = answer(s.delete(job.clone())).await;
    cancel.assert_status_is_ok();
    cancel.assert_json(json!({"state":"finished"})).await;
    assert!(listed(&s, "buyer").0 < 5);

    age(&s, &scout, 125);
    age(&s, &buyer, 185);
    let unread = third_refused(&s);
    assert!(
        unread.contains("buyer, idle 3 min, may be running a command. Close scout, or"),
        "{unread}"
    );
    answer(s.get(job, "")).await.assert_status_is_ok();
    age(&s, &buyer, 185);
    let read = third_refused(&s);
    assert!(
        read.contains("Yours: buyer, idle 3 min; scout, idle 2 min. Close buyer, or"),
        "{read}"
    );
    s.stop().await;
}

#[tokio::test]
async fn a_vm_whose_caller_hung_up_during_its_start_is_idle_from_the_hang_up() {
    let s = Stack::new().await;
    let id = s.f.session();
    let line = s.line(&id);
    s.f.unplaced
        .lock()
        .unwrap()
        .insert(format!("vm-runner-{id}"));
    let gone = s.command(&id, "gone");
    until(|| s.f.captured.lock().unwrap().len() == 2).await;
    age(&s, &id, 200);
    let open = listed(&s, "default").0;
    gone.abort();
    until(|| line.is_free()).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let hung_up = listed(&s, "default").0;
    age(&s, &id, 200);
    let (later, starting) = (listed(&s, "default").0, line.is_starting());
    s.f.unplaced.lock().unwrap().clear();
    until(|| !line.is_starting()).await;
    assert!(starting && open == 0 && hung_up < 5);
    assert!((200..205).contains(&later), "{later}");
    assert!((200..210).contains(&listed(&s, "default").0));
    assert!(s.ran().is_empty());
    s.stop().await;
}

#[tokio::test]
async fn every_request_for_a_vm_restarts_its_idle_time_even_one_that_fails() {
    let s = Stack::new().await;
    let id = s.f.session();
    let (first, second) = (s.job(&id).await, s.job(&id).await);
    let job = format!("/v1/jobs/{first}");
    let artifacts = format!("/v1/sessions/{id}/artifacts");
    let idle = || listed(&s, "default").0;

    s.f.kube_status.store(503, Ordering::SeqCst);
    age(&s, &id, 200);
    answer(s.get(job.clone(), ""))
        .await
        .assert_status(StatusCode::BAD_GATEWAY);
    assert!(idle() < 5);
    s.f.kube_status.store(200, Ordering::SeqCst);
    for path in [job, artifacts.clone(), format!("{artifacts}/file")] {
        age(&s, &id, 200);
        answer(s.get(path.clone(), "")).await.assert_status_is_ok();
        assert!(idle() < 5, "{path}");
    }
    for job in [first, second] {
        age(&s, &id, 200);
        answer(s.delete(format!("/v1/jobs/{job}")))
            .await
            .assert_status_is_ok();
        assert!(idle() < 5);
    }
    assert!(
        s.f.controller.sessions.lock().unwrap()[&id]
            .unread
            .is_empty()
    );
    age(&s, &id, 200);
    let again = Create {
        profile: "travel".into(),
        name: None,
    };
    assert!(matches!(
        s.f.controller.create(SUBJECT, again).unwrap(),
        Created::Existing(..)
    ));
    assert!(idle() < 5);
    s.stop().await;
}

#[tokio::test]
async fn after_a_restart_job_ids_are_forgotten_and_idle_time_counts_from_the_last_command_sent() {
    let mut s = Stack::new().await;
    let id = s.f.session();
    let job = s.job(&id).await;
    for pod in s.f.pods.lock().unwrap().values_mut() {
        let sent = &mut pod["metadata"]["annotations"][ACTIVE];
        assert!(now() - sent.as_str().unwrap().parse::<u64>().unwrap() < 5);
        *sent = json!((now() - 200).to_string());
    }
    s.f.restart().await;
    assert!(matches!(
        s.f.controller.job(SUBJECT, &job, None).await,
        Err(Error::NotFound)
    ));
    let (idle, ends) = listed(&s, "default");
    assert!((200..205).contains(&idle));
    assert_eq!(idle + ends, 300);
    s.f.controller.reap(now() + 101).await;
    assert!(!is_live(&s, &id));
    s.stop().await;
}
