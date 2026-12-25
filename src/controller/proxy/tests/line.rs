use super::{
    super::super::line::{COPIES, Line, WAITING},
    *,
};
use poem::{
    EndpointExt, IntoResponse,
    http::StatusCode,
    test::{TestClient, TestResponse},
};
use tokio::{sync::Semaphore, task::JoinHandle};
use tracing::{Dispatch, instrument::WithSubscriber};

mod drives;

const HELD_MS: i64 = 300;
const HELD: &str = "held";

#[derive(Default)]
struct Jail {
    ran: Mutex<Vec<String>>,
}
struct Stack {
    f: Fixture,
    auth: crate::tests::Fixture,
    client: Arc<TestClient<poem::endpoint::BoxEndpoint<'static, poem::Response>>>,
    jail: Arc<Jail>,
    gate: Arc<Semaphore>,
}
impl Stack {
    async fn new() -> Self {
        Self::with(|_controller, _files| {}).await
    }
    async fn with(change: impl FnOnce(&mut Controller, &std::path::Path)) -> Self {
        let auth = crate::tests::Fixture::new().await;
        let mut claims = auth.claims();
        claims["sub"] = json!("system:serviceaccount:runner:controller");
        claims["aud"] = json!(["vm-runner-jail"]);
        let jail = Arc::new(Jail::default());
        let gate = Arc::new(Semaphore::new(0));
        let (state, opened) = (Arc::clone(&jail), Arc::clone(&gate));
        let endpoint = poem::endpoint::make(move |mut request: poem::Request| {
            let (jail, gate) = (Arc::clone(&state), Arc::clone(&opened));
            async move {
                let path = request.uri().path().to_owned();
                let session = request.header(crate::preconditions::SESSION).unwrap();
                if uuid::Uuid::parse_str(session).is_err() {
                    return StatusCode::MISDIRECTED_REQUEST.into_response();
                }
                if path == "/healthz" {
                    return "ok".into_response();
                }
                match path.as_str() {
                    "/exec" => {
                        let body: Value = request.take_body().into_json().await.unwrap();
                        let command = body["argv"][0].as_str().unwrap().to_owned();
                        jail.ran.lock().unwrap().push(command.clone());
                        if command == HELD {
                            gate.acquire().await.unwrap().forget();
                        }
                        poem::web::Json(json!({"outcome":"executed","exitCode":0,"stdout":command,"stderr":"","truncated":false,"timedOut":false}))
                            .into_response()
                    }
                    "/files" if request.method() == poem::http::Method::PUT => {
                        gate.acquire().await.unwrap().forget();
                        let body = request.take_body().into_bytes().await;
                        assert_ne!(request.uri().query(), Some("path=lost"), "the jail dies");
                        match body {
                            Ok(_) => StatusCode::NO_CONTENT.into_response(),
                            Err(_) => StatusCode::BAD_GATEWAY.into_response(),
                        }
                    }
                    "/files" => poem::Response::builder()
                        .header("sha256", "a".repeat(64))
                        .header("Content-Length", 6)
                        .body(poem::Body::from_bytes_stream(futures_util::stream::once(
                            async move {
                                gate.acquire().await.unwrap().forget();
                                Ok::<_, std::io::Error>("abcdef")
                            },
                        ))),
                    _ => panic!("unexpected jail route: {path}"),
                }
            }
        });
        let mut f = Fixture::with_jail(
            endpoint.map_to_response().boxed(),
            auth.token(&claims, "ec"),
            auth.config.auth.clone(),
        )
        .await;
        change(Arc::get_mut(&mut f.controller).unwrap(), f._files.path());
        let token = auth.token(&auth.claims(), "ec");
        let client = TestClient::new(f.api_endpoint(&auth).await)
            .default_header("Authorization", format!("Bearer {token}"));
        Self {
            f,
            auth,
            client: Arc::new(client),
            jail,
            gate,
        }
    }
    fn line(&self, vm: &str) -> Arc<Line> {
        self.f.controller.current(&self.id(vm)).unwrap().line
    }
    fn id(&self, vm: &str) -> String {
        let (profile, name) = vm.split_once('.').unwrap();
        let sessions = self.f.controller.sessions.lock().unwrap();
        let mut named = sessions
            .iter()
            .filter(|(_, s)| s.is_named(SUBJECT, profile, name));
        named.next().unwrap().0.clone()
    }
    fn pod(&self, vm: &str) -> String {
        format!("vm-runner-{}", self.id(vm))
    }
    fn command_in(&self, dispatch: Dispatch, vm: &str, command: &str) -> JoinHandle<TestResponse> {
        let client = Arc::clone(&self.client);
        let path = format!("/v1/sessions/{vm}/exec");
        let body = json!({"argv":[command],"deadlineMs":240_000});
        tokio::spawn(
            async move { client.post(path).body_json(&body).send().await }
                .with_subscriber(dispatch),
        )
    }
    fn command(&self, vm: &str, command: &str) -> JoinHandle<TestResponse> {
        self.command_in(Dispatch::none(), vm, command)
    }
    fn get(&self, vm: &str) -> JoinHandle<TestResponse> {
        let client = Arc::clone(&self.client);
        let path = format!("/v1/sessions/{vm}/files?path=file");
        tokio::spawn(async move { client.get(path).send().await })
    }
    fn put(&self, vm: &str) -> JoinHandle<TestResponse> {
        let client = Arc::clone(&self.client);
        let path = format!("/v1/sessions/{vm}/files?path=file");
        tokio::spawn(async move {
            let put = client.put(path).header("Content-Length", 6);
            put.body("abcdef").send().await
        })
    }
    fn close(&self, vm: &str) -> JoinHandle<TestResponse> {
        let client = Arc::clone(&self.client);
        let path = format!("/v1/sessions/{vm}");
        tokio::spawn(async move { client.delete(path).send().await })
    }
    fn idle_after(&self, seconds: u64) {
        let vm = self.f.reserved("default");
        let mut sessions = self.f.controller.sessions.lock().unwrap();
        sessions.get_mut(&vm).unwrap().lifetime.idle = seconds;
    }
    async fn goes_sixty_seconds_after_its_last_use(&self, id: &str) {
        let ended = self.f.controller.sessions.lock().unwrap()[id].active;
        assert!(now() - ended < 5);
        self.f.controller.reap(ended + 59).await;
        assert!(self.f.controller.current(id).is_ok());
        self.f.controller.reap(ended + 60).await;
        assert!(self.f.controller.current(id).is_err());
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
        .assert_json(json!({"outcome":"executed","exitCode":0,"stdout":command,"stderr":"","truncated":false,"timedOut":false}))
        .await;
}
async fn refused_with(request: JoinHandle<TestResponse>, reason: &str) {
    let response = answer(request).await;
    response.assert_status_is_ok();
    let body = response.json().await;
    let body = body.value().object();
    body.get("outcome").assert_string("not_executed");
    body.get("reason").assert_string(reason);
}
async fn unknown(request: JoinHandle<TestResponse>, message: &str) {
    let response = answer(request).await;
    response.assert_status(StatusCode::BAD_GATEWAY);
    response
        .assert_json(json!({"outcome":"unknown","message":message}))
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
    let (a, b) = ("travel.a", "travel.b");
    s.f.reserved("a");
    s.f.unplaced.lock().unwrap().insert(s.pod(a));
    let starting = s.command(a, "a");
    until(|| s.f.captured.lock().unwrap().len() == 2).await;

    executed(s.command(b, "b"), "b").await;
    answer(s.close(b))
        .await
        .assert_status(StatusCode::NO_CONTENT);

    assert!(!starting.is_finished() && s.line(a).is_starting());
    assert_eq!(s.ran(), ["b"]);
    answer(s.close(a))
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
    let (first, second) = (Trace::new(), Trace::new());
    let ahead = s.command_in(first.dispatch.clone(), VM, HELD);
    until(|| s.ran() == [HELD]).await;
    let behind = s.command_in(second.dispatch.clone(), VM, "second");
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
    let trace = Trace::new();
    let work =
        s.f.controller
            .flights
            .admission(&poem::http::Method::POST, "");
    let every = u32::try_from(work.available_permits()).unwrap();
    let busy = work.acquire_many(every).await.unwrap();
    let command = s.command_in(trace.dispatch.clone(), VM, "late");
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
    s.f.reserved("default");
    let line = s.line(VM);
    s.f.unplaced.lock().unwrap().insert(s.pod(VM));
    let gone = s.command(VM, "gone");
    until(|| s.f.captured.lock().unwrap().len() == 2).await;
    assert!(!line.is_free());
    gone.abort();
    until(|| line.is_free()).await;
    assert!(line.is_starting());
    let drain = s.f.controller.flights.drain();
    assert!(futures_util::poll!(std::pin::pin!(drain)).is_pending());

    let trace = Trace::new();
    let next = s.command_in(trace.dispatch.clone(), VM, "next");
    tokio::time::sleep(Duration::from_millis(HELD_MS as u64 + 50)).await;
    assert!(line.is_starting() && !next.is_finished());
    s.f.unplaced.lock().unwrap().clear();
    executed(next, "next").await;
    assert_eq!(s.ran(), ["next"]);
    assert_eq!(s.f.captured.lock().unwrap().len(), 2, "one pod, one Secret");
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
    let id = s.f.reserved("default");
    let hold = s.f.create_pause.acquire().await.unwrap();
    let starting = s.command(VM, "a");
    s.f.create_started.notified().await;
    let close = s.close(VM);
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
async fn a_close_deletes_a_warm_vm_while_the_next_commands_kubernetes_call_is_stalled() {
    let s = Stack::new().await;
    executed(s.command(VM, "first"), "first").await;
    *s.f.kube_stall.lock().unwrap() = Some(("GET", "pods"));
    let stalled = s.command(VM, "stalled");
    until(|| s.f.kube_stall.lock().unwrap().is_none()).await;

    answer(s.close(VM))
        .await
        .assert_status(StatusCode::NO_CONTENT);
    assert!(s.f.pods.lock().unwrap().is_empty());
    assert!(s.f.controller.sessions.lock().unwrap().is_empty());
    refused_with(stalled, "boot_failure").await;
    assert_eq!(s.ran(), ["first"]);
    s.stop().await;
}

#[tokio::test]
async fn a_close_interrupts_a_start_at_its_secret_create_and_does_not_wait_for_a_failed_starts_cleanup()
 {
    for (call, resource) in [("POST", "secrets"), ("DELETE", "pods")] {
        let s = Stack::new().await;
        *s.f.pod_status.lock().unwrap() = Some(json!({"phase":"Failed"}));
        *s.f.kube_stall.lock().unwrap() = Some((call, resource));
        let starting = s.command(VM, "a");
        until(|| s.f.kube_stall.lock().unwrap().is_none()).await;
        assert_eq!(s.f.pods.lock().unwrap().len(), 1);

        answer(s.close(VM))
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
async fn a_close_that_outlasts_its_limit_on_a_pod_create_keeps_the_entry_until_the_pod_is_gone() {
    let s = Stack::new().await;
    let id = s.f.reserved("default");
    let hold = s.f.create_pause.acquire().await.unwrap();
    let starting = s.command(VM, "a");
    s.f.create_started.notified().await;
    tokio::time::pause();
    let (closed, ()) = tokio::join!(
        s.f.controller.close(SUBJECT, VM),
        tokio::time::advance(CLOSE_TIMEOUT * 2)
    );
    assert!(matches!(closed, Err(CloseError::Timeout)));
    tokio::time::resume();
    s.f.controller.reap(now()).await;
    assert!(s.f.controller.sessions.lock().unwrap().contains_key(&id));
    drop(hold);
    refused_with(starting, "boot_failure").await;
    s.f.controller.reap(now()).await;
    assert!(s.f.pods.lock().unwrap().is_empty());
    assert!(s.f.controller.sessions.lock().unwrap().is_empty());
    s.stop().await;
}

#[tokio::test]
async fn a_close_ends_the_running_command_and_the_ones_in_line_behind_it() {
    let s = Stack::new().await;
    let running = s.command(VM, HELD);
    until(|| s.ran() == [HELD]).await;
    let waiting = s.command(VM, "waiting");
    tokio::time::sleep(Duration::from_millis(50)).await;
    answer(s.close(VM))
        .await
        .assert_status(StatusCode::NO_CONTENT);
    unknown(
        running,
        "the VM was closed, so the command may have run; look before you send it again",
    )
    .await;
    refused_with(waiting, "vm_ended").await;
    assert_eq!(s.ran(), [HELD]);
    assert!(s.f.pods.lock().unwrap().is_empty());
    s.stop().await;
}

#[tokio::test]
async fn a_full_line_refuses_at_once_leaves_other_vms_alone_and_reopens_when_a_waiter_hangs_up() {
    let s = Stack::new().await;
    let (a, b) = ("travel.a", "travel.b");
    let running = s.command(a, HELD);
    until(|| s.ran() == [HELD]).await;
    let work =
        s.f.controller
            .flights
            .admission(&poem::http::Method::POST, "");
    let free = work.available_permits();
    let mut waiting: Vec<_> = (0..WAITING).map(|_| s.command(a, "waiting")).collect();
    until(|| work.available_permits() == free - WAITING).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    refused_with(s.command(a, "refused"), "too_many_waiting").await;
    executed(s.command(b, "b"), "b").await;

    waiting.pop().unwrap().abort();
    until(|| work.available_permits() == free - WAITING + 1).await;
    waiting.push(s.command(a, "waiting"));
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
async fn copies_run_beside_a_command_and_the_fifth_is_refused_until_one_of_the_four_ends() {
    let s = Stack::new().await;
    let running = s.command(VM, HELD);
    until(|| s.ran() == [HELD]).await;
    let mut out = Vec::new();
    for _ in 0..COPIES - 1 {
        let copy = answer(s.get(VM)).await;
        copy.assert_status_is_ok();
        out.push(copy);
    }
    let line = s.line(VM);
    let copying = s.put(VM);
    until(|| line.free_copies() == 0).await;
    let refused = answer(s.get(VM)).await;
    refused.assert_status(StatusCode::SERVICE_UNAVAILABLE);
    refused
        .assert_json(json!({"outcome":"not_executed","reason":"too_many_waiting",
            "message":"too many requests already wait for this VM; send it again when one has answered"}))
        .await;
    drop(out.pop());
    until(|| line.free_copies() == 1).await;
    out.push(answer(s.get(VM)).await);

    s.gate.add_permits(1 + COPIES);
    executed(running, HELD).await;
    answer(copying).await.assert_status(StatusCode::NO_CONTENT);
    for copy in out {
        copy.assert_header("Content-Length", 6);
        copy.assert_text("abcdef").await;
    }
    until(|| line.free_copies() == COPIES).await;
    s.stop().await;
}

#[tokio::test]
async fn a_copy_in_whose_jail_dies_after_the_last_byte_answers_unknown_and_never_not_executed() {
    let s = Stack::new().await;
    s.gate.add_permits(1);
    let lost = s
        .client
        .put(format!("/v1/sessions/{VM}/files?path=lost"))
        .header("Content-Length", 6)
        .body("abcdef")
        .send()
        .await;
    lost.assert_status(StatusCode::BAD_GATEWAY);
    lost.assert_json(json!({"outcome":"unknown","message":
        "the VM did not confirm the copy (jail transport failed (timeout=false, connect=false)); look at the file before you send it again"}))
        .await;
    s.stop().await;
}

// The 200 seconds pass on the registry's own clock, which the reaper is handed.
#[tokio::test]
async fn with_sixty_idle_seconds_a_vm_outlives_a_command_of_200_and_goes_60_after_it_and_not_before()
 {
    let s = Stack::new().await;
    s.idle_after(60);
    let running = s.command(VM, HELD);
    until(|| s.ran() == [HELD]).await;
    let id = s.id(VM);
    s.f.age(&id, 200);
    s.f.controller.reap(now()).await;
    s.f.controller.reap(now() + 200).await;
    assert_eq!(listed(&s, "default").0, 0);
    s.gate.add_permits(1);
    executed(running, HELD).await;
    s.goes_sixty_seconds_after_its_last_use(&id).await;
    s.stop().await;
}

#[tokio::test]
async fn a_copy_keeps_its_vm_until_its_last_byte_and_idle_time_counts_from_there() {
    for out in [true, false] {
        let s = Stack::new().await;
        s.idle_after(60);
        executed(s.command(VM, "boot"), "boot").await;
        let id = s.id(VM);
        let copy = if out {
            let copy = answer(s.get(VM)).await;
            tokio::spawn(async move {
                copy.assert_text("abcdef").await;
            })
        } else {
            let copy = s.put(VM);
            tokio::spawn(async move {
                answer(copy).await.assert_status(StatusCode::NO_CONTENT);
            })
        };
        until(|| s.f.controller.sessions.lock().unwrap()[&id].in_use()).await;
        s.f.age(&id, 200);
        s.f.controller.reap(now()).await;
        s.f.controller.reap(now() + 200).await;
        assert_eq!(listed(&s, "default").0, 0);
        s.gate.add_permits(1);
        copy.await.unwrap();
        until(|| !s.f.controller.sessions.lock().unwrap()[&id].in_use()).await;
        s.goes_sixty_seconds_after_its_last_use(&id).await;
        s.stop().await;
    }
}

fn listed(s: &Stack, name: &str) -> (u64, u64) {
    let listed = s.f.controller.list(SUBJECT).sessions;
    let vm = listed.iter().find(|vm| vm.name == name).unwrap();
    (vm.idle_seconds, vm.ends_in_seconds)
}
fn third_refused(s: &Stack) -> String {
    let third = s.f.controller.claim(SUBJECT, "travel.third", Use::Command);
    let Err(Error::Quota(full)) = third.map(drop) else {
        panic!("a third VM must be refused")
    };
    full.message
}

#[tokio::test]
async fn a_vm_in_use_is_suggested_for_closing_last_and_the_cost_is_said() {
    let s = Stack::new().await;
    let (scout, buyer) = ("travel.scout", "travel.buyer");
    executed(s.command(scout, "quick"), "quick").await;
    let running = s.command(buyer, HELD);
    until(|| s.ran().contains(&HELD.to_owned())).await;
    s.f.age(&s.id(scout), 125);
    let message = third_refused(&s);
    assert!(
        message.contains("Yours: travel.scout, idle 2 min; travel.buyer, running a command or a copy. Close travel.scout, or"),
        "{message}"
    );
    s.gate.add_permits(1);
    executed(running, HELD).await;
    s.f.age(&s.id(buyer), 185);
    let message = third_refused(&s);
    assert!(
        message.contains(
            "Yours: travel.buyer, idle 3 min; travel.scout, idle 2 min. Close travel.buyer, or"
        ),
        "{message}"
    );
    s.stop().await;
}

#[tokio::test]
async fn a_start_whose_caller_hung_up_keeps_its_vm_and_idle_time_counts_from_the_starts_end() {
    let s = Stack::new().await;
    let id = s.f.reserved("default");
    let line = s.line(VM);
    s.f.unplaced.lock().unwrap().insert(s.pod(VM));
    let gone = s.command(VM, "gone");
    until(|| s.f.captured.lock().unwrap().len() == 2).await;
    gone.abort();
    until(|| line.is_free()).await;
    s.f.age(&id, 301);
    s.f.controller.reap(now()).await;
    assert!(line.is_starting() && s.f.controller.current(&id).is_ok());
    assert_eq!(listed(&s, "default").0, 0);
    s.f.unplaced.lock().unwrap().clear();
    until(|| !line.is_starting()).await;
    until(|| !s.f.controller.sessions.lock().unwrap()[&id].in_use()).await;
    assert!(listed(&s, "default").0 < 5);
    assert!(s.ran().is_empty());
    s.stop().await;
}

#[tokio::test]
async fn a_start_that_uses_up_the_limit_answers_still_starting_and_goes_on_for_the_next_request() {
    let s = Stack::new().await;
    s.f.reserved("default");
    s.f.unplaced.lock().unwrap().insert(s.pod(VM));
    let post = |command: &str| {
        let body = json!({"argv":[command],"deadlineMs":1000});
        let client = Arc::clone(&s.client);
        tokio::spawn(async move {
            let path = format!("/v1/sessions/{VM}/exec");
            client.post(path).body_json(&body).send().await
        })
    };
    let (late, behind) = (post("late"), post("behind"));
    for command in [late, behind] {
        let response = answer(command).await;
        response.assert_status_is_ok();
        response
            .assert_json(json!({"outcome":"not_executed","reason":"still_starting",
                "message":"the VM is still starting and will go on; send it again in a minute"}))
            .await;
    }
    assert!(s.line(VM).is_starting() && s.line(VM).is_free());
    s.f.unplaced.lock().unwrap().clear();
    executed(s.command(VM, "next"), "next").await;
    assert_eq!(s.ran(), ["next"]);
    assert_eq!(s.f.captured.lock().unwrap().len(), 2, "one pod, one Secret");
    s.stop().await;
}

#[tokio::test]
async fn a_command_whose_limit_passes_behind_another_says_the_vm_is_still_busy_and_never_runs() {
    let s = Stack::new().await;
    let running = s.command(VM, HELD);
    until(|| s.ran() == [HELD]).await;
    let late = s
        .client
        .post(format!("/v1/sessions/{VM}/exec"))
        .body_json(&json!({"argv":["late"],"deadlineMs":1000}))
        .send()
        .await;
    late.assert_json(json!({"outcome":"not_executed","reason":"still_busy",
        "message":"the VM was still running an earlier command at this one's time limit; send it again"}))
        .await;
    s.gate.add_permits(1);
    executed(running, HELD).await;
    assert_eq!(s.ran(), [HELD]);
    s.stop().await;
}

#[tokio::test]
async fn after_a_restart_the_same_name_in_two_profiles_is_still_two_vms() {
    let mut s = Stack::new().await;
    executed(s.command("travel.a", "small"), "small").await;
    executed(s.command("big.a", "big"), "big").await;
    let ids = [s.id("travel.a"), s.id("big.a")];
    s.f.restart().await;
    assert_eq!(s.f.controller.list(SUBJECT).sessions.len(), 2);
    for (vm, id) in ["travel.a", "big.a"].iter().zip(&ids) {
        let session = s.f.controller.current(&s.id(vm)).unwrap();
        assert_eq!(session.body.session_id, *id);
    }
    assert_eq!(s.f.pods.lock().unwrap().len(), 2);
    s.stop().await;
}

#[tokio::test]
async fn a_restart_starts_idle_time_again_so_a_vm_never_goes_early_and_its_age_goes_on() {
    let mut s = Stack::new().await;
    executed(s.command(VM, "recorded"), "recorded").await;
    // The VM started, and its command was sent, 205 seconds before the restart.
    for pod in s.f.pods.lock().unwrap().values_mut() {
        for (name, at) in pod["metadata"]["annotations"].as_object_mut().unwrap() {
            if ["vm-runner/created", "vm-runner/active"].contains(&name.as_str()) {
                *at = json!((now() - 205).to_string());
            }
        }
    }
    s.f.restart().await;
    let key = s.id(VM);
    let set_idle = |sessions: &mut HashMap<String, Session>| {
        sessions.get_mut(&key).unwrap().lifetime.idle = 60;
    };
    set_idle(&mut s.f.controller.sessions.lock().unwrap());
    s.f.controller.reap(now()).await;
    let session = s.f.controller.current(&key).unwrap();
    assert!(now() - session.created >= 205);
    s.goes_sixty_seconds_after_its_last_use(&key).await;
    s.stop().await;
}
