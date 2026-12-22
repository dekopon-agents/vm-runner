use super::*;
use crate::guest::tests::{ended, running};
use poem::{
    EndpointExt,
    listener::{Acceptor as _, Listener as _},
};
use serde_json::Value;

const OTHER: &str = "system:serviceaccount:dekopon:other";

struct Stack {
    client: reqwest::Client,
    base: String,
    session: String,
    token: String,
    other_token: String,
    home: tempfile::TempDir,
    auth: crate::tests::Fixture,
    controller: crate::controller::proxy::tests::Fixture,
    requests: crate::TracedRequests,
    state: Arc<State>,
}
impl Stack {
    async fn new() -> Self {
        Self::with_guest(json!({"outcome":"executed","exitCode":0})).await
    }
    async fn with_guest(probe_reply: Value) -> Self {
        let mut auth = crate::tests::Fixture::new().await;
        auth.config.auth.subjects.push(OTHER.into());
        let subject = "system:serviceaccount:runner:controller";
        let mut claims = auth.claims();
        claims["sub"] = json!(subject);
        claims["aud"] = json!(["vm-runner-jail"]);
        let jail_token = auth.token(&claims, "ec");
        let home = tempfile::tempdir().unwrap();
        let socket = home.path().join("guest.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let guest = Arc::new(Guest::new(socket));
        ready_guest(&guest, &listener, probe_reply).await.unwrap();
        let (jail, requests, state) = endpoint(
            auth.config.auth.clone(),
            subject.into(),
            guest,
            Logins::new(Vec::new()),
        )
        .await
        .unwrap();
        state.mark_ready();
        let mut controller = crate::controller::proxy::tests::Fixture::with_jail(
            jail.boxed(),
            jail_token,
            auth.config.auth.clone(),
        )
        .await;
        controller
            .tasks
            .spawn(guest::tests::serve_vsock(listener, home.path().to_owned()));
        auth.config.listen = "127.0.0.1:0".parse().unwrap();
        let listener = auth.config.controller_listener().await.unwrap();
        let acceptor = listener.into_acceptor().await.unwrap();
        let address = *acceptor.local_addr()[0].as_socket_addr().unwrap();
        let base = format!("http://{address}");
        let api = controller.api_endpoint(&auth).await;
        controller.tasks.spawn(async move {
            poem::Server::new_with_acceptor(acceptor)
                .run(api)
                .await
                .unwrap();
        });
        let mut other = auth.claims();
        other["sub"] = json!(OTHER);
        Self {
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
            base,
            session: controller.session(),
            token: auth.token(&auth.claims(), "ec"),
            other_token: auth.token(&other, "ec"),
            home,
            auth,
            controller,
            requests,
            state,
        }
    }
    fn exec(&self, script: &str, deadline_ms: u32) -> reqwest::RequestBuilder {
        self.client
            .post(format!("{}/v1/sessions/{}/exec", self.base, self.session))
            .bearer_auth(&self.token)
            .json(&json!({"argv":["/bin/sh","-c",script],"deadlineMs":deadline_ms}))
    }
    async fn pending(&self, script: &str) -> String {
        let response = self.exec(script, 1000).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let pending: Value = response.json().await.unwrap();
        format!(
            "{}/v1/jobs/{}",
            self.base,
            pending["jobId"].as_str().unwrap()
        )
    }
    async fn cancel(&self, job: &str, token: &str) -> (StatusCode, String) {
        let response = self
            .client
            .delete(job)
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        (response.status(), response.text().await.unwrap())
    }
    async fn read(&self, job: &str) -> Value {
        self.client
            .get(job)
            .bearer_auth(&self.token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }
    async fn pids(&self, file: &str, count: usize) -> Vec<u32> {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let text = tokio::fs::read_to_string(self.home.path().join(file))
                    .await
                    .unwrap_or_default();
                if text.ends_with('\n') {
                    let pids: Vec<_> = text
                        .split_whitespace()
                        .map(|pid| pid.parse().unwrap())
                        .collect();
                    assert_eq!(pids.len(), count);
                    return pids;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the command must start")
    }
    async fn next_command_finds_the_file(&self) {
        let response = tokio::time::timeout(
            Duration::from_secs(5),
            self.exec("cat kept; echo next", 25_000).send(),
        )
        .await
        .expect("the next command must run at once")
        .unwrap();
        assert_eq!(
            response.json::<Value>().await.unwrap(),
            json!({"outcome":"executed","exitCode":0,"stdout":"kept\nnext\n","stderr":"","truncated":false})
        );
    }
    async fn close(mut self) {
        self.controller.tasks.shutdown().await;
        self.state.stop().unwrap();
        self.requests.drain().await.unwrap();
        self.state.drain().await.unwrap();
        self.auth.tasks.shutdown().await;
    }
}

const LONG: &str = "echo kept > kept; sleep 600 & echo $$ $! > pids; wait";

#[tokio::test]
async fn cancelling_a_job_ends_its_process_group_and_the_next_command_finds_the_files() {
    let stack = Stack::new().await;
    // The browser runs like this: started by an earlier command, in a session of its own.
    // The command outlasts the detach, or its closing group kill could still reach the child.
    let detach = r#"perl -MPOSIX -e 'exit if fork; setsid; open F, ">", "detached"; print F "$$\n"; close F; exec "sleep", "600"' </dev/null >/dev/null 2>&1; until [ -s detached ]; do sleep 0.05; done"#;
    let started = stack.exec(detach, 25_000).send().await.unwrap();
    assert_eq!(started.json::<Value>().await.unwrap()["exitCode"], 0);
    let detached = stack.pids("detached", 1).await[0];
    let job = stack.pending(LONG).await;
    let pids = stack.pids("pids", 2).await;

    assert_eq!(
        stack.cancel(&job, &stack.other_token).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(stack.read(&job).await, json!({"state":"running"}));
    for &pid in &pids {
        assert!(running(pid).await, "another subject ended the command");
    }

    assert_eq!(
        stack.cancel(&job, &stack.token).await,
        (StatusCode::OK, json!({"state":"cancelled"}).to_string())
    );
    for pid in pids {
        ended(pid).await;
    }
    stack.next_command_finds_the_file().await;
    assert!(running(detached).await, "the cancel ended the browser");
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(i32::try_from(detached).unwrap()),
        nix::sys::signal::Signal::SIGKILL,
    )
    .unwrap();
    assert_eq!(
        stack.cancel(&job, &stack.token).await.0,
        StatusCode::NOT_FOUND
    );
    stack.close().await;
}

#[tokio::test]
async fn a_reader_waiting_on_a_job_learns_that_it_was_cancelled() {
    let stack = Stack::new().await;
    let job = stack.pending(LONG).await;
    let waiting = stack
        .client
        .get(&job)
        .bearer_auth(&stack.token)
        .header("Prefer", "wait=20")
        .send();
    let cancel = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        stack.cancel(&job, &stack.token).await
    };
    let (read, cancelled) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(waiting, cancel)
    })
    .await
    .expect("the cancel must end the wait");
    assert_eq!(cancelled.0, StatusCode::OK);
    assert_eq!(
        read.unwrap().json::<Value>().await.unwrap(),
        json!({"outcome":"not_executed","reason":"cancelled","truncated":false})
    );
    stack.close().await;
}

#[tokio::test]
async fn cancelling_a_finished_job_says_so_and_leaves_its_result_to_read() {
    let stack = Stack::new().await;
    let job = stack.pending("sleep 1.5; echo done").await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while matches!(
            *stack.state.jobs.lock().unwrap().entries[0]
                .progress
                .borrow(),
            Progress::Running
        ) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    for _ in 0..2 {
        assert_eq!(
            stack.cancel(&job, &stack.token).await,
            (StatusCode::OK, json!({"state":"finished"}).to_string())
        );
    }
    assert_eq!(
        stack.read(&job).await,
        json!({"outcome":"executed","exitCode":0,"stdout":"done\n","stderr":"","truncated":false})
    );
    stack.close().await;
}

// Holds the exec worker at the start of a poll, so a test decides what is ready when it runs.
struct WorkerGate {
    armed: Arc<std::sync::atomic::AtomicBool>,
    held: tokio::sync::mpsc::UnboundedSender<()>,
    release: Mutex<std::sync::mpsc::Receiver<()>>,
}
impl<S> tracing_subscriber::Layer<S> for WorkerGate
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    fn on_enter(&self, id: &tracing::span::Id, context: tracing_subscriber::layer::Context<'_, S>) {
        let worker = context.metadata(id).is_some_and(|span| {
            span.fields()
                .field("vm_runner.exec.queue_wait_ms")
                .is_some()
        });
        if worker && self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
            self.held.send(()).unwrap();
            self.release.lock().unwrap().recv().unwrap();
        }
    }
}

#[tokio::test]
async fn a_cancel_that_arrives_with_the_reply_leaves_the_finished_result_to_read() {
    use tracing_subscriber::layer::SubscriberExt as _;
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (held, mut worker_held) = tokio::sync::mpsc::unbounded_channel();
    let (release, released) = std::sync::mpsc::channel();
    let _default =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(WorkerGate {
            armed: Arc::clone(&armed),
            held,
            release: Mutex::new(released),
        }));
    let stack = Stack::new().await;
    let job = stack.pending("echo $$ > pids; sleep 2; echo done").await;
    stack.pids("pids", 1).await;

    // The guest's reply is the only thing that wakes the worker, so it is held with the reply ready.
    armed.store(true, std::sync::atomic::Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(10), worker_held.recv())
        .await
        .expect("the reply must wake the worker")
        .unwrap();
    let cancel = Arc::clone(&stack.state.jobs.lock().unwrap().entries[0].cancel);
    cancel.notify_one();
    release.send(()).unwrap();

    assert_eq!(
        stack.cancel(&job, &stack.token).await,
        (StatusCode::OK, json!({"state":"finished"}).to_string())
    );
    assert_eq!(
        stack.read(&job).await,
        json!({"outcome":"executed","exitCode":0,"stdout":"done\n","stderr":"","truncated":false})
    );
    stack.close().await;
}

#[tokio::test]
async fn a_guest_too_old_to_end_a_command_is_never_reported_as_having_ended_it() {
    let stack = Stack::with_guest(json!({"outcome":"not_executed","reason":"invalid_exec"})).await;
    let job = stack.pending("sleep 2; echo done").await;
    let (status, body) = stack.cancel(&job, &stack.token).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body.contains("jail returned status 501"), "{body}");
    let read = stack
        .client
        .get(&job)
        .bearer_auth(&stack.token)
        .header("Prefer", "wait=20")
        .send()
        .await
        .unwrap();
    assert_eq!(read.json::<Value>().await.unwrap()["stdout"], "done\n");
    stack.close().await;
}

#[tokio::test]
async fn cancelling_a_queued_job_never_runs_it_and_leaves_the_running_one_alone() {
    let stack = Stack::new().await;
    let first = stack.pending(LONG).await;
    let pids = stack.pids("pids", 2).await;
    let queued = stack.pending("touch queued").await;
    assert_eq!(
        stack.cancel(&queued, &stack.token).await,
        (StatusCode::OK, json!({"state":"cancelled"}).to_string())
    );
    assert_eq!(stack.read(&first).await, json!({"state":"running"}));
    for pid in pids {
        assert!(running(pid).await);
    }
    assert_eq!(stack.cancel(&first, &stack.token).await.0, StatusCode::OK);
    stack.next_command_finds_the_file().await;
    assert!(!stack.home.path().join("queued").exists());
    stack.close().await;
}

#[tokio::test]
async fn a_caller_that_hangs_up_before_its_job_id_ends_its_command() {
    let stack = Stack::new().await;
    let call = tokio::spawn(stack.exec(LONG, 25_000).send());
    let pids = stack.pids("pids", 2).await;
    for &pid in &pids {
        assert!(running(pid).await);
    }
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    for pid in pids {
        ended(pid).await;
    }
    stack.next_command_finds_the_file().await;
    stack.close().await;
}

#[tokio::test]
async fn a_caller_that_hangs_up_while_reading_a_job_leaves_it_running() {
    let stack = Stack::new().await;
    let job = stack.pending(LONG).await;
    let pids = stack.pids("pids", 2).await;
    for preference in ["wait=20", "return=minimal"] {
        let read = stack
            .client
            .get(&job)
            .bearer_auth(&stack.token)
            .header("Prefer", preference)
            .timeout(Duration::from_millis(500))
            .send()
            .await;
        assert_eq!(read.is_err(), preference == "wait=20");
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(stack.read(&job).await, json!({"state":"running"}));
    }
    for pid in pids {
        assert!(running(pid).await);
    }
    assert_eq!(stack.cancel(&job, &stack.token).await.0, StatusCode::OK);
    stack.close().await;
}
