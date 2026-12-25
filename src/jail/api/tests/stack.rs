use super::*;
use crate::guest::tests::{ended, running, serve_vsock};
use poem::listener::{Acceptor as _, Listener as _};
use serde_json::Value;

const VM: &str = "travel.default";

// The controller, the jail and the guest agent over real connections, with real processes and files.
struct Stack {
    client: reqwest::Client,
    base: String,
    token: String,
    home: tempfile::TempDir,
    auth: crate::tests::Fixture,
    controller: crate::controller::proxy::tests::Fixture,
    requests: crate::TracedRequests,
    state: Arc<State>,
}
impl Stack {
    async fn new() -> Self {
        Self::with_guest(64, serve_vsock).await
    }
    async fn with_guest<G: Future<Output = ()> + Send + 'static>(
        max_file_mib: u32,
        serve: impl FnOnce(tokio::net::UnixListener, std::path::PathBuf) -> G,
    ) -> Self {
        let mut auth = crate::tests::Fixture::new().await;
        let subject = "system:serviceaccount:runner:controller";
        let mut claims = auth.claims();
        claims["sub"] = json!(subject);
        claims["aud"] = json!(["vm-runner-jail"]);
        let jail_token = auth.token(&claims, "ec");
        let home = tempfile::tempdir().unwrap();
        let sockets = tempfile::tempdir().unwrap();
        let socket = sockets.path().join("guest.sock");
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
        // It stands in for the jail of the first VM a test starts, whose session is made up then.
        let first = std::sync::OnceLock::new();
        let jail = jail.before(move |mut request| {
            let session = request.header(SESSION_HEADER).unwrap().to_owned();
            assert_eq!(first.get_or_init(|| session.clone()), &session);
            let own = SESSION.parse().unwrap();
            request.headers_mut().insert(SESSION_HEADER, own);
            async { Ok(request) }
        });
        let mut controller = crate::controller::proxy::tests::Fixture::with_jail(
            jail.boxed(),
            jail_token,
            auth.config.auth.clone(),
        )
        .await;
        controller.set_max_file_mib(max_file_mib);
        let guest = serve(listener, home.path().to_owned());
        controller.tasks.spawn(async move {
            let _sockets = sockets;
            guest.await;
        });
        auth.config.listen = "127.0.0.1:0".parse().unwrap();
        let listener = auth.config.controller_listener().await.unwrap();
        let acceptor = listener.into_acceptor().await.unwrap();
        let address = *acceptor.local_addr()[0].as_socket_addr().unwrap();
        let base = format!("http://{address}/v1/sessions");
        let api = controller.api_endpoint(&auth).await;
        controller.tasks.spawn(async move {
            poem::Server::new_with_acceptor(acceptor)
                .run(api)
                .await
                .unwrap();
        });
        Self {
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
            base,
            token: auth.token(&auth.claims(), "ec"),
            home,
            auth,
            controller,
            requests,
            state,
        }
    }
    fn ask(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.client
            .request(method, format!("{}/{path}", self.base))
            .bearer_auth(&self.token)
    }
    fn exec(&self, script: &str, deadline_ms: u32) -> reqwest::RequestBuilder {
        self.ask(reqwest::Method::POST, &format!("{VM}/exec"))
            .json(&json!({"argv":["/bin/sh","-c",script],"deadlineMs":deadline_ms}))
    }
    fn copy(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.ask(method, &format!("{VM}/files"))
            .query(&[("path", path)])
    }
    async fn put(&self, path: &str, bytes: Vec<u8>) -> (StatusCode, Value) {
        said(self.copy(reqwest::Method::PUT, path).body(bytes)).await
    }
    async fn get(&self, path: &str) -> (StatusCode, Value) {
        said(self.copy(reqwest::Method::GET, path)).await
    }
    async fn lines(&self, file: &str) -> Vec<String> {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let text = tokio::fs::read_to_string(self.home.path().join(file))
                    .await
                    .unwrap_or_default();
                if text.ends_with('\n') {
                    return text.lines().map(str::to_owned).collect();
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the command must start")
    }
    async fn next_command_finds_the_file(&self) {
        let next = self.exec("cat kept; echo next", 25_000).send();
        let response = tokio::time::timeout(Duration::from_secs(5), next)
            .await
            .expect("the next command must run at once")
            .unwrap();
        assert_eq!(
            response.json::<Value>().await.unwrap(),
            json!({"outcome":"executed","exitCode":0,"stdout":"kept\nnext\n","stderr":"","truncated":false,"timedOut":false})
        );
    }
    async fn close(mut self) {
        self.controller.tasks.shutdown().await;
        self.state.stop();
        self.requests.drain().await.unwrap();
        self.auth.tasks.shutdown().await;
    }
}
async fn said(request: reqwest::RequestBuilder) -> (StatusCode, Value) {
    let response = request.send().await.unwrap();
    let status = response.status();
    let body = response.bytes().await.unwrap();
    let body = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap()
    };
    (status, body)
}
// Every timer on the way sees this pass at once; the processes in the guest do not.
async fn pass(time: Duration) {
    tokio::time::pause();
    tokio::time::advance(time).await;
    tokio::time::resume();
}

#[tokio::test]
async fn a_command_of_200_seconds_answers_once_with_its_output() {
    let stack = Stack::new().await;
    let script = "echo started >> runs; until [ -f release ]; do sleep 0.02; done; echo done";
    let call = tokio::spawn(stack.exec(script, 240_000).send());
    stack.lines("runs").await;
    for _ in 0..20 {
        pass(Duration::from_secs(10)).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!call.is_finished());
    std::fs::write(stack.home.path().join("release"), "").unwrap();
    let response = call.await.unwrap().unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.json::<Value>().await.unwrap(),
        json!({"outcome":"executed","exitCode":0,"stdout":"done\n","stderr":"","truncated":false,"timedOut":false})
    );
    assert_eq!(stack.lines("runs").await, ["started"]);
    stack.close().await;
}

#[tokio::test]
async fn a_caller_gone_after_five_seconds_ends_its_command_and_the_next_one_runs() {
    let stack = Stack::new().await;
    let script = "echo kept > kept; sleep 200 & echo $$ $! > pids; wait";
    let call = tokio::spawn(stack.exec(script, 240_000).send());
    let pids: Vec<u32> = stack.lines("pids").await[0]
        .split(' ')
        .map(|pid| pid.parse().unwrap())
        .collect();
    pass(Duration::from_secs(5)).await;
    assert_eq!(pids.len(), 2);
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
async fn a_command_at_its_time_limit_is_ended_and_answers_with_the_output_it_had() {
    let stack = Stack::new().await;
    let script = "echo kept > kept; sleep 200 & echo $! > pids; echo so far; wait";
    let response = tokio::time::timeout(Duration::from_secs(10), stack.exec(script, 2000).send())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.json::<Value>().await.unwrap(),
        json!({"outcome":"executed","exitCode":-9,"stdout":"so far\n","stderr":"","truncated":false,"timedOut":true})
    );
    ended(stack.lines("pids").await[0].parse().unwrap()).await;
    stack.next_command_finds_the_file().await;
    stack.close().await;
}

#[tokio::test]
async fn copying_in_starts_the_vm_and_eight_mebibytes_come_out_as_they_went_in() {
    let stack = Stack::new().await;
    let refused = json!({"outcome":"not_executed","reason":"not_running",
        "message":"this VM is not running, so there is nothing to copy out; a command or a copy in starts it"});
    assert_eq!(stack.get("random").await, (StatusCode::NOT_FOUND, refused));
    assert_eq!(stack.controller.vms(), 0);
    let mut sent = vec![0; 8 * 1024 * 1024];
    aws_lc_rs::rand::fill(&mut sent).unwrap();
    let put = stack.put("out dir/../random", sent.clone());
    assert_eq!(put.await.0, StatusCode::NOT_FOUND);
    assert_eq!(stack.controller.vms(), 1);
    assert_eq!(
        stack.put("random", sent.clone()).await,
        (StatusCode::NO_CONTENT, Value::Null)
    );
    let absolute = stack.home.path().join("random");
    let absolute = absolute.to_str().unwrap();
    for path in ["random", absolute] {
        let get = stack.copy(reqwest::Method::GET, path);
        let response = get.send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.content_length(), Some(sent.len() as u64));
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &sent);
        let digest: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(response.headers()["sha256"], digest.as_str());
        assert!(response.bytes().await.unwrap() == sent);
    }
    assert_eq!(stack.get("../../no-such").await.1["reason"], "not_found");
    std::fs::create_dir(stack.home.path().join("directory")).unwrap();
    std::fs::write(stack.home.path().join("directory/four"), "four").unwrap();
    assert_eq!(
        stack.get("directory").await,
        (
            StatusCode::OK,
            json!({"entries":[{"name":"four","type":"file","bytes":4}]})
        )
    );
    assert_eq!(stack.controller.vms(), 1);
    stack.close().await;
}

#[tokio::test]
async fn a_copys_path_is_an_ordinary_query_value_and_no_longer_a_url_segment() {
    let stack = Stack::new().await;
    let home = stack.home.path().to_owned();
    let raw = |method: reqwest::Method, rest: &str| stack.ask(method, &format!("{VM}/files{rest}"));
    for method in [reqwest::Method::GET, reqwest::Method::PUT] {
        let old = raw(method.clone(), "/random").body("x").send().await;
        assert_eq!(old.unwrap().status(), StatusCode::NOT_FOUND);
        let (status, body) = said(raw(method, "").body("x")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body,
            json!({"outcome":"not_executed","reason":"invalid_request",
                "message":"failed to parse parameter `path`: Type \"string\" expects an input value."})
        );
    }
    assert_eq!(stack.controller.vms(), 0);

    std::fs::create_dir_all(home.join("out dir/deep")).unwrap();
    let absolute = home.join("absolute.mp4");
    let absolute = absolute.to_str().unwrap();
    for (query, file) in [
        (absolute, "absolute.mp4"),
        ("out%20dir/deep/cart.csv", "out dir/deep/cart.csv"),
        ("caf%C3%A9%20menu.txt", "café menu.txt"),
        (
            "out+dir/caf%C3%A9+1%2B1%26100%25%23.txt",
            "out dir/café 1+1&100%#.txt",
        ),
    ] {
        let query = format!("?path={query}");
        let put = raw(reqwest::Method::PUT, &query).body(file);
        assert_eq!(said(put).await, (StatusCode::NO_CONTENT, Value::Null));
        assert_eq!(std::fs::read_to_string(home.join(file)).unwrap(), file);
        let get = raw(reqwest::Method::GET, &query).send().await.unwrap();
        assert_eq!(get.status(), StatusCode::OK);
        assert_eq!(get.text().await.unwrap(), file);
    }
    let (status, body) = said(raw(reqwest::Method::GET, "?path=")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["reason"], "not_found");
    stack.close().await;
}

#[tokio::test]
async fn a_caller_that_breaks_off_a_copy_in_leaves_the_old_file() {
    let stack = Stack::new().await;
    assert_eq!(
        stack.put("file", b"old".to_vec()).await.0,
        StatusCode::NO_CONTENT
    );
    let address = stack.base.strip_prefix("http://").unwrap();
    let address = address.split('/').next().unwrap();
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let head = format!(
        "PUT /v1/sessions/{VM}/files?path=file HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {}\r\nContent-Length: 1000000\r\n\r\n",
        stack.token
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(&[7; 300_000]).await.unwrap();
    let files = || std::fs::read_dir(stack.home.path()).unwrap().count();
    let until = async |count: usize| {
        tokio::time::timeout(Duration::from_secs(10), async {
            while files() != count {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{} files, not {count}", files()));
    };
    until(2).await;
    drop(stream);
    until(1).await;
    assert_eq!(
        std::fs::read(stack.home.path().join("file")).unwrap(),
        b"old"
    );
    stack.close().await;
}

#[tokio::test]
async fn a_copy_is_refused_with_its_status_and_a_way_on() {
    use std::os::unix::fs::PermissionsExt;
    let stack = Stack::with_guest(1, serve_vsock).await;
    let home = stack.home.path().to_owned();
    const MIB: usize = 1024 * 1024;
    let too_large = |bytes: usize| {
        (
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({"outcome":"not_executed","reason":"file_too_large","bytes":bytes,"maxBytes":MIB,
                "message":format!("the file is {bytes} bytes and a copy may be at most {MIB}; split or compress it")}),
        )
    };
    // Refused before the VM starts, so before any byte moves.
    assert_eq!(stack.put("big", vec![0; MIB + 1]).await, too_large(MIB + 1));
    let chunked = stack
        .copy(reqwest::Method::PUT, "big")
        .header("Transfer-Encoding", "chunked")
        .body(reqwest::Body::wrap(http_body_util::StreamBody::new(
            futures_util::stream::once(async {
                Ok::<_, std::io::Error>(hyper::body::Frame::data(hyper::body::Bytes::from("x")))
            }),
        )));
    assert_eq!(
        said(chunked).await,
        (
            StatusCode::LENGTH_REQUIRED,
            json!({"outcome":"not_executed","reason":"length_required",
                "message":"send Content-Length with the file's size in bytes"})
        )
    );
    assert_eq!(stack.controller.vms(), 0);

    assert_eq!(
        stack.put("big", vec![0; MIB]).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(stack.put("none", vec![]).await.0, StatusCode::NO_CONTENT);
    assert_eq!(std::fs::read(home.join("none")).unwrap(), b"");
    let whole = stack.copy(reqwest::Method::GET, "big");
    let whole = whole.send().await.unwrap().bytes().await.unwrap();
    assert_eq!(whole.len(), MIB);
    std::fs::write(home.join("big"), vec![0; MIB + 1]).unwrap();
    assert_eq!(stack.get("big").await, too_large(MIB + 1));

    std::fs::write(home.join("closed"), "").unwrap();
    std::fs::set_permissions(home.join("closed"), std::fs::Permissions::from_mode(0o0)).unwrap();
    std::fs::create_dir(home.join("directory")).unwrap();
    assert_eq!(
        stack.get("closed").await,
        (
            StatusCode::FORBIDDEN,
            json!({"outcome":"not_executed","reason":"forbidden",
                "message":"the guest user has no permission for this path; use one it owns, such as /home/jail"})
        )
    );
    assert_eq!(
        stack.get("missing").await,
        (
            StatusCode::NOT_FOUND,
            json!({"outcome":"not_executed","reason":"not_found",
                "message":"there is no such file or directory in the VM; GET a directory to list it"})
        )
    );
    assert_eq!(
        stack.put("directory", b"x".to_vec()).await,
        (
            StatusCode::BAD_REQUEST,
            json!({"outcome":"not_executed","reason":"not_a_file",
                "message":"this path is not a regular file; name a file"})
        )
    );
    stack.close().await;
}

// The agent of the released guest images: it runs commands, and no other operation here is known to it.
async fn older_agent(listener: tokio::net::UnixListener, _home: std::path::PathBuf) {
    loop {
        let (mut stream, frame) = request(listener.accept().await.unwrap().0).await;
        let answer = if frame["op"] == "exec" {
            json!({"outcome":"executed","exitCode":0,"stdout":"ok","stderr":"","truncated":false,"durationMs":1})
        } else {
            json!({"outcome":"not_executed","reason":"invalid_request"})
        };
        guest::write_frame(&mut stream, &answer).await.unwrap();
    }
}

#[tokio::test]
async fn a_guest_too_old_to_copy_says_so_and_still_runs_commands() {
    let stack = Stack::with_guest(64, older_agent).await;
    let answer = stack.exec("true", 1000).send().await.unwrap();
    assert_eq!(
        answer.json::<Value>().await.unwrap(),
        json!({"outcome":"executed","exitCode":0,"stdout":"ok","stderr":"","truncated":false,"timedOut":false})
    );
    let too_old = (
        StatusCode::NOT_IMPLEMENTED,
        json!({"outcome":"not_executed","reason":"guest_too_old",
            "message":"the guest image is too old to copy files; its operator has to update it"}),
    );
    assert_eq!(stack.put("file", b"abc".to_vec()).await, too_old);
    assert_eq!(stack.get("file").await, too_old);
    stack.close().await;
}

// Takes every byte of a copy in and hangs up, and offers one byte more than a copy may have.
async fn unsound_agent(listener: tokio::net::UnixListener, _home: std::path::PathBuf) {
    let mut offers = Vec::new();
    loop {
        let (mut stream, frame) = request(listener.accept().await.unwrap().0).await;
        let answer = if frame["op"] == "files.write" {
            json!({"outcome":"ready"})
        } else {
            let bytes = frame["maxBytes"].as_u64().unwrap() + 1;
            json!({"outcome":"file","bytes":bytes,"sha256":"a".repeat(64)})
        };
        guest::write_frame(&mut stream, &answer).await.unwrap();
        if let Some(bytes) = frame["bytes"].as_u64() {
            let mut sent = vec![0; usize::try_from(bytes).unwrap()];
            stream.read_exact(&mut sent).await.unwrap();
        } else {
            offers.push(stream);
        }
    }
}

#[tokio::test]
async fn a_copy_in_the_guest_never_confirmed_answers_unknown_and_a_file_it_oversizes_is_refused() {
    let stack = Stack::with_guest(1, unsound_agent).await;
    let (status, body) = stack.put("file", b"abc".to_vec()).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(body["outcome"], "unknown");
    let message = body["message"].as_str().unwrap();
    assert!(
        message.starts_with("the VM did not confirm the copy (guest frame: ")
            && message.ends_with("); look at the file before you send it again"),
        "{message}"
    );
    let (status, body) = stack.get("file").await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body["bytes"], 1024 * 1024 + 1);
    assert_eq!(body["maxBytes"], 1024 * 1024);
    stack.close().await;
}

#[tokio::test]
async fn stopping_the_jail_ends_its_command_and_the_caller_is_told_it_may_have_run() {
    let stack = Stack::new().await;
    let call = tokio::spawn(stack.exec("echo $$ > pids; sleep 200", 240_000).send());
    let pid = stack.lines("pids").await[0].parse().unwrap();
    stack.state.stop();
    let response = call.await.unwrap().unwrap();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(
        response.json::<Value>().await.unwrap(),
        json!({"outcome":"unknown","message":"the VM stopped answering, so the command may have run; look before you send it again"})
    );
    ended(pid).await;
    stack.close().await;
}
