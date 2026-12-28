use super::*;
use crate::{
    egress::{push::Logins, tests::Proxy},
    preconditions::tests::entry_for,
};
use http_body_util::{Full, StreamBody, combinators::UnsyncBoxBody};
use hyper::{Method, Response, body::Frame, service::service_fn};
use rustls::{RootCertStore, ServerConfig, pki_types::PrivatePkcs8KeyDer};
use std::{convert::Infallible, sync::Mutex, time::Duration};
use tokio::net::TcpListener;
use tokio_rustls::{TlsAcceptor, rustls};

type Page = UnsyncBoxBody<Bytes, Infallible>;
#[derive(Clone)]
pub(crate) struct Asked {
    pub(crate) line: String,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Bytes,
}
#[derive(Default)]
struct Accounts {
    spent: Vec<String>,
    live: BTreeMap<String, String>,
    asked: Vec<Asked>,
}
/// A made-up site at `https://localhost:PORT`. Its sessions are all named `secret-…`, and every
/// answer also sets a cookie of its own, `theme`.
pub(crate) struct MadeUp {
    pub(crate) port: u16,
    pub(crate) roots: RootCertStore,
    pub(crate) release: Arc<tokio::sync::Semaphore>,
    accounts: Arc<Mutex<Accounts>>,
    _tasks: tokio::task::JoinSet<()>,
}
fn page(text: impl Into<Bytes>) -> Page {
    Full::new(text.into()).boxed_unsync()
}
fn session(headers: &HeaderMap) -> Option<String> {
    let cookies = headers.get(header::COOKIE)?.as_bytes();
    let mut pairs = cookies.split(|byte| *byte == b';').map(pair);
    let (_, value) = pairs.find(|(name, _)| *name == b"_site_session")?;
    Some(String::from_utf8(value.to_vec()).unwrap())
}
/// Who a made-up login is for: its `jti`, which the site takes once.
fn person(headers: &HeaderMap) -> String {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let bearer = headers[header::AUTHORIZATION].to_str().unwrap();
    let claims = bearer.split('.').nth(1).unwrap();
    let claims: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims).unwrap()).unwrap();
    claims["jti"].as_str().unwrap().to_owned()
}
async fn answer(
    accounts: &Mutex<Accounts>,
    release: &tokio::sync::Semaphore,
    request: Request<Incoming>,
) -> Response<Page> {
    let (parts, body) = request.into_parts();
    let body = body.collect().await.unwrap().to_bytes();
    let path = parts.uri.to_string();
    let id = session(&parts.headers);
    accounts.lock().unwrap().asked.push(Asked {
        line: format!("{} {path}", parts.method),
        headers: parts.headers.clone(),
        body,
    });
    if path == "/slow" {
        release.acquire().await.unwrap().forget();
    }
    if path == "/silent" {
        std::future::pending::<()>().await;
    }
    let mut accounts = accounts.lock().unwrap();
    let who = id.as_ref().and_then(|id| accounts.live.get(id).cloned());
    let site = Response::builder().header(header::SET_COOKIE, "theme=dark");
    let sets = |value: &str| {
        let cookie = format!("_site_session={value}");
        Response::builder()
            .header(header::SET_COOKIE, "theme=dark")
            .header(header::SET_COOKIE, cookie)
    };
    if parts.method == Method::POST && path == "/sessions/pass" {
        let person = person(&parts.headers);
        if accounts.spent.contains(&person) {
            return sets("secret-nobody; path=/")
                .status(401)
                .body(page("the login was already used"))
                .unwrap();
        }
        let id = format!("secret-{person}");
        accounts.spent.push(person.clone());
        accounts.live.insert(id.clone(), person);
        return sets(&format!("{id}; path=/; secure; HttpOnly; SameSite=None"))
            .status(302)
            .header(header::LOCATION, "/home")
            .body(page(""))
            .unwrap();
    }
    let answer = match path.as_str() {
        "/out" => {
            accounts.live.remove(&id.unwrap_or_default());
            sets("secret-nobody; path=/; HttpOnly")
        }
        "/renew" | "/slow" => {
            let renewed = format!("secret-renewed-{}", who.clone().unwrap_or_default());
            accounts
                .live
                .insert(renewed.clone(), who.clone().unwrap_or_default());
            sets(&format!("{renewed}; path=/; HttpOnly"))
        }
        "/socket" => {
            let upgrade = sets("secret-socket; HttpOnly")
                .status(101)
                .header(header::UPGRADE, "websocket")
                .header(header::CONNECTION, "upgrade");
            return upgrade.body(page("")).unwrap();
        }
        "/down" => return site.status(503).body(page("back soon")).unwrap(),
        "/long" => {
            let words = "é".repeat(5000);
            return site.status(403).body(page(words)).unwrap();
        }
        "/broken" => {
            let said = futures_util::stream::iter([Ok(Frame::data("no such".into()))]);
            let stalls = futures_util::stream::pending();
            let body = StreamBody::new(futures_util::StreamExt::chain(said, stalls));
            return site.status(403).body(body.boxed_unsync()).unwrap();
        }
        "/stalls" => {
            let stalls = StreamBody::new(futures_util::stream::pending());
            return sets("secret-stalls; path=/")
                .status(302)
                .body(stalls.boxed_unsync())
                .unwrap();
        }
        "/echoes" => {
            let sent = parts.headers[header::AUTHORIZATION].to_str().unwrap();
            let login = sent.strip_prefix("Bearer ").unwrap();
            let words = format!(r#"{{"error":"no key for {login}.","sent":"{sent}"}}"#);
            return site.status(500).body(page(words)).unwrap();
        }
        "/echoes-late" => {
            let sent = parts.headers[header::AUTHORIZATION].to_str().unwrap();
            let words = format!("{}{sent} is spent", "x".repeat(4000));
            return site.status(403).body(page(words)).unwrap();
        }
        "/echoes-part" => {
            let sent = parts.headers[header::AUTHORIZATION].to_str().unwrap();
            let words = format!("{}… is spent", &sent[..sent.len() - 1]);
            return site.status(403).body(page(words)).unwrap();
        }
        "/empty" => return site.status(404).body(page("")).unwrap(),
        "/plain" => site,
        "/gone" => sets("secret-gone; Max-Age=0"),
        _ => match path.strip_prefix("/sets?") {
            Some(cookie) => sets(&cookie.replace('+', " ")),
            None => site,
        },
    };
    let who = who.unwrap_or("stranger".into());
    answer.body(page(format!("hello {who}"))).unwrap()
}
impl MadeUp {
    pub(crate) async fn new() -> Self {
        Self::for_hosts(vec!["localhost".into()]).await
    }
    pub(crate) async fn for_hosts(hosts: Vec<String>) -> Self {
        let cert = rcgen::generate_simple_self_signed(hosts).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
            )
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accounts = Arc::new(Mutex::new(Accounts::default()));
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let (state, held) = (Arc::clone(&accounts), Arc::clone(&release));
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let acceptor = TlsAcceptor::from(Arc::new(config));
            let mut visits = tokio::task::JoinSet::new();
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let Ok(stream) = acceptor.accept(stream).await else {
                    continue;
                };
                let (state, held) = (Arc::clone(&state), Arc::clone(&held));
                visits.spawn(async move {
                    let service = service_fn(|request| {
                        let answer = answer(&state, &held, request);
                        async move { Ok::<_, Infallible>(answer.await) }
                    });
                    let _left = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        Self {
            port,
            roots,
            release,
            accounts,
            _tasks: tasks,
        }
    }
    pub(crate) fn origin(&self) -> String {
        format!("https://localhost:{}", self.port)
    }
    pub(crate) fn asked(&self) -> Vec<Asked> {
        self.accounts.lock().unwrap().asked.clone()
    }
    async fn vm(&self) -> Vm<'_> {
        let logins = Logins::new(Vec::new()).reader();
        let proxy = Proxy::with_logins(self.roots.clone(), self.port, logins).await;
        Vm { proxy, site: self }
    }
}
struct Vm<'a> {
    proxy: Proxy,
    site: &'a MadeUp,
}
impl Vm<'_> {
    async fn sign_in_at(&self, path: &str, person: &str, ends: Duration) -> Result<(), Failed> {
        self.sign_in_with(path, login(person, &self.site.origin()), ends)
            .await
    }
    async fn sign_in_with(&self, path: &str, login: String, ends: Duration) -> Result<(), Failed> {
        let origin = self.site.origin();
        let to = SignIn {
            site: Site::opened(&origin, std::slice::from_ref(&origin)).unwrap(),
            path: path.into(),
            cookie: "_site_session".into(),
            login,
        };
        let sign_ins = self.proxy.sign_ins();
        sign_ins.sign_in(&to, Instant::now() + ends).await
    }
    async fn sign_in(&self, person: &str) -> Result<(), Failed> {
        self.sign_in_at("/sessions/pass", person, Duration::from_secs(10))
            .await
    }
    async fn send(&self, path: &str, headers: &[u8]) -> String {
        let port = self.site.port;
        let mut request = format!("GET {path} HTTP/1.1\r\nHost: localhost:{port}\r\n").into_bytes();
        request.extend_from_slice(headers);
        request.extend_from_slice(b"Connection: close\r\n\r\n");
        let answer = self.proxy.raw(port, &request).await;
        let answer = String::from_utf8(answer).unwrap();
        assert!(!answer.contains("secret-"), "the guest saw it: {answer}");
        assert!(answer.contains("set-cookie: theme=dark"), "{answer}");
        answer
    }
    async fn person(&self) -> String {
        let answer = self.send("/home", b"").await;
        answer.rsplit_once("hello ").unwrap().1.to_owned()
    }
    async fn leaves_no_trace(self) {
        let (_, telemetry) = self.proxy.finish_with_telemetry().await;
        assert!(telemetry.contains("/home"), "full detail was recorded");
        for secret in ["secret-", "Bearer", "eyJ"] {
            assert!(!telemetry.contains(secret), "{telemetry}");
        }
    }
}
pub(crate) fn login(person: &str, origin: &str) -> String {
    let exp = jsonwebtoken::get_current_timestamp() + 200;
    let entry = entry_for("site", exp, &origin.into(), person);
    entry["value"].as_str().unwrap().to_owned()
}
fn cookies(asked: &Asked) -> Vec<&[u8]> {
    let sent = asked.headers.get_all(header::COOKIE).iter();
    sent.map(HeaderValue::as_bytes).collect()
}

#[tokio::test]
async fn a_login_is_posted_once_with_no_body_and_the_redirect_is_not_followed() {
    let site = MadeUp::new().await;
    let vm = site.vm().await;
    let login = login("buyer", &site.origin());
    let limit = Duration::from_secs(10);
    vm.sign_in_with("/sessions/pass", login.clone(), limit)
        .await
        .unwrap();
    let asked = site.asked();
    let [
        Asked {
            line,
            headers,
            body,
        },
    ] = asked.as_slice()
    else {
        panic!("one request, got {}", asked.len());
    };
    assert_eq!(line, "POST /sessions/pass");
    assert!(body.is_empty());
    assert_eq!(headers[header::CONTENT_LENGTH], "0");
    assert_eq!(headers[header::HOST], format!("localhost:{}", site.port));
    let sent: Vec<_> = headers.get_all(header::AUTHORIZATION).iter().collect();
    assert_eq!(sent, [&format!("Bearer {login}")]);
    assert!(!headers.contains_key(header::COOKIE));
}

#[tokio::test]
async fn two_vms_are_two_people_and_neither_guest_sees_a_login_or_a_session() {
    let site = MadeUp::new().await;
    let (one, two) = (site.vm().await, site.vm().await);
    assert_eq!(one.person().await, "stranger");
    one.sign_in("buyer").await.unwrap();
    two.sign_in("seller").await.unwrap();
    assert_eq!(one.person().await, "buyer");
    assert_eq!(two.person().await, "seller");

    one.send("/renew", b"").await;
    assert_eq!(one.person().await, "buyer");
    let last = site.asked().pop().unwrap();
    assert_eq!(cookies(&last), [b"_site_session=secret-renewed-buyer"]);

    let used = one.sign_in("buyer").await.unwrap_err();
    assert!(
        matches!(&used, Failed::Refused(status, words) if *status == 401 && words == "the login was already used"),
        "{used:?}"
    );
    assert_eq!(one.person().await, "buyer");

    one.send("/out", b"").await;
    assert_eq!(one.person().await, "stranger");
    one.sign_in("another").await.unwrap();
    assert_eq!(one.person().await, "another");
    assert_eq!(two.person().await, "seller");
    one.leaves_no_trace().await;
    two.leaves_no_trace().await;
}

#[tokio::test]
async fn a_forged_session_is_replaced_and_every_other_cookie_arrives_as_it_was_sent() {
    let site = MadeUp::new().await;
    let vm = site.vm().await;
    let held = "_site_session=secret-buyer";
    let sent = async |headers: &str| {
        vm.send("/home", headers.as_bytes()).await;
        let last = site.asked().pop().unwrap();
        let [cookies] = cookies(&last)[..] else {
            panic!("one Cookie header")
        };
        String::from_utf8(cookies.to_vec()).unwrap()
    };
    let own = "Cookie: _site_session=its-own; a=b\r\n";
    assert_eq!(sent(own).await, "_site_session=its-own; a=b");
    vm.sign_in("buyer").await.unwrap();
    for (given, kept) in [
        ("", ""),
        ("Cookie: _site_session=forged\r\n", ""),
        ("Cookie: _site_session\r\n", ""),
        (
            "Cookie: theme=light; _site_session=forged; a=b=c\r\nCookie:  _site_session = again;x=\"1 2\"\r\n",
            "theme=light; a=b=c; x=\"1 2\"; ",
        ),
        (
            "Cookie: name=Zoë; my_site_session=1;_Site_Session=2\r\n",
            "name=Zoë; my_site_session=1;_Site_Session=2; ",
        ),
    ] {
        assert_eq!(sent(given).await, format!("{kept}{held}"), "{given}");
    }
    vm.leaves_no_trace().await;
}

#[tokio::test]
async fn a_websockets_opening_request_is_signed_in_and_its_answer_hides_the_session() {
    let site = MadeUp::new().await;
    let vm = site.vm().await;
    vm.sign_in("buyer").await.unwrap();
    let upgrade = "Connection: upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
    let request = format!(
        "GET /socket HTTP/1.1\r\nHost: localhost:{}\r\n{upgrade}\r\n",
        site.port
    );
    let opened = vm.proxy.raw(site.port, request.as_bytes());
    let opened = tokio::time::timeout(Duration::from_secs(10), opened).await;
    let opened = String::from_utf8(opened.unwrap()).unwrap();
    assert!(opened.starts_with("HTTP/1.1 101 "), "{opened}");
    assert!(opened.contains("set-cookie: theme=dark"), "{opened}");
    assert!(!opened.contains("_site_session"), "{opened}");
    let last = site.asked().pop().unwrap();
    assert_eq!(cookies(&last), [b"_site_session=secret-buyer"]);
    vm.send("/home", b"").await;
    let last = site.asked().pop().unwrap();
    assert_eq!(cookies(&last), [b"_site_session=secret-socket"]);
    vm.leaves_no_trace().await;
}

#[tokio::test]
async fn a_deleted_or_empty_cookie_ends_the_session_and_a_dated_one_does_not() {
    let site = MadeUp::new().await;
    let vm = site.vm().await;
    for (index, (cookie, ends)) in [
        ("", true),
        (";+path=/", true),
        ("secret-x;+Max-Age=0", true),
        (
            "secret-x;+max-age=-1;+expires=Fri,+01+Jan+2100+00:00:00+GMT",
            true,
        ),
        ("secret-x;+Expires=Thu,+01+Jan+1970+00:00:00+GMT", true),
        ("secret-x;+expires=Thu,+01-Jan-1970+00:00:01+GMT", true),
        ("secret-x;+expires=Thursday,+01-Jan-70+00:00:00+GMT", true),
        ("secret-x;+expires=Thu,+01+Jan+1970+00:00:00+-0000", true),
        (
            "secret-x;+Max-Age=60;+expires=Thu,+01+Jan+1970+00:00:00+GMT",
            false,
        ),
        ("secret-x;+expires=Fri,+01-Jan-2100+00:00:00+GMT", false),
        ("secret-x;+expires=soon;+Max-Age=soon", false),
    ]
    .into_iter()
    .enumerate()
    {
        vm.sign_in(&format!("person-{index}")).await.unwrap();
        vm.send(&format!("/sets?{cookie}"), b"").await;
        vm.send("/home", b"").await;
        let last = site.asked().pop().unwrap();
        let held: &[&[u8]] = if ends {
            &[]
        } else {
            &[b"_site_session=secret-x"]
        };
        assert_eq!(cookies(&last), held, "{cookie}");
    }
}

#[tokio::test]
async fn an_answer_to_a_request_that_left_with_an_older_session_changes_nothing() {
    let site = MadeUp::new().await;
    let vm = site.vm().await;
    for (before, after) in [(None, "first"), (Some("second"), "third")] {
        if let Some(person) = before {
            vm.sign_in(person).await.unwrap();
        }
        let late = vm.send("/slow", b"");
        let newer = async {
            while site.asked().last().is_none_or(|a| a.line != "GET /slow") {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            vm.sign_in(after).await.unwrap();
            site.release.add_permits(1);
        };
        // `send` checks that the late answer hides the cookie it set.
        tokio::join!(late, newer);
        assert_eq!(vm.person().await, after);
    }
}

#[tokio::test]
async fn a_sign_in_that_fails_says_why_and_the_earlier_session_stays() {
    let site = MadeUp::new().await;
    let vm = site.vm().await;
    vm.sign_in("buyer").await.unwrap();
    let failure = async |path: &str| {
        let ends = Duration::from_millis(1500);
        let failed = vm.sign_in_at(path, "again", ends).await.unwrap_err();
        let failure = crate::preconditions::Failure::sign_in("site", failed);
        serde_json::to_value(failure).unwrap()
    };
    let long = "é".repeat(2048);
    let echoed = r#"{"error":"no key for [login].","sent":"Bearer [login]"}"#;
    let late = format!("{}Bearer [login] is spent", "x".repeat(4000));
    for (path, code, status, retryable, message) in [
        ("/down", "refused", Some(503), true, Some("back soon")),
        ("/long", "refused", Some(403), false, Some(long.as_str())),
        ("/broken", "refused", Some(403), false, Some("no such")),
        ("/empty", "refused", Some(404), false, None),
        ("/echoes", "refused", Some(500), true, Some(echoed)),
        ("/echoes-late", "refused", Some(403), false, Some(&late)),
        (
            "/echoes-part",
            "refused",
            Some(403),
            false,
            Some("Bearer [login]… is spent"),
        ),
        (
            "/plain",
            "no_session",
            Some(200),
            false,
            Some("the site answered 200 OK and set no _site_session cookie: hello stranger"),
        ),
        (
            "/gone",
            "no_session",
            Some(200),
            false,
            Some("the site answered 200 OK and set no _site_session cookie: hello stranger"),
        ),
        (
            "/silent",
            "unreachable",
            None,
            true,
            Some(
                "the site could not be reached: deadline has elapsed; send the command again with a new login",
            ),
        ),
    ] {
        let mut expected = serde_json::json!({"name":"site","kind":"jwt","stage":"sign_in","code":code,"retryable":retryable});
        if let Some(status) = status {
            expected["status"] = status.into();
        }
        if let Some(message) = message {
            expected["message"] = message.into();
        }
        assert_eq!(failure(path).await, expected, "{path}");
        assert_eq!(vm.person().await, "buyer");
    }
    vm.leaves_no_trace().await;
}

#[tokio::test]
async fn a_site_that_signs_the_vm_in_and_never_ends_its_page_is_not_waited_for() {
    let site = MadeUp::new().await;
    let vm = site.vm().await;
    let signs_in = vm.sign_in_at("/stalls", "buyer", Duration::from_secs(60));
    let done = tokio::time::timeout(Duration::from_secs(20), signs_in).await;
    done.expect("the page was waited for").unwrap();
    vm.send("/home", b"").await;
    let last = site.asked().pop().unwrap();
    assert_eq!(cookies(&last), [b"_site_session=secret-stalls"]);
}

#[tokio::test]
async fn a_login_goes_only_where_the_address_and_certificate_checks_let_a_guest_go() {
    let site = MadeUp::new().await;
    let vm = |roots: &RootCertStore, private: &str| {
        let egress = format!(
            "allow: ['{}']\ndns: runner\nallowPrivate: [{private}]",
            site.origin()
        );
        Proxy::configured(roots.clone(), serde_yaml_ng::from_str(&egress).unwrap())
    };
    for (vm, why) in [
        (vm(&site.roots, "").await, "egress address refused"),
        (
            vm(&RootCertStore::empty(), "127.0.0.0/8, '::1/128'").await,
            "certificate",
        ),
    ] {
        let vm = Vm {
            proxy: vm,
            site: &site,
        };
        let failed = vm.sign_in("buyer").await.unwrap_err();
        assert!(matches!(failed, Failed::Unreachable(_)));
        assert!(failed.to_string().contains(why), "{failed}");
        vm.proxy.finish_with_telemetry().await;
    }
    assert!(site.asked().is_empty());
}

#[test]
fn a_session_is_for_its_exact_host_over_https_and_is_hidden_over_http_too() {
    let sessions = Sessions::default();
    let held = Held {
        name: "_site_session".into(),
        value: b"secret".to_vec(),
    };
    sessions.0.send_modify(|sessions| {
        sessions.insert("site.example".into(), held);
    });
    let visit = |uri: &str| {
        let mut sent = HeaderMap::new();
        sent.insert(header::COOKIE, "_site_session=own".parse().unwrap());
        let visit = sessions.attach(&uri.parse().unwrap(), &mut sent).unwrap();
        let mut answer = HeaderMap::new();
        answer.insert(header::SET_COOKIE, "_site_session=new".parse().unwrap());
        sessions.capture(&visit, &mut answer);
        let cookie = sent[header::COOKIE].to_str().unwrap().to_owned();
        (cookie, answer.contains_key(header::SET_COOKIE))
    };
    let own = "_site_session=own".to_owned();
    for (uri, seen) in [
        ("http://site.example:80/", false),
        ("https://a.site.example:443/", true),
        ("https://example:443/", true),
    ] {
        assert_eq!(visit(uri), (own.clone(), seen), "{uri}");
    }
    let held = "_site_session=secret".to_owned();
    assert_eq!(visit("https://SITE.example.:443/"), (held, false));
    let renewed = "_site_session=new".to_owned();
    assert_eq!(visit("https://site.example:8443/"), (renewed, false));
}
