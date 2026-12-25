use super::*;
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    header,
};
use tokio::io::AsyncWriteExt;
use tokio_rustls::rustls::{self, ServerConfig, pki_types::PrivatePkcs8KeyDer};

// Only a debug build of the runner reads it: the root the made-up site's certificate hangs from.
pub(crate) const ROOT: &str = "VM_RUNNER_TEST_ROOT";
const HEADER: &str = "x-dekopon-vm-precondition";

/// `https://site.example` inside this container. A login signs in the person its `jti` names.
pub(crate) struct Site {
    pub(crate) root: tempfile::NamedTempFile,
}
pub(crate) fn declare(profile: &mut Value) {
    profile["preconditions"] =
        json!({"site":{"kind":"jwt","signIn":"/sessions/pass","cookie":"_site_session"}});
    profile["egress"]["allowPrivate"] = json!(["127.0.0.1/32"]);
    let allow = profile["egress"]["allow"].as_array_mut().unwrap();
    allow.push(json!("https://site.example"));
}
pub(crate) fn session(person: &str) -> String {
    format!("session-of-{person}")
}
pub(crate) fn login(person: &str) -> String {
    let exp = jsonwebtoken::get_current_timestamp() + 180;
    let claims = json!({"exp":exp,"aud":"https://site.example","jti":person}).to_string();
    format!(
        "{}.{}.AA",
        B64.encode(r#"{"alg":"ES256"}"#),
        B64.encode(claims)
    )
}
fn claims(login: &str) -> Value {
    let claims = login.split('.').nth(1).unwrap();
    serde_json::from_slice(&B64.decode(claims).unwrap()).unwrap()
}
fn answer(request: &Request<Incoming>) -> Response<http_body_util::Full<Bytes>> {
    let given = |name| {
        let value = request.headers().get(name);
        value.map_or("", |value| value.to_str().unwrap())
    };
    let answer = Response::builder()
        .header(header::CONTENT_TYPE, "text/html")
        .header(header::SET_COOKIE, "theme=dark; max-age=86400");
    if request.uri().path() == "/sessions/pass" {
        assert_eq!(request.method(), hyper::Method::POST);
        let login = given(header::AUTHORIZATION)
            .strip_prefix("Bearer ")
            .unwrap();
        let session = session(claims(login)["jti"].as_str().unwrap());
        let cookie = format!("_site_session={session}; path=/; secure; HttpOnly");
        let answer = answer.status(302).header(header::LOCATION, "/");
        let answer = answer.header(header::SET_COOKIE, cookie);
        return answer.body(Bytes::new().into()).unwrap();
    }
    let sent = given(header::COOKIE).split("; ");
    let mut people = sent.filter_map(|cookie| cookie.strip_prefix("_site_session=session-of-"));
    let person = people.next().unwrap_or("stranger");
    let page = format!("<title>site</title>hello {person}");
    answer.body(Bytes::from(page).into()).unwrap()
}
impl Site {
    pub(crate) async fn start(peers: &mut JoinSet<()>) -> Self {
        let mut hosts = tokio::fs::OpenOptions::new()
            .append(true)
            .open("/etc/hosts")
            .await
            .unwrap();
        hosts.write_all(b"127.0.0.1 site.example\n").await.unwrap();
        hosts.flush().await.unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["site.example".into()]).unwrap();
        let root = tempfile::NamedTempFile::new().unwrap();
        tokio::fs::write(root.path(), cert.cert.pem())
            .await
            .unwrap();
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:443")
            .await
            .unwrap();
        peers.spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let Ok(stream) = acceptor.accept(stream).await else {
                    continue;
                };
                let service = hyper::service::service_fn(|request| {
                    let answer = answer(&request);
                    async move { Ok::<_, std::convert::Infallible>(answer) }
                });
                let _closed = hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
            }
        });
        Self { root }
    }
}
/// The first command brings the login, and the guest has nothing of it but its effect.
pub(crate) async fn sign_in(api: &reqwest::Client, token: &str, person: &str, login: &str) {
    let entry = json!([{"name":"site","kind":"jwt","id":"receipt","value":login,"expiresAt":claims(login)["exp"]}]);
    let script = "test ! -e /run/preconditions; curl --fail --silent --show-error --max-time 15 --include https://site.example/";
    let response = api
        .post("http://127.0.0.1:8080/exec")
        .bearer_auth(token)
        .header(HEADER, format!("v1.{}", B64.encode(entry.to_string())))
        .json(&json!({"argv":["/bin/sh","-ec",script],"deadlineMs":60000}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let result = succeeded(response.json().await.unwrap());
    let page = result["stdout"].as_str().unwrap();
    assert!(page.ends_with(&format!("hello {person}")), "{page}");
    assert!(page.contains("theme=dark"), "{page}");
    assert!(!page.contains("_site_session"), "{page}");
}
pub(crate) async fn the_browser_is_signed_in_and_its_cookies_do_not_say_how(
    api: &reqwest::Client,
    token: &str,
    person: &str,
) {
    const COOKIES: &str = r#"node -e 'require("/opt/playwright/node_modules/playwright").chromium.connectOverCDP("http://127.0.0.1:9222").then(b=>b.contexts()[0].cookies("https://site.example")).then(c=>{console.log(JSON.stringify(c.map(c=>c.name+"="+c.value)));process.exit(0)},e=>{console.error(e.message);process.exit(1)})'"#;
    exec(api, token, "browse open https://site.example/").await;
    let page = exec(api, token, "browse eval document.body.innerText").await;
    assert_eq!(page["stdout"], format!("\"hello {person}\"\n"));
    let cookies = exec(api, token, COOKIES).await;
    assert_eq!(cookies["stdout"], "[\"theme=dark\"]\n");
}
