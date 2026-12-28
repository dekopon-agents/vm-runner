use super::*;
use crate::{
    egress::session::{
        Failed, SignIn, Site, SiteRefusal,
        tests::{MadeUp, login},
    },
    preconditions::Failure,
};
use hyper::HeaderMap;
use opentelemetry::logs::AnyValue;
use serde_json::json;

const ONE: &str = "pr-1.previews.example.com";
const ADMIN: &str = "admin.pr-1.previews.example.com";
const TWO: &str = "pr-2.previews.example.com";
const OTHER: &str = "admin.pr-2.previews.example.com";
const CDN: &str = "cdn.example.org";
const ON_ONE: &str = "This VM is on pr-1.previews.example.com. Start a new VM for another site.";

async fn upstream_sites() -> MadeUp {
    MadeUp::for_hosts([ONE, ADMIN, TWO, OTHER, CDN].map(String::from).into()).await
}

async fn vm(site: &MadeUp) -> Gateway {
    let port = site.port;
    let mut egress = local_egress();
    egress.resolve_as = Some("127.0.0.1".into());
    egress.one_site_of = Some("previews.example.com".into());
    egress.allow = vec![
        "http://*.previews.example.com".into(),
        "https://*.previews.example.com".into(),
        format!("https://*.previews.example.com:{port}"),
        format!("https://{CDN}:{port}"),
    ];
    let logins = push::Logins::new(egress.allow.clone());
    let token = push::tests::bearer("sentinel", "api.pr-2.previews.example.com", &json!(["/"]));
    let mut headers = HeaderMap::new();
    headers.insert(push::HEADER, push::tests::header(&token).parse().unwrap());
    logins.keep(push::Push::decode(&headers).unwrap().unwrap());
    Gateway::with_upstream(
        egress,
        [IpAddr::V4(Ipv4Addr::LOCALHOST)].into(),
        None,
        site.roots.clone(),
        logins.reader(),
    )
    .await
}

impl Gateway {
    async fn resolve(&self, name: &str, expected: ResponseCode) {
        let packet = query(name, RecordType::A);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp.send_to(&packet, self.udp).await.unwrap();
        let mut bytes = [0; 512];
        let (size, _) = udp.recv_from(&mut bytes).await.unwrap();
        let answer = Message::from_vec(&bytes[..size]).unwrap();
        let mut tcp = TcpStream::connect(self.dns).await.unwrap();
        assert_eq!(tcp_query(&mut tcp, &packet).await, answer);
        assert_eq!(answer.response_code, expected, "{name}");
        assert_eq!(
            answer.answers.len(),
            usize::from(expected == ResponseCode::NoError)
        );
    }

    fn login_for(&self, site: &MadeUp, host: &str, who: &str) -> SignIn {
        let origin = format!("https://{host}:{}", site.port);
        SignIn {
            site: Site::opened(&origin, &self.proxy.engine.egress.allow).unwrap(),
            path: "/sessions/pass".into(),
            cookie: "_site_session".into(),
            login: login(who, &origin),
        }
    }

    async fn present(&self, to: &SignIn) -> Result<(), Failed> {
        self.proxy
            .sign_ins()
            .sign_in(to, Instant::now() + Duration::from_secs(10))
            .await
    }

    async fn visit(&self, site: &MadeUp, host: &str) -> (u16, String) {
        let stream = TcpStream::connect(self.proxy.addr).await.unwrap();
        let request = format!(
            "GET https://{host}:{}/home?q=1 HTTP/1.1\r\nHost: {host}:{}\r\nCookie: _site_session=forged\r\nx-dekopon-vm-subject: forged\r\nx-dekopon-vm-session: forged\r\nConnection: close\r\n\r\n",
            site.port, site.port
        );
        exchange(stream, &request).await
    }
}

fn requests(site: &MadeUp, expected: &[(&str, &str, Option<&str>)]) {
    let asked = site.asked();
    assert_eq!(asked.len(), expected.len());
    for (request, (host, line, cookie)) in asked.iter().zip(expected) {
        assert_eq!(request.line, *line);
        assert_eq!(
            request.headers[header::HOST],
            format!("{host}:{}", site.port)
        );
        assert!(request.body.is_empty());
        for key in [models::SUBJECT_HEADER, models::SESSION_HEADER] {
            assert!(!request.headers.contains_key(key));
        }
        assert_eq!(
            request.headers.contains_key(header::AUTHORIZATION),
            line.starts_with("POST ")
        );
        let cookies: Vec<_> = request
            .headers
            .get_all(header::COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(cookies, cookie.as_slice());
    }
}

#[tokio::test]
async fn only_the_first_login_opens_its_site_for_requests_dns_and_later_logins() {
    let site = upstream_sites().await;
    let vm = vm(&site).await;
    vm.present(&vm.login_for(&site, CDN, "static"))
        .await
        .unwrap();
    for host in [ONE, ADMIN, TWO, OTHER, "api.pr-2.previews.example.com"] {
        vm.resolve(host, ResponseCode::NXDomain).await;
        assert_eq!(
            vm.visit(&site, host).await,
            (
                403,
                "Sign in to a site under previews.example.com first.".into()
            )
        );
    }
    vm.resolve(CDN, ResponseCode::NoError).await;
    assert_eq!(vm.visit(&site, CDN).await, (200, "hello static".into()));
    vm.present(&vm.login_for(&site, ADMIN, "admin"))
        .await
        .unwrap();
    vm.resolve("PR-1.Previews.Example.com.", ResponseCode::NoError)
        .await;
    vm.resolve(
        "deep.admin.pr-1.previews.example.com",
        ResponseCode::NoError,
    )
    .await;
    vm.present(&vm.login_for(&site, ONE, "buyer"))
        .await
        .unwrap();
    for (host, who) in [(ONE, "buyer"), (ADMIN, "admin"), (CDN, "static")] {
        vm.resolve(host, ResponseCode::NoError).await;
        assert_eq!(vm.visit(&site, host).await, (200, format!("hello {who}")));
    }
    for host in [TWO, OTHER, "xpr-1.previews.example.com"] {
        vm.resolve(host, ResponseCode::NXDomain).await;
        assert_eq!(vm.visit(&site, host).await, (403, ON_ONE.into()));
        let failed = vm
            .present(&vm.login_for(&site, host, "other"))
            .await
            .unwrap_err();
        assert_eq!(
            serde_json::to_value(Failure::sign_in("site", failed)).unwrap(),
            json!({
                "name":"site", "kind":"jwt", "stage":"sign_in", "code":"not_allowed",
                "retryable":false, "message":ON_ONE
            })
        );
    }
    for host in [
        "pr-1.previews.example.com.evil.test",
        "xpr-1previews.example.com",
    ] {
        vm.resolve(host, ResponseCode::NXDomain).await;
        assert_eq!(vm.visit(&site, host).await.0, 403);
        assert!(
            Site::opened(
                &format!("https://{host}:{}", site.port),
                &vm.proxy.engine.egress.allow
            )
            .is_none()
        );
    }
    vm.resolve(r"pr-2\.pr-1.previews.example.com", ResponseCode::NXDomain)
        .await;
    let (_, logs) = vm.proxy.finish_with_logs().await;
    let named = logs
        .iter()
        .filter(|log| {
            log.record.event_name() == Some("egress.refused")
                && log_value(log, "dns.question.name").is_some()
                && log_value(log, "egress.refused.reason") == Some(&AnyValue::from(ON_ONE))
        })
        .count();
    assert_eq!(named, 8);
    requests(
        &site,
        &[
            (CDN, "POST /sessions/pass", None),
            (CDN, "GET /home?q=1", Some("_site_session=secret-static")),
            (ADMIN, "POST /sessions/pass", None),
            (ONE, "POST /sessions/pass", None),
            (ONE, "GET /home?q=1", Some("_site_session=secret-buyer")),
            (ADMIN, "GET /home?q=1", Some("_site_session=secret-admin")),
            (CDN, "GET /home?q=1", Some("_site_session=secret-static")),
        ],
    );
}

#[tokio::test]
async fn connecting_by_address_or_tunnelling_cannot_open_another_site() {
    let site = upstream_sites().await;
    let vm = vm(&site).await;
    vm.present(&vm.login_for(&site, ONE, "buyer"))
        .await
        .unwrap();
    vm.resolve(ADMIN, ResponseCode::NoError).await;
    let blocked = format!("https://{ADMIN}:1");
    assert!(Site::opened(&blocked, &vm.proxy.engine.egress.allow).is_none());
    let stream = TcpStream::connect(vm.proxy.addr).await.unwrap();
    let request =
        format!("GET {blocked}/ HTTP/1.1\r\nHost: {ADMIN}:1\r\nConnection: close\r\n\r\n");
    assert_eq!(
        exchange(stream, &request).await,
        (403, format!("egress refused: {ADMIN}"))
    );
    for request in [
        format!("GET / HTTP/1.1\r\nHost: {TWO}\r\nConnection: close\r\n\r\n"),
        format!("CONNECT {TWO}:443 HTTP/1.1\r\nHost: {TWO}:443\r\nConnection: close\r\n\r\n"),
    ] {
        let stream = TcpStream::connect(vm.proxy.addr).await.unwrap();
        assert_eq!(exchange(stream, &request).await, (403, ON_ONE.into()));
    }
    for (sni, host) in [(TWO, TWO), (TWO, ONE), (ONE, TWO)] {
        let stream = TcpStream::connect(vm.https).await.unwrap();
        let tls = TlsConnector::from(Arc::clone(&vm.proxy.tls))
            .connect(ServerName::try_from(sni).unwrap(), stream)
            .await
            .unwrap();
        let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        assert_eq!(exchange(tls, &request).await, (403, ON_ONE.into()));
    }
    vm.proxy.finish().await;
    requests(&site, &[(ONE, "POST /sessions/pass", None)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn racing_logins_send_only_the_winners_post() {
    let site = upstream_sites().await;
    let vm = vm(&site).await;
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let race = |host, who| {
        let to = vm.login_for(&site, host, who);
        let sign_ins = vm.proxy.sign_ins();
        let barrier = Arc::clone(&barrier);
        tokio::spawn(async move {
            barrier.wait().await;
            sign_ins
                .sign_in(&to, Instant::now() + Duration::from_secs(10))
                .await
        })
    };
    let (a, b) = tokio::join!(race(ONE, "first"), race(TWO, "second"));
    let (winner, refused) = match (a.unwrap(), b.unwrap()) {
        (Ok(()), Err(Failed::Site(SiteRefusal::Other(name)))) => (ONE, name),
        (Err(Failed::Site(SiteRefusal::Other(name))), Ok(())) => (TWO, name),
        result => panic!("expected exactly one winner, got {result:?}"),
    };
    assert_eq!(winner, refused);
    vm.proxy.finish().await;
    requests(&site, &[(winner, "POST /sessions/pass", None)]);
}

#[tokio::test]
async fn a_failed_or_cancelled_sign_in_binds_only_that_vm() {
    let site = upstream_sites().await;
    for path in ["/down", "/silent"] {
        let first = vm(&site).await;
        let mut to = first.login_for(&site, ONE, "first");
        to.path = path.into();
        if path == "/down" {
            assert!(matches!(
                first.present(&to).await,
                Err(Failed::Refused(StatusCode::SERVICE_UNAVAILABLE, _))
            ));
        } else {
            tokio::select! {
                result = first.present(&to) => panic!("expected a pending sign-in, got {result:?}"),
                () = async {
                    while site.asked().last().is_none_or(|a| a.line != "POST /silent") {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                } => {}
            }
        }
        let other = first.login_for(&site, TWO, path);
        assert_eq!(first.present(&other).await.unwrap_err().to_string(), ON_ONE);
        let second = vm(&site).await;
        second.resolve(ONE, ResponseCode::NXDomain).await;
        second.present(&other).await.unwrap();
        first.resolve(TWO, ResponseCode::NXDomain).await;
        first.proxy.finish().await;
        second.proxy.finish().await;
    }
    requests(
        &site,
        &[
            (ONE, "POST /down", None),
            (TWO, "POST /sessions/pass", None),
            (ONE, "POST /silent", None),
            (TWO, "POST /sessions/pass", None),
        ],
    );
}
