use crate::{
    config::{AllowScheme, Config, Egress, allow_entry},
    telemetry,
};
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::{
    Request, Response, StatusCode, Uri,
    body::{Body, Bytes, Frame, Incoming},
    header,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use std::{
    cell::Cell,
    convert::Infallible,
    future::Future,
    net::{IpAddr, SocketAddr},
    path::Path,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::watch,
    time::Instant,
};
use tokio_rustls::{
    LazyConfigAcceptor, TlsConnector,
    rustls::{
        self, ClientConfig, RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, pem::PemObject},
    },
};
use tracing::Instrument;

mod gateway;
mod observability;
use observability::{
    ConnectAttempt, ConnectOutcome, Exchange, HeaderSide, Outcome, Phase, Recorded, RequestMeasure,
    Rollups,
};
pub(crate) mod models;
pub(crate) mod push;
pub(crate) mod session;

type Error = Box<dyn std::error::Error + Send + Sync>;
type HttpBody = UnsyncBoxBody<Bytes, Error>;
trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
type Stream = Box<dyn Io>;
type Driver = hyper::client::conn::http1::Connection<TokioIo<Stream>, MeasuredRequestBody>;

pub(crate) struct Ca {
    issuer: Issuer<'static, KeyPair>,
}
impl Ca {
    pub(crate) fn new() -> Result<(Self, String), Error> {
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "vm-runner egress CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let key = KeyPair::generate()?;
        let pem = params.self_signed(&key)?.pem();
        Ok((
            Self {
                issuer: Issuer::new(params, key),
            },
            pem,
        ))
    }
    fn server(&self, host: &str) -> Result<Arc<ServerConfig>, Error> {
        let (cert, key) = self.leaf(host)?;
        let config = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )?;
        Ok(Arc::new(config))
    }
    fn leaf(&self, host: &str) -> Result<(CertificateDer<'static>, KeyPair), Error> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec![host.to_owned()])?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, host);
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.signed_by(&key, &self.issuer)?;
        Ok((cert.der().clone(), key))
    }
}
enum Classified {
    Tls(Box<tokio_rustls::StartHandshake<BufReader<Stream>>>),
    Http(BufReader<Stream>),
    Refuse,
    Closed,
}
async fn classify(stream: Stream) -> Result<Classified, Error> {
    let mut buffered = BufReader::new(stream);
    match buffered.fill_buf().await?.first().copied() {
        Some(0x16) => Ok(Classified::Tls(Box::new(
            LazyConfigAcceptor::new(rustls::server::Acceptor::default(), buffered).await?,
        ))),
        Some(b'A'..=b'Z') => Ok(Classified::Http(buffered)),
        None => Ok(Classified::Closed),
        Some(_) => Ok(Classified::Refuse),
    }
}
struct Engine {
    ca: Ca,
    egress: Egress,
    tls: Arc<ClientConfig>,
    omit: crate::config::Omit,
    rollups: Arc<Mutex<Rollups>>,
    models: Option<models::Route>,
    logins: push::Reader,
    sessions: session::Sessions,
}
impl Engine {
    fn routes_models(&self, host: &str) -> bool {
        self.models.is_some() && models::Route::addressed(host)
    }
}
#[derive(Clone, Copy)]
enum Forwarding {
    Close,
    Upgrade,
}
enum Next {
    Tunnel(Tunnel),
    Splice(Spliced),
}
#[derive(Clone)]
struct Tunnel {
    authority: hyper::http::uri::Authority,
    sni: Option<String>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Refusal {
    HostMismatch,
    NotAllowed,
    Site,
    Protocol,
    Address,
    Dns,
    Connections,
    Credential,
}
impl Refusal {
    fn decision(self) -> &'static str {
        match self {
            Self::HostMismatch => "refused:host_mismatch",
            Self::NotAllowed => "refused:not_allowed",
            Self::Site => "refused:site",
            Self::Protocol => "refused:protocol",
            Self::Address => "refused:address",
            Self::Dns => "refused:dns",
            Self::Connections => "refused:connections",
            Self::Credential => "refused:credential",
        }
    }
}
pub(crate) fn cut_error(value: &str) -> String {
    observability::cut_text(value)
}
pub(crate) fn cut(value: &str) -> String {
    const MARKER: &str = "…[truncated]";
    if value.len() <= 4096 {
        return value.to_owned();
    }
    let mut end = 4096 - MARKER.len();
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{MARKER}", &value[..end])
}
fn protocol_refusal(host: Option<&str>, rollups: &Arc<Mutex<Rollups>>) {
    let exchange = Exchange::new(
        host.unwrap_or(""),
        None,
        "",
        "",
        &hyper::HeaderMap::new(),
        &Default::default(),
        Arc::clone(rollups),
    );
    let Recorded = exchange.finish(Outcome::ProtocolError, None);
}
fn reply(status: StatusCode, body: String) -> Response<HttpBody> {
    let mut response = Response::new(
        Full::new(Bytes::from(body))
            .map_err(|never: Infallible| match never {})
            .boxed_unsync(),
    );
    *response.status_mut() = status;
    response
}
fn same_host(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}
fn host_matches(host: &str, pattern: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    match pattern.strip_prefix("*.") {
        Some(suffix) => host
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1),
        None => host == pattern,
    }
}
fn allowed(host: &str, allow: &[String]) -> bool {
    allow
        .iter()
        .filter_map(|entry| allow_entry(entry))
        .any(|entry| host_matches(host, entry.host))
}
fn allowed_destination(host: &str, scheme: &str, port: u16, allow: &[String]) -> bool {
    allow
        .iter()
        .filter_map(|entry| allow_entry(entry))
        .any(|entry| {
            let permitted = match entry.scheme {
                AllowScheme::Http => scheme == "http" && port == entry.port,
                AllowScheme::Https => scheme == "https" && port == entry.port,
            };
            permitted && host_matches(host, entry.host)
        })
}
fn port(authority: &hyper::http::uri::Authority, default: u16) -> Result<u16, Refusal> {
    let host_port = authority.as_str().rsplit('@').next().unwrap_or("");
    match host_port.strip_prefix(authority.host()) {
        Some("") => Ok(default),
        Some(suffix) => suffix
            .strip_prefix(':')
            .filter(|p| p.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|p| p.parse().ok())
            .ok_or(Refusal::HostMismatch),
        None => Err(Refusal::HostMismatch),
    }
}
#[expect(
    clippy::map_err_ignore,
    reason = "refusal reason replaces potentially sensitive URI diagnostics"
)]
fn destination(
    req: &Request<Incoming>,
    tunnel: Option<&Tunnel>,
    allowed: impl Fn(&str, &str, u16) -> bool,
) -> Result<Uri, Refusal> {
    let connect = req.method() == hyper::Method::CONNECT;
    if connect && tunnel.is_some() {
        return Err(Refusal::Protocol);
    }
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let host = hosts
        .next()
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.parse::<hyper::http::uri::Authority>().ok())
        .ok_or(Refusal::HostMismatch)?;
    let authority = req
        .uri()
        .authority()
        .or_else(|| tunnel.map(|t| &t.authority))
        .unwrap_or(&host);
    let scheme = if connect {
        "https"
    } else {
        req.uri()
            .scheme_str()
            .unwrap_or(if tunnel.is_some_and(|t| t.sni.is_some()) {
                "https"
            } else {
                "http"
            })
    };
    if !matches!(scheme, "http" | "https") {
        return Err(Refusal::Protocol);
    }
    if tunnel.is_some_and(|t| t.sni.is_some()) && scheme != "https" {
        return Err(Refusal::Protocol);
    }
    let default = if scheme == "https" { 443 } else { 80 };
    let destination_port = port(authority, default)?;
    if hosts.next().is_some()
        || !same_host(host.host(), authority.host())
        || port(&host, default)? != destination_port
        || tunnel.is_some_and(|t| {
            !same_host(authority.host(), t.authority.host())
                || port(&t.authority, default) != Ok(destination_port)
                || t.sni
                    .as_ref()
                    .is_some_and(|s| !same_host(s, authority.host()))
        })
    {
        return Err(Refusal::HostMismatch);
    }
    if !allowed(authority.host(), scheme, destination_port) {
        return Err(Refusal::NotAllowed);
    }
    Uri::builder()
        .scheme(scheme)
        .authority(format!("{}:{destination_port}", authority.host()))
        .path_and_query(req.uri().path_and_query().map_or("/", |p| p.as_str()))
        .build()
        .map_err(|_| Refusal::Protocol)
}
fn strip(headers: &mut hyper::HeaderMap) {
    let named: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|v| v.trim().to_owned())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in [
        "traceparent",
        "tracestate",
        models::SUBJECT_HEADER,
        models::SESSION_HEADER,
        "connection",
        "proxy-connection",
        "proxy-authorization",
        "keep-alive",
        "upgrade",
        "te",
        "trailer",
        "transfer-encoding",
    ] {
        headers.remove(name);
    }
}
fn has_token(headers: &hyper::HeaderMap, name: header::HeaderName, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|v| v.trim().eq_ignore_ascii_case(token))
}
fn websocket_upgrade<B>(req: &Request<B>) -> bool {
    req.method() == hyper::Method::GET
        && req.version() == hyper::Version::HTTP_11
        && has_token(req.headers(), header::UPGRADE, "websocket")
        && has_token(req.headers(), header::CONNECTION, "upgrade")
}
fn strip_keeping_upgrade(headers: &mut hyper::HeaderMap) {
    let kept: Vec<_> = headers
        .iter()
        .filter(|(name, _)| *name == header::UPGRADE || name.as_str().starts_with("sec-websocket-"))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    strip(headers);
    for (name, _) in &kept {
        headers.remove(name);
    }
    for (name, value) in kept {
        headers.append(name, value);
    }
    headers.insert(
        header::CONNECTION,
        hyper::http::HeaderValue::from_static("Upgrade"),
    );
}
fn strip_trailers(mut frame: Frame<Bytes>) -> Frame<Bytes> {
    if let Some(trailers) = frame.trailers_mut() {
        strip(trailers);
    }
    frame
}
struct MeasuredRequestBody {
    incoming: Incoming,
    measured: Arc<Mutex<RequestMeasure>>,
}
impl Body for MeasuredRequestBody {
    type Data = Bytes;
    type Error = hyper::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        Pin::new(&mut self.incoming).poll_frame(cx).map(|frame| {
            frame.map(|result| {
                let frame = result.inspect_err(|_| {
                    if let Ok(mut measured) = self.measured.lock() {
                        measured.fail();
                    }
                })?;
                if let Some(data) = frame.data_ref()
                    && let Ok(mut measured) = self.measured.lock()
                {
                    measured.append(data);
                }
                Ok(strip_trailers(frame))
            })
        })
    }
    fn is_end_stream(&self) -> bool {
        self.incoming.is_end_stream()
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.incoming.size_hint()
    }
}
struct ObservedBody {
    body: HttpBody,
    exchange: Option<Exchange>,
    outcome: Outcome,
    error: Option<String>,
}
impl Body for ObservedBody {
    type Data = Bytes;
    type Error = Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Error>>> {
        match Pin::new(&mut self.body).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let (Some(exchange), Some(data)) = (self.exchange.as_mut(), frame.data_ref()) {
                    exchange.response_bytes(data);
                }
                if self.body.is_end_stream()
                    && let Some(exchange) = self.exchange.take()
                {
                    let outcome = std::mem::replace(&mut self.outcome, Outcome::Completed);
                    let Recorded = exchange.finish(outcome, self.error.as_deref());
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(error))) => {
                if let Some(exchange) = self.exchange.take() {
                    let Recorded = exchange.finish(
                        Outcome::BodyError(Phase::ResponseBody),
                        Some(&error.to_string()),
                    );
                }
                Poll::Ready(Some(Err(error)))
            }
            Poll::Ready(None) => {
                if let Some(exchange) = self.exchange.take() {
                    let outcome = std::mem::replace(&mut self.outcome, Outcome::Completed);
                    let Recorded = exchange.finish(outcome, self.error.as_deref());
                }
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}
struct ForwardBody {
    incoming: Incoming,
    driver: Driver,
    done: bool,
}
impl Body for ForwardBody {
    type Data = Bytes;
    type Error = Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Error>>> {
        if !self.done {
            match Pin::new(&mut self.driver).poll(cx) {
                Poll::Ready(Ok(())) => self.done = true,
                Poll::Ready(Err(error)) => {
                    self.done = true;
                    return Poll::Ready(Some(Err(error.into())));
                }
                Poll::Pending => (),
            }
        }
        Pin::new(&mut self.incoming)
            .poll_frame(cx)
            .map(|frame| frame.map(|result| result.map_err(Into::into)))
    }
    fn is_end_stream(&self) -> bool {
        self.incoming.is_end_stream()
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.incoming.size_hint()
    }
}
impl Engine {
    async fn connect(&self, uri: &Uri) -> Result<Stream, Error> {
        let host = uri.host().ok_or(RefusalError)?;
        let tls = uri.scheme_str() == Some("https");
        let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
        let span = tracing::debug_span!(target: crate::config::Category::EgressConnect.target(), "egress.connect",
            telemetry.detail = crate::telemetry::detail!(crate::config::Category::EgressConnect),
            server.address = %cut(host), server.port = i64::from(port),
            egress.connect.dns_ms = tracing::field::Empty,
            egress.connect.tcp_ms = tracing::field::Empty,
            egress.connect.tls_ms = tracing::field::Empty);
        let mut attempt = ConnectAttempt::new(&self.rollups, host, port);
        let result = async {
            let standard = tracing::enabled!(target: "egress.connect", tracing::Level::DEBUG);
            let started = Instant::now();
            let lookup = host.trim_matches(['[', ']']);
            #[cfg(test)]
            let lookup = self.egress.resolve_as.as_deref().unwrap_or(lookup);
            let addresses = resolved_addresses(
                tokio::net::lookup_host((lookup, port)).await,
                &self.egress.allow_private,
            )?;
            if standard {
                span.record(
                    "egress.connect.dns_ms",
                    i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX),
                );
            }
            let started = Instant::now();
            let tcp = TcpStream::connect(addresses.as_slice()).await?;
            if standard {
                span.record(
                    "egress.connect.tcp_ms",
                    i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX),
                );
            }
            if tls {
                let started = Instant::now();
                let stream = TlsConnector::from(Arc::clone(&self.tls))
                    .connect(ServerName::try_from(host.to_owned())?, tcp)
                    .await?;
                if standard {
                    span.record(
                        "egress.connect.tls_ms",
                        i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX),
                    );
                }
                Ok::<Stream, Error>(Box::new(stream))
            } else {
                Ok::<Stream, Error>(Box::new(tcp))
            }
        }
        .instrument(span.clone())
        .await;
        attempt.complete(match &result {
            Ok(_) => ConnectOutcome::Succeeded,
            Err(_) => ConnectOutcome::Failed,
        });
        result
    }
    async fn forward(
        &self,
        mut req: Request<Incoming>,
        uri: Uri,
        login: Option<header::HeaderValue>,
        forwarding: Forwarding,
        exchange: &mut Exchange,
    ) -> Result<(Response<HttpBody>, Option<Buffered>), Error> {
        let route = self
            .models
            .as_ref()
            .filter(|_| uri.host().is_some_and(models::Route::addressed));
        exchange.phase(Phase::Connect);
        let stream = match route {
            Some(route) => route.connect().await?,
            None => self.connect(&uri).await?,
        };
        exchange.phase(Phase::Headers);
        let (mut sender, mut driver) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        // Preserve the validated wire value even if Connection nominates Host.
        let host = match route {
            Some(route) => route.authority(),
            None => req.headers().get(header::HOST).ok_or(RefusalError)?.clone(),
        };
        match forwarding {
            Forwarding::Upgrade => strip_keeping_upgrade(req.headers_mut()),
            Forwarding::Close => {
                strip(req.headers_mut());
                req.headers_mut().insert(
                    header::CONNECTION,
                    hyper::http::HeaderValue::from_static("close"),
                );
            }
        }
        req.headers_mut().insert(header::HOST, host);
        if let Some(login) = login {
            req.headers_mut().insert(header::AUTHORIZATION, login);
        }
        if let Some(route) = route {
            // Only the jail asserts the subject; strip() already removed the guest's copies.
            req.headers_mut()
                .insert(models::SUBJECT_HEADER, route.subject());
            req.headers_mut()
                .insert(models::SESSION_HEADER, route.session());
        }
        let sent = self.sessions.attach(&uri, req.headers_mut())?;
        *req.uri_mut() = uri.path_and_query().ok_or(RefusalError)?.as_str().parse()?;
        let mut done = false;
        exchange.phase(Phase::RequestBody);
        let measured = exchange.measure();
        let response = {
            let sent =
                sender.send_request(req.map(|incoming| MeasuredRequestBody { incoming, measured }));
            tokio::pin!(sent);
            std::future::poll_fn(|cx| {
                let progress = Pin::new(&mut driver).poll(cx);
                done = progress.is_ready();
                match sent.as_mut().poll(cx) {
                    Poll::Ready(result) => Poll::Ready(result.map_err(Error::from)),
                    Poll::Pending => match progress {
                        Poll::Ready(Err(error)) => Poll::Ready(Err(error.into())),
                        Poll::Ready(Ok(())) => Poll::Ready(Err(RefusalError.into())),
                        Poll::Pending => Poll::Pending,
                    },
                }
            })
            .await?
        };
        exchange.phase(Phase::ResponseBody);
        let (mut parts, incoming) = response.into_parts();
        self.sessions.capture(&sent, &mut parts.headers);
        if parts.status == StatusCode::SWITCHING_PROTOCOLS {
            let requested = match forwarding {
                Forwarding::Upgrade => true,
                Forwarding::Close => false,
            };
            if !requested || !has_token(&parts.headers, header::UPGRADE, "websocket") {
                return Err(RefusalError.into());
            }
            if !done {
                std::future::poll_fn(|cx| driver.poll_without_shutdown(cx)).await?;
            }
            let upstream = driver.into_parts();
            strip_keeping_upgrade(&mut parts.headers);
            return Ok((
                Response::from_parts(
                    parts,
                    Full::new(Bytes::new())
                        .map_err(|never: Infallible| match never {})
                        .boxed_unsync(),
                ),
                Some(Buffered {
                    prefix: upstream.read_buf,
                    stream: upstream.io.into_inner(),
                }),
            ));
        }
        strip(&mut parts.headers);
        Ok((
            Response::from_parts(
                parts,
                ForwardBody {
                    incoming,
                    driver,
                    done,
                }
                .boxed_unsync(),
            ),
            None,
        ))
    }
    async fn request(
        &self,
        req: Request<Incoming>,
        tunnel: Option<&Tunnel>,
        next: &Mutex<Option<Next>>,
        record: &ConnectionRecord,
    ) -> Result<Response<HttpBody>, Infallible> {
        record.request.set(true);
        let header_host = req
            .headers()
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .and_then(|h| h.parse::<hyper::http::uri::Authority>().ok());
        let host = req
            .uri()
            .host()
            .or_else(|| tunnel.map(|t| t.authority.host()))
            .or_else(|| header_host.as_ref().map(|h| h.host()))
            .unwrap_or("");
        let host = host.to_owned();
        if !host.is_empty() {
            record.host.set(Some(host.clone()));
        }
        let url = if req.method() == hyper::Method::CONNECT {
            format!("https://{}/", req.uri())
        } else if req.uri().scheme().is_some() {
            req.uri().to_string()
        } else if let Some(t) = tunnel {
            format!(
                "{}://{}{}",
                if t.sni.is_some() { "https" } else { "http" },
                t.authority,
                req.uri()
            )
        } else if let Some(authority) = &header_host {
            format!("http://{authority}{}", req.uri())
        } else {
            req.uri().to_string()
        };
        let port = url::Url::parse(&url)
            .ok()
            .and_then(|url| url.port_or_known_default());
        let mut exchange = Exchange::new(
            &host,
            port,
            req.method().as_str(),
            &url,
            req.headers(),
            &self.omit,
            Arc::clone(&self.rollups),
        );
        exchange.headers(req.headers(), HeaderSide::Request, &self.omit.headers);
        let head = req.method() == hyper::Method::HEAD;
        let mut spliced = None;
        let authorize = || {
            let uri = destination(&req, tunnel, |host, scheme, port| {
                allowed_destination(host, scheme, port, &self.egress.allow)
                    || self.routes_models(host)
            })?;
            let login = if req.method() == hyper::Method::CONNECT {
                None
            } else {
                self.logins.login(&uri, req.headers())?
            };
            Ok((uri, login))
        };
        let names = [
            req.uri().host(),
            header_host.as_ref().map(|authority| authority.host()),
            tunnel.and_then(|t| t.sni.as_deref()),
        ];
        let site = names
            .into_iter()
            .flatten()
            .try_for_each(|name| self.check_site(name, session::Access::Visit));
        let decision = match site {
            Err(reason) => Err((Refusal::Site, reason.to_string())),
            Ok(()) => authorize().map_err(|reason| (reason, format!("egress refused: {host}"))),
        };
        let (response, outcome, error) = match decision {
            Err((reason, message)) => {
                exchange.refuse(reason);
                (
                    reply(StatusCode::FORBIDDEN, message),
                    Outcome::Refused(reason),
                    None,
                )
            }
            Ok((uri, _)) if req.method() == hyper::Method::CONNECT => match next.lock() {
                Ok(mut slot) => {
                    *slot = uri.authority().cloned().map(|authority| {
                        Next::Tunnel(Tunnel {
                            authority,
                            sni: None,
                        })
                    });
                    (reply(StatusCode::OK, String::new()), Outcome::Tunnel, None)
                }
                Err(error) => {
                    tracing::error!(name: "egress.exchange.lock_poisoned", target: crate::config::Category::EgressExchange.target(), {
                            telemetry.detail = crate::telemetry::detail!(crate::config::Category::EgressExchange), %error,
                        }, "egress upgrade lock poisoned");
                    (
                        reply(StatusCode::INTERNAL_SERVER_ERROR, String::new()),
                        Outcome::ProtocolError,
                        None,
                    )
                }
            },
            Ok((uri, login)) => {
                let current = exchange.span();
                let forwarding = if websocket_upgrade(&req) && !self.routes_models(&host) {
                    Forwarding::Upgrade
                } else {
                    Forwarding::Close
                };
                match self
                    .forward(req, uri, login, forwarding, &mut exchange)
                    .instrument(current)
                    .await
                {
                    Ok((response, upstream)) => {
                        spliced = upstream;
                        (response, Outcome::Completed, None)
                    }
                    Err(error) if error.is::<AddressRefused>() || error.is::<DnsFailed>() => {
                        let reason = if error.is::<DnsFailed>() {
                            Refusal::Dns
                        } else {
                            Refusal::Address
                        };
                        exchange.refuse(reason);
                        (
                            reply(StatusCode::FORBIDDEN, format!("egress refused: {host}")),
                            Outcome::Refused(reason),
                            None,
                        )
                    }
                    Err(error) => (
                        reply(StatusCode::BAD_GATEWAY, String::new()),
                        if exchange.request_body_failed() {
                            Outcome::BodyError(Phase::RequestBody)
                        } else {
                            Outcome::UpstreamFailed
                        },
                        Some(error.to_string()),
                    ),
                }
            }
        };
        exchange.status(response.status());
        exchange.headers(response.headers(), HeaderSide::Response, &self.omit.headers);
        exchange.phase(Phase::ResponseBody);
        if let Some(upstream) = spliced {
            let Ok(mut slot) = next.lock() else {
                let Recorded = exchange.finish(Outcome::ProtocolError, None);
                return Ok(reply(StatusCode::INTERNAL_SERVER_ERROR, String::new()));
            };
            *slot = Some(Next::Splice(Spliced {
                upstream,
                exchange,
                sent: 0,
                received: 0,
            }));
            record.spliced.set(true);
            return Ok(response);
        }
        let (parts, body) = response.into_parts();
        if head || body.is_end_stream() {
            let Recorded = exchange.finish(outcome, error.as_deref());
            Ok(Response::from_parts(parts, body))
        } else {
            Ok(Response::from_parts(
                parts,
                ObservedBody {
                    body,
                    exchange: Some(exchange),
                    outcome,
                    error,
                }
                .boxed_unsync(),
            ))
        }
    }
    async fn connection(
        &self,
        mut stream: Stream,
        record: &mut ConnectionRecord,
    ) -> Result<(), Error> {
        let mut tunnel: Option<Tunnel> = None;
        loop {
            stream = match classify(stream).await {
                Ok(Classified::Tls(start)) => {
                    let sni = start
                        .client_hello()
                        .server_name()
                        .ok_or(RefusalError)?
                        .to_owned();
                    *record.host.get_mut() = Some(sni.clone());
                    let server = self.ca.server(&sni)?;
                    if let Some(t) = &mut tunnel {
                        t.sni = Some(sni);
                    } else {
                        tunnel = Some(Tunnel {
                            authority: format!("{sni}:443").parse()?,
                            sni: Some(sni),
                        });
                    }
                    let tls = match start.into_stream(server).await {
                        Ok(tls) => tls,
                        Err(error) => {
                            record.request.set(true);
                            let exchange = Exchange::new(
                                record.host.get_mut().as_deref().unwrap_or(""),
                                Some(443),
                                "",
                                "https://",
                                &hyper::HeaderMap::new(),
                                &self.omit,
                                Arc::clone(&self.rollups),
                            );
                            let Recorded = exchange
                                .finish(Outcome::CertificateRejected, Some(&error.to_string()));
                            return Err(error.into());
                        }
                    };
                    Box::new(tls)
                }
                Ok(Classified::Http(buffered)) => Box::new(buffered),
                Ok(Classified::Refuse) => {
                    protocol_refusal(record.host.get_mut().as_deref(), &self.rollups);
                    return Ok(());
                }
                Ok(Classified::Closed) => return Ok(()),
                Err(error) => return Err(error),
            };
            let next = Mutex::new(None);
            let service = service_fn(|req| self.request(req, tunnel.as_ref(), &next, record));
            let parts = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .without_shutdown()
                .await;
            let parts = match parts {
                Ok(parts) => parts,
                Err(error) => {
                    return match next
                        .into_inner()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                    {
                        Some(Next::Splice(_)) => Ok(()),
                        Some(Next::Tunnel(_)) | None => Err(error.into()),
                    };
                }
            };
            stream = Box::new(Buffered {
                prefix: parts.read_buf,
                stream: parts.io.into_inner(),
            });
            let next = match next
                .into_inner()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
            {
                Some(Next::Tunnel(next)) => next,
                Some(Next::Splice(mut upstream)) => {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "a socket ending after the 101 is the exchange's normal ending; Spliced records it on drop"
                    )]
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                    return Ok(());
                }
                None => {
                    stream.shutdown().await?;
                    return Ok(());
                }
            };
            *record.host.get_mut() = Some(next.authority.host().to_owned());
            // CONNECT's envelope is complete; the inner byte stream has its own gate.
            record.request.set(false);
            tunnel = Some(next);
        }
    }
    async fn bounded_connection(
        &self,
        stream: Stream,
        record: &mut ConnectionRecord,
        started: Instant,
        protocol: gateway::Protocol,
    ) -> Result<(), Error> {
        let (activity, mut changed) = watch::channel(started);
        let stream = Box::new(ActiveStream { stream, activity });
        let idle = match protocol {
            gateway::Protocol::Http => Duration::from_secs(self.egress.idle_seconds.get().into()),
            gateway::Protocol::Dns(_) => Duration::from_secs(10),
        };
        let lifetime = Duration::from_secs(self.egress.max_connection_seconds.get().into());
        let idle_timeout = async {
            loop {
                let deadline = *changed.borrow_and_update() + idle;
                tokio::select! {
                    biased;
                    result = changed.changed() => { if result.is_err() { return; } }
                    _ = tokio::time::sleep_until(deadline) => return,
                }
            }
        };
        let result = tokio::select! {
            biased;
            _ = tokio::time::sleep_until(started + lifetime) => Err(ConnectionTimeout::Lifetime.into()),
            _ = idle_timeout => Err(ConnectionTimeout::Idle.into()),
            result = async {
                match protocol {
                    gateway::Protocol::Http => self.connection(stream, record).await,
                    gateway::Protocol::Dns(address) => gateway::tcp(self, stream, address).await,
                }
            } => result,
        };
        match result {
            Err(error) if record.spliced.get() && error.is::<ConnectionTimeout>() => Ok(()),
            result => result,
        }
    }
    async fn serve(
        self: Arc<Self>,
        mut listeners: gateway::Listeners,
        stop: impl Future<Output = ()>,
    ) -> Result<(), Error> {
        if let Some(listener) = listeners.explicit.as_ref().or(listeners.http.as_ref()) {
            let depth = crate::telemetry::detail!(crate::config::Category::VmLifecycle);
            tracing::info!(name: "vm_runner.boot.egress_listening", target: crate::config::Category::VmLifecycle.target(), {
                telemetry.detail = depth,
                addr = %listener.local_addr()?,
            }, "listening");
        }
        let (dns_stop, stopped) = watch::channel(false);
        let mut dns_worker = listeners.udp.take().map(|(socket, address)| {
            let peers = listeners.dns_peers.clone();
            let engine = Arc::clone(&self);
            let runtime = tokio::runtime::Handle::current();
            let dispatch = tracing::dispatcher::get_default(Clone::clone);
            // One sequential UDP worker owns its fixed packet buffer and drains before shutdown.
            tokio::task::spawn_blocking(move || {
                tracing::dispatcher::with_default(&dispatch, || {
                    runtime.block_on(gateway::udp(&engine, socket, address, &peers, stopped))
                })
            })
        });
        let mut workers = tokio::task::JoinSet::new();
        let (refusals, refused) = watch::channel(0_i64);
        let runtime = tokio::runtime::Handle::current();
        let dispatch = tracing::dispatcher::get_default(Clone::clone);
        // One worker coalesces counts, rather than queueing a task/span per refused socket.
        let refusal_worker = tokio::task::spawn_blocking(move || {
            tracing::dispatcher::with_default(&dispatch, || {
                runtime.block_on(connection_refusals(refused));
            });
        });
        tokio::pin!(stop);
        let mut ticker = tokio::time::interval_at(
            Instant::now() + crate::ROLLUP_INTERVAL,
            crate::ROLLUP_INTERVAL,
        );
        let outcome = loop {
            tokio::select! {
                biased;
                _ = &mut stop => break Ok(()),
                _ = ticker.tick() => {
                    if let Ok(mut rollups) = self.rollups.lock() {
                        let batch = rollups.tick();
                        drop(rollups);
                        batch.emit();
                    }
                }
                result = async {
                    match &mut dns_worker {
                        Some(worker) => worker.await,
                        None => std::future::pending().await,
                    }
                } => {
                    dns_worker = None;
                    break match result {
                        Ok(result) => result,
                        Err(error) => Err(error.into()),
                    };
                }
                result = workers.join_next(), if !workers.is_empty() => { if let Some(Err(error)) = result { break Err(Error::from(error)); } }
                accepted = listeners.accept() => {
                    let (stream, peer, protocol) = match accepted {
                        Ok(accepted) => accepted,
                        Err(error) => {
                            tracing::warn!(name: "egress.connect.accept_failed", target: crate::config::Category::EgressConnect.target(), {
                                telemetry.detail = crate::telemetry::detail!(crate::config::Category::EgressConnect), %error,
                            }, "egress accept failed");
                            continue;
                        }
                    };
                    if matches!(protocol, gateway::Protocol::Dns(_))
                        && !listeners.dns_peers.contains(&peer.ip())
                    {
                        gateway::refusal(&self, gateway::Decision::Address, "");
                        continue;
                    }
                    let engine = Arc::clone(&self);
                    let runtime = tokio::runtime::Handle::current();
                    let dispatch = tracing::dispatcher::get_default(Clone::clone);
                    if workers.len() >= self.egress.max_connections.get() as usize {
                        drop(stream);
                        refusals.send_modify(|count| *count += 1);
                        continue;
                    }
                    let started = Instant::now();
                    // The capped JoinSet owns each stream and its synchronous span exports until drained.
                    workers.spawn_blocking(move || tracing::dispatcher::with_default(&dispatch, || {
                        let mut record = ConnectionRecord::default();
                        if let Err(error) = runtime.block_on(engine.bounded_connection(Box::new(stream), &mut record, started, protocol)) {
                            if matches!(protocol, gateway::Protocol::Http) { record.failed(&engine.rollups); }
                            let host = record.host.get_mut().as_deref().map(cut);
                            tracing::warn!(name: "egress.connect.failed", target: crate::config::Category::EgressConnect.target(), {
                                telemetry.detail = crate::telemetry::detail!(crate::config::Category::EgressConnect), %error,
                                server.address = host.as_deref(), egress.connect.host_known = host.is_some(),
                            }, "egress connection failed");
                        }
                    }));
                }
            }
        };
        drop(refusals);
        dns_stop.send_replace(true);
        let mut outcome = outcome;
        if let Some(worker) = dns_worker {
            match worker.await {
                Ok(Ok(())) => (),
                Ok(Err(error)) => outcome = Err(error),
                Err(error) => outcome = Err(error.into()),
            }
        }
        while let Some(result) = workers.join_next().await {
            if let Err(error) = result {
                outcome = Err(error.into());
            }
        }
        if let Err(error) = refusal_worker.await {
            outcome = Err(error.into());
        }
        if let Ok(mut rollups) = self.rollups.lock() {
            let batch = rollups.flush();
            drop(rollups);
            batch.emit();
        }
        outcome
    }
}
async fn connection_refusals(mut refused: watch::Receiver<i64>) {
    let mut exported = 0;
    while refused.changed().await.is_ok() {
        // At most one span per second; a slow exporter only grows the coalesced count.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let total = *refused.borrow_and_update();
        tracing::info!(name: "egress.refused", target: "egress.drop", {
            telemetry.detail = crate::telemetry::detail!(crate::config::Category::EgressDrop),
            egress.decision = Refusal::Connections.decision(),
            egress.refused.count = total - exported,
        }, "egress.refused");
        exported = total;
    }
}
#[derive(Debug, thiserror::Error)]
#[error("egress DNS resolution failed: {0}")]
struct DnsFailed(#[source] std::io::Error);
fn resolved_addresses(
    result: std::io::Result<impl Iterator<Item = SocketAddr>>,
    exceptions: &[ipnet::IpNet],
) -> Result<Vec<SocketAddr>, Error> {
    let addresses: Vec<_> = result.map_err(DnsFailed)?.collect();
    vetted_addresses(&addresses, exceptions)?;
    Ok(addresses)
}
#[derive(Debug, thiserror::Error)]
#[error("egress address refused")]
struct AddressRefused;
fn vetted_addresses<'a>(
    addresses: &'a [SocketAddr],
    exceptions: &[ipnet::IpNet],
) -> Result<&'a [SocketAddr], AddressRefused> {
    if addresses.is_empty()
        || addresses.iter().any(|address| {
            let ip = address.ip().to_canonical();
            !(global_unicast(ip)
                || exceptions
                    .iter()
                    .any(|cidr| cidr.contains(&ip) || cidr.contains(&address.ip())))
        })
    {
        return Err(AddressRefused);
    }
    Ok(addresses)
}
fn global_unicast(ip: IpAddr) -> bool {
    // Stable Rust lacks is_global (rust-lang/rust#27709); exclude IANA special-purpose ranges explicitly.
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, d] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_documentation()
                || a == 0
                || a >= 224
                || (a == 100 && (64..=127).contains(&b))
                || (a == 198 && (18..=19).contains(&b))
                || (a == 192 && b == 0 && c == 0 && !matches!(d, 9 | 10))
                || (a == 192 && b == 88 && c == 99))
        }
        IpAddr::V6(ip) => {
            let s = ip.segments();
            let protocol_exception = matches!(
                s,
                [0x2001, 1, 0, 0, 0, 0, 0, 1..=3]
                    | [0x2001, 3, ..]
                    | [0x2001, 4, 0x112, ..]
                    | [0x2001, 0x20..=0x3f, ..]
            );
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || matches!(
                    s,
                    [0, 0, 0, 0, 0, 0, ..]
                        | [0x64, 0xff9b, 1, ..]
                        | [0x100, 0, 0, 0, ..]
                        | [0x100, 0, 0, 1, ..]
                        | [0x2002, ..]
                        | [0x2001, 0xdb8, ..]
                        | [0x3fff, 0..=0x0fff, ..]
                        | [0x5f00, ..]
                        | [0xfec0..=0xfeff, ..]
                )
                || (s[0] == 0x2001 && s[1] < 0x200 && !protocol_exception)
                || (matches!(s, [0x64, 0xff9b, 0, 0, 0, 0, ..])
                    && !global_unicast(IpAddr::V4(std::net::Ipv4Addr::from(
                        (u32::from(s[6]) << 16) | u32::from(s[7]),
                    )))))
        }
    }
}
#[derive(Debug, thiserror::Error)]
enum ConnectionTimeout {
    #[error("egress idle timeout")]
    Idle,
    #[error("egress maximum lifetime")]
    Lifetime,
}
struct ActiveStream {
    stream: Stream,
    activity: watch::Sender<Instant>,
}
impl AsyncRead for ActiveStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.activity.send_replace(Instant::now());
        }
        result
    }
}
impl AsyncWrite for ActiveStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            self.activity.send_replace(Instant::now());
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
#[derive(Default)]
struct ConnectionRecord {
    host: Cell<Option<String>>,
    // HTTP/1 requests and this connection's classifier are driven by one worker.
    request: Cell<bool>,
    spliced: Cell<bool>,
}
impl ConnectionRecord {
    fn failed(&mut self, rollups: &Arc<Mutex<Rollups>>) {
        if !self.request.get() {
            protocol_refusal(self.host.get_mut().as_deref(), rollups);
        }
    }
}
struct Buffered {
    prefix: Bytes,
    stream: Stream,
}
impl AsyncRead for Buffered {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = buf.remaining().min(self.prefix.len());
            buf.put_slice(&self.prefix.split_to(n));
            Poll::Ready(Ok(()))
        } else {
            Pin::new(&mut self.stream).poll_read(cx, buf)
        }
    }
}
impl AsyncWrite for Buffered {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
struct Spliced {
    upstream: Buffered,
    exchange: Exchange,
    sent: u64,
    received: u64,
}
impl AsyncRead for Spliced {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.upstream).poll_read(cx, buf);
        let read = (buf.filled().len() - before) as u64;
        self.received = self.received.saturating_add(read);
        polled
    }
}
impl AsyncWrite for Spliced {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let polled = Pin::new(&mut self.upstream).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = polled {
            self.sent = self.sent.saturating_add(written as u64);
        }
        polled
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.upstream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.upstream).poll_shutdown(cx)
    }
}
impl Drop for Spliced {
    fn drop(&mut self) {
        let Recorded = self.exchange.spliced(self.sent, self.received);
    }
}
#[derive(Debug, thiserror::Error)]
#[error("invalid egress transport")]
struct RefusalError;
fn client_config(roots: RootCertStore) -> Result<Arc<ClientConfig>, rustls::Error> {
    Ok(Arc::new(
        ClientConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth(),
    ))
}
#[derive(Debug, thiserror::Error)]
#[error(
    "invalid --gateway {0}: unspecified, broadcast, multicast and loopback addresses are forbidden"
)]
pub struct InvalidGateway(std::net::Ipv4Addr);

pub fn validate_gateway(address: std::net::Ipv4Addr) -> Result<(), InvalidGateway> {
    if address.is_unspecified()
        || address.is_broadcast()
        || address.is_multicast()
        || address.is_loopback()
    {
        Err(InvalidGateway(address))
    } else {
        Ok(())
    }
}

pub(crate) struct Gateway {
    engine: Arc<Engine>,
    listeners: gateway::Listeners,
}
impl Gateway {
    pub(crate) async fn bind(
        egress: Egress,
        ca: Ca,
        omit: crate::config::Omit,
        models: Option<models::Route>,
        logins: push::Reader,
    ) -> Result<Self, Error> {
        let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        // For `tests/kvm.rs`, whose made-up site no public authority vouches for.
        if cfg!(debug_assertions)
            && let Some(path) = std::env::var_os("VM_RUNNER_TEST_ROOT")
        {
            roots.add(CertificateDer::from_pem_slice(
                &tokio::fs::read(path).await?,
            )?)?;
        }
        Ok(Self {
            engine: Arc::new(Engine {
                ca,
                egress,
                tls: client_config(roots)?,
                omit,
                rollups: Arc::new(Mutex::new(Rollups::new())),
                models,
                logins,
                sessions: Default::default(),
            }),
            listeners: gateway::Listeners::bind(None, Some(std::net::Ipv4Addr::new(10, 0, 2, 1)))
                .await?,
        })
    }
    pub(crate) fn sign_ins(&self) -> session::SignIns {
        session::SignIns(Arc::clone(&self.engine))
    }
    pub(crate) async fn serve(self, stop: impl Future<Output = ()>) -> Result<(), Error> {
        self.engine.serve(self.listeners, stop).await
    }
}

pub async fn run(
    config: Config,
    profile: &str,
    listen: Option<SocketAddr>,
    gateway: Option<std::net::Ipv4Addr>,
    ca_out: &Path,
) -> Result<(), Error> {
    let selected = config
        .profiles
        .0
        .iter()
        .find(|(name, _)| name == profile)
        .ok_or(RefusalError)?;
    let provider =
        telemetry::init_jail(config.telemetry.as_ref(), profile, &selected.1.shape, None).await?;
    let result = async {
        let (ca, pem) = Ca::new()?;
        tokio::fs::create_dir_all(ca_out).await?;
        tokio::fs::write(ca_out.join("ca.pem"), pem).await?;
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let engine = Arc::new(Engine {
            ca,
            egress: selected.1.egress.clone(),
            tls: client_config(roots)?,
            omit: selected.1.omit(config.telemetry.as_ref()),
            rollups: Arc::new(Mutex::new(Rollups::new())),
            // The standalone egress proxy serves no VM, so it has no subject to assert.
            models: None,
            // Nor does it take commands, so no login ever reaches it.
            logins: push::Logins::new(Vec::new()).reader(),
            sessions: Default::default(),
        });
        engine
            .serve(
                gateway::Listeners::bind(listen, gateway).await?,
                crate::shutdown_signal(),
            )
            .await
    }
    .await;
    tokio::task::spawn_blocking(move || provider.shutdown()).await??;
    result
}
#[cfg(test)]
pub(crate) mod tests;
