use super::{Engine, Error, allowed_destination, models, push::canonical};
use http_body_util::{BodyExt, Empty};
use hyper::{
    HeaderMap, Request, StatusCode, Uri,
    body::{Bytes, Incoming},
    header::{self, HeaderValue},
    http::uri::{PathAndQuery, Scheme},
};
use hyper_util::rt::TokioIo;
use k8s_openapi::jiff::{Timestamp, fmt::rfc2822};
use std::{
    collections::BTreeMap,
    fmt,
    sync::{Arc, OnceLock},
};
use tokio::{
    sync::watch,
    time::{Instant, timeout_at},
};

const WORDS: usize = 4096;

pub(crate) fn valid_path(path: &str) -> bool {
    path.starts_with('/')
        && path
            .parse::<PathAndQuery>()
            .is_ok_and(|parsed| parsed.as_str() == path)
}
pub(crate) fn valid_cookie(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'=' | b';' | b','))
}

/// An HTTPS origin the profile opens. Only one of these is ever sent a login.
#[derive(Clone)]
pub(crate) struct Site {
    host: String,
    port: u16,
}
impl Site {
    pub(crate) fn opened(origin: &str, allow: &[String]) -> Option<Self> {
        let (host, _name, port) = models::upstream(origin).ok()?;
        let host = canonical(&host);
        allowed_destination(&host, "https", port, allow).then_some(Self { host, port })
    }
}
impl fmt::Display for Site {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.port {
            443 => write!(f, "https://{}", self.host),
            port => write!(f, "https://{}:{port}", self.host),
        }
    }
}

/// A login, where its site takes it, and the one cookie the site answers with that is held here.
pub(crate) struct SignIn {
    pub(crate) site: Site,
    pub(crate) path: String,
    pub(crate) cookie: String,
    pub(crate) login: String,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum Failed {
    #[error(transparent)]
    Site(#[from] SiteRefusal),
    #[error("the site answered {0}")]
    Refused(StatusCode, String),
    #[error("the site answered {0} and set no {1} cookie")]
    NoSession(StatusCode, String, String),
    #[error("the site could not be reached: {0}")]
    Unreachable(#[from] Error),
}

#[derive(Clone, PartialEq, Eq)]
struct Held {
    name: String,
    value: Vec<u8>,
}

/// The session cookie of each host the VM is signed in to, in the jail's memory only.
#[derive(Default)]
pub(super) struct Sessions(watch::Sender<BTreeMap<String, Held>>, OnceLock<String>);

#[derive(Debug, thiserror::Error)]
pub(crate) enum SiteRefusal {
    #[error("Sign in to a site under {0} first.")]
    Unbound(String),
    #[error("This VM is on {0}. Start a new VM for another site.")]
    Other(String),
}

pub(super) enum Access {
    Visit,
    SignIn,
}

impl Engine {
    pub(super) fn check_site(&self, host: &str, access: Access) -> Result<(), SiteRefusal> {
        let Some(family) = &self.egress.one_site_of else {
            return Ok(());
        };
        let host = canonical(host);
        let Some(prefix) = host.strip_suffix(family) else {
            return Ok(());
        };
        let label = match prefix.strip_suffix('.') {
            // Hickory escapes a dot inside a single DNS label as `\.`.
            Some(labels) => labels
                .rsplit('.')
                .next()
                .filter(|label| !label.is_empty() && !labels.contains(r"\.")),
            None if prefix.is_empty() => None,
            None => return Ok(()),
        };
        let Sessions(_, chosen) = &self.sessions;
        if let (Access::SignIn, Some(label)) = (access, label) {
            chosen.get_or_init(|| label.to_owned());
        }
        match chosen.get() {
            Some(site) if label == Some(site.as_str()) => Ok(()),
            Some(site) => Err(SiteRefusal::Other(format!("{site}.{family}"))),
            None => Err(SiteRefusal::Unbound(family.clone())),
        }
    }
}

/// Where a request went, and the session it left with.
pub(super) struct Sent {
    host: String,
    held: Option<Held>,
}

enum Set {
    To(Vec<u8>),
    Ended,
}

fn pair(cookie: &[u8]) -> (&[u8], &[u8]) {
    let mut parts = cookie.splitn(2, |byte| *byte == b'=');
    let mut part = || parts.next().unwrap_or_default().trim_ascii();
    (part(), part())
}

// Browsers let Max-Age outrank Expires and pass over a date they cannot read.
fn deleted(attributes: &str) -> bool {
    let last = |name: &str| {
        let mut pairs = attributes
            .split(';')
            .filter_map(|attribute| attribute.split_once('='));
        pairs
            .rfind(|(key, _)| key.trim().eq_ignore_ascii_case(name))
            .map(|(_, value)| value.trim())
    };
    if let Some(seconds) = last("max-age").and_then(|value| value.parse::<i64>().ok()) {
        return seconds <= 0;
    }
    let Some(date) = last("expires") else {
        return false;
    };
    let date = date.split_once(',').map_or(date, |(_weekday, date)| date);
    [date.to_owned(), date.replacen('-', " ", 2)]
        .iter()
        .find_map(|date| rfc2822::parse(date.trim()).ok())
        .is_some_and(|date| date.timestamp() <= Timestamp::now())
}

/// Takes the named cookie out of an answer and says what the answer made of it.
fn take(headers: &mut HeaderMap, name: &str) -> Option<Set> {
    let mut set = None;
    let kept: Vec<_> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter(|line| {
            let mut parts = line.as_bytes().splitn(2, |byte| *byte == b';');
            let (key, value) = pair(parts.next().unwrap_or_default());
            if key != name.as_bytes() {
                return true;
            }
            let attributes = String::from_utf8_lossy(parts.next().unwrap_or_default());
            set = Some(if value.is_empty() || deleted(&attributes) {
                Set::Ended
            } else {
                Set::To(value.to_vec())
            });
            false
        })
        .cloned()
        .collect();
    if set.is_some() {
        headers.remove(header::SET_COOKIE);
        for line in kept {
            headers.append(header::SET_COOKIE, line);
        }
    }
    set
}

impl Sessions {
    /// Puts the held cookie on a request, in place of any the guest sent by that name.
    pub(super) fn attach(&self, uri: &Uri, headers: &mut HeaderMap) -> Result<Sent, Error> {
        let host = canonical(uri.host().unwrap_or_default());
        let https = uri.scheme() == Some(&Scheme::HTTPS);
        let held = self.0.borrow().get(&host).filter(|_| https).cloned();
        if let Some(held) = &held {
            let mut cookies = Vec::new();
            for line in headers.get_all(header::COOKIE) {
                let kept: Vec<_> = line
                    .as_bytes()
                    .split(|byte| *byte == b';')
                    .filter(|cookie| pair(cookie).0 != held.name.as_bytes())
                    .collect();
                let kept = kept.join(&b';');
                if !kept.trim_ascii().is_empty() {
                    cookies.extend_from_slice(kept.trim_ascii());
                    cookies.extend_from_slice(b"; ");
                }
            }
            cookies.extend_from_slice(held.name.as_bytes());
            cookies.push(b'=');
            cookies.extend_from_slice(&held.value);
            let mut cookies = HeaderValue::from_bytes(&cookies)?;
            cookies.set_sensitive(true);
            headers.insert(header::COOKIE, cookies);
        }
        Ok(Sent { host, held })
    }

    /// Hides the held cookie from the guest and keeps what the site changed it to. An answer to a
    /// request that left with another session, or none, changes nothing.
    pub(super) fn capture(&self, sent: &Sent, headers: &mut HeaderMap) {
        self.0.send_if_modified(|sessions| {
            let current = sessions.get(&sent.host).cloned();
            let same = current.is_some() && current == sent.held;
            let mut changed = false;
            for held in [&sent.held, &current].into_iter().flatten() {
                let Some(set) = take(headers, &held.name) else {
                    continue;
                };
                if same {
                    changed = true;
                    match set {
                        Set::Ended => sessions.remove(&sent.host),
                        Set::To(value) => {
                            let name = held.name.clone();
                            sessions.insert(sent.host.clone(), Held { name, value })
                        }
                    };
                }
            }
            changed
        });
    }
}

/// Signs the VM in to sites, by the way its own requests go out.
pub(crate) struct SignIns(pub(super) Arc<Engine>);
impl SignIns {
    /// Sends the login once and holds the session the site answers with. A failure leaves an
    /// earlier session as it was.
    pub(crate) async fn sign_in(&self, to: &SignIn, ends: Instant) -> Result<(), Failed> {
        self.0.check_site(&to.site.host, Access::SignIn)?;
        let value = self.present(to, ends).await??;
        let name = to.cookie.clone();
        self.0.sessions.0.send_modify(|sessions| {
            sessions.insert(to.site.host.clone(), Held { name, value });
        });
        Ok(())
    }

    async fn present(&self, to: &SignIn, ends: Instant) -> Result<Result<Vec<u8>, Failed>, Error> {
        let uri: Uri = format!("{}{}", to.site, to.path).parse()?;
        let mut bearer = HeaderValue::try_from(format!("Bearer {}", to.login))?;
        bearer.set_sensitive(true);
        let request = Request::post(uri.path_and_query().map_or("/", |path| path.as_str()))
            .header(
                header::HOST,
                uri.authority().map_or("", |site| site.as_str()),
            )
            .header(header::AUTHORIZATION, bearer)
            .header(header::USER_AGENT, "vm-runner")
            .header(header::CONTENT_LENGTH, 0)
            .header(header::CONNECTION, "close")
            .body(Empty::<Bytes>::new())?;
        let stream = timeout_at(ends, self.0.connect(&uri)).await??;
        let (mut sender, driver) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        let exchange = async {
            let answer = timeout_at(ends, sender.send_request(request)).await??;
            let (mut parts, body) = answer.into_parts();
            let status = parts.status;
            let taken = status.is_success() || status.is_redirection();
            // The page of a site that signed the VM in is not waited for.
            if taken && let Some(Set::To(value)) = take(&mut parts.headers, &to.cookie) {
                return Ok(Ok(value));
            }
            let words = words(body, &to.login, ends).await;
            Ok(Err(if taken {
                Failed::NoSession(status, to.cookie.clone(), words)
            } else {
                Failed::Refused(status, words)
            }))
        };
        tokio::pin!(driver, exchange);
        tokio::select! {
            biased;
            answer = &mut exchange => answer,
            // The exchange has the connection's error, if there was one, and what came before it.
            _ended = &mut driver => exchange.await,
        }
    }
}

// The status is the answer. A page that stalls or breaks off only shortens its words.
async fn words(mut body: Incoming, login: &str, ends: Instant) -> String {
    let mut bytes = Vec::new();
    while bytes.len() < WORDS + login.len()
        && let Ok(Some(Ok(frame))) = timeout_at(ends, body.frame()).await
    {
        if let Some(data) = frame.data_ref() {
            bytes.extend_from_slice(data);
        }
    }
    let mut text = without(&String::from_utf8_lossy(&bytes), login);
    text.truncate(text.floor_char_boundary(WORDS));
    text
}

// HTML, JSON and URL escapes leave a JWT as it was, but the site may have cut it short. Its first
// part names only the algorithm and key, so it marks where a copy starts.
fn without(text: &str, login: &str) -> String {
    let (head, rest) = login.split_at(login.find('.').map_or(login.len(), |dot| dot + 1));
    let mut parts = text.split(head);
    let mut kept = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        kept.push_str("[login]");
        kept.push_str(part.strip_prefix(rest).unwrap_or_else(|| {
            part.trim_start_matches(|c: char| {
                c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')
            })
        }));
    }
    kept
}

#[cfg(test)]
pub(crate) mod tests;
