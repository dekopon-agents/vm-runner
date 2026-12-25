use super::{Refusal, allowed};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hyper::{
    HeaderMap, Uri,
    header::{self, HeaderValue},
    http::uri::Scheme,
};
use serde::{Deserialize, de::IgnoredAny};
use std::collections::{BTreeMap, BTreeSet};
use tokio::sync::watch;

pub(crate) const HEADER: &str = "x-dekopon-egress-push";
const VERSION: &[u8] = b"v1.";
const MAX_BYTES: usize = 16_384;
const PLACEHOLDER: &str = "dekopon-placeholder.";

/// The `Authorization` value for each exact path, by host.
pub(super) type Hosts = BTreeMap<String, BTreeMap<String, HeaderValue>>;

// No variant carries text from the header: a refusal goes back to the caller and may be logged.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Refused {
    #[error("egress push refused: the header is repeated")]
    Repeated,
    #[error("egress push refused: the header is longer than {MAX_BYTES} bytes")]
    TooLong,
    #[error("egress push refused: the header is not version 1")]
    Version,
    #[error("egress push refused: invalid base64url")]
    Encoding(#[from] base64::DecodeError),
    #[error("egress push refused: invalid JSON ({0:?})")]
    Json(serde_json::error::Category),
    #[error("egress push refused: {}", listed(.0))]
    Content(BTreeSet<Conflict>),
}
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, thiserror::Error)]
pub(crate) enum Conflict {
    #[error("cookies are not supported")]
    Cookies,
    #[error("a grant is not supported")]
    Grant,
    #[error("a token is sent in a form other than bearer")]
    Form,
    #[error("a token names no paths")]
    NoPaths,
    #[error("a token is not a valid header value")]
    Token,
    #[error("two tokens name the same host and path")]
    Ambiguous,
}
fn listed(conflicts: &BTreeSet<Conflict>) -> String {
    let conflicts: Vec<_> = conflicts.iter().map(Conflict::to_string).collect();
    conflicts.join("; ")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    #[serde(rename = "profile")]
    _profile: IgnoredAny,
    grant: Option<IgnoredAny>,
    cookies: Vec<IgnoredAny>,
    tokens: Vec<Token>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Token {
    token: String,
    on: Vec<Target>,
}
#[derive(Deserialize)]
#[serde(tag = "form", rename_all = "camelCase", deny_unknown_fields)]
enum Target {
    Bearer {
        host: String,
        paths: Option<Vec<String>>,
    },
    Token {
        #[serde(rename = "host")]
        _host: IgnoredAny,
        #[serde(rename = "paths")]
        _paths: Option<IgnoredAny>,
    },
    Basic {
        #[serde(rename = "host")]
        _host: IgnoredAny,
        #[serde(rename = "user")]
        _user: IgnoredAny,
        #[serde(rename = "paths")]
        _paths: Option<IgnoredAny>,
    },
}

pub(crate) struct Push(Hosts);
impl Push {
    pub(crate) fn decode(headers: &HeaderMap) -> Result<Option<Self>, Refused> {
        let mut values = headers.get_all(HEADER).iter();
        let Some(value) = values.next() else {
            return Ok(None);
        };
        if values.next().is_some() {
            return Err(Refused::Repeated);
        }
        if value.len() > MAX_BYTES {
            return Err(Refused::TooLong);
        }
        let encoded = value
            .as_bytes()
            .strip_prefix(VERSION)
            .ok_or(Refused::Version)?;
        let wire: Wire = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(encoded)?)
            .map_err(|error| Refused::Json(error.classify()))?;
        let mut hosts = Hosts::new();
        let mut conflicts = BTreeSet::new();
        if !wire.cookies.is_empty() {
            conflicts.insert(Conflict::Cookies);
        }
        if wire.grant.is_some() {
            conflicts.insert(Conflict::Grant);
        }
        for Token { token, on } in wire.tokens {
            let bearer = match HeaderValue::try_from(format!("Bearer {token}")) {
                Ok(mut bearer) => {
                    bearer.set_sensitive(true);
                    bearer
                }
                Err(_invalid) => {
                    conflicts.insert(Conflict::Token);
                    continue;
                }
            };
            if on.is_empty() {
                conflicts.insert(Conflict::NoPaths);
            }
            for target in on {
                let Target::Bearer { host, paths } = target else {
                    conflicts.insert(Conflict::Form);
                    continue;
                };
                let paths = paths.unwrap_or_default();
                if paths.is_empty() {
                    conflicts.insert(Conflict::NoPaths);
                }
                let kept = hosts.entry(canonical(&host)).or_default();
                for path in paths {
                    if kept
                        .insert(path, bearer.clone())
                        .is_some_and(|earlier| earlier != bearer)
                    {
                        conflicts.insert(Conflict::Ambiguous);
                    }
                }
            }
        }
        if conflicts.is_empty() {
            Ok(Some(Self(hosts)))
        } else {
            Err(Refused::Content(conflicts))
        }
    }
}

/// The jail API writes a session's logins here and its gateway reads them. They live as long as
/// the jail process, which is as long as the VM.
pub(crate) struct Logins {
    allow: Vec<String>,
    kept: watch::Sender<Hosts>,
}
impl Logins {
    pub(crate) fn new(allow: Vec<String>) -> Self {
        Self {
            allow,
            kept: watch::Sender::new(Hosts::new()),
        }
    }
    pub(crate) fn reader(&self) -> Reader {
        Reader(self.kept.subscribe())
    }
    pub(crate) fn keep(&self, push: Push) {
        self.kept.send_modify(|kept| {
            kept.extend(
                push.0
                    .into_iter()
                    .filter(|(host, _)| allowed(host, &self.allow)),
            );
        });
    }
}
pub(crate) struct Reader(watch::Receiver<Hosts>);
impl Reader {
    /// The real login for a request, `None` when no login is kept for its host. On a host that has
    /// one, anything but the placeholder alone on a named path over HTTPS is refused.
    pub(super) fn login(
        &self,
        uri: &Uri,
        headers: &HeaderMap,
    ) -> Result<Option<HeaderValue>, Refusal> {
        let kept = self.0.borrow();
        let host = canonical(uri.host().unwrap_or_default());
        let Some(paths) = kept.get(&host) else {
            return Ok(None);
        };
        if uri.scheme() != Some(&Scheme::HTTPS) || !only_placeholder(headers, &host) {
            return Err(Refusal::Credential);
        }
        paths
            .get(uri.path())
            .cloned()
            .map(Some)
            .ok_or(Refusal::Credential)
    }
}
pub(super) fn canonical(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}
fn only_placeholder(headers: &HeaderMap, host: &str) -> bool {
    let mut given = headers.get_all(header::AUTHORIZATION).iter();
    let (Some(authorization), None) = (given.next(), given.next()) else {
        return false;
    };
    let placeholder = authorization
        .to_str()
        .ok()
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .and_then(|(_, token)| token.strip_prefix(PLACEHOLDER));
    // The placeholder beside another key could still bill, and so deliver to, the other account.
    let other_key = headers
        .keys()
        .any(|name| name == header::COOKIE || name.as_str().ends_with("api-key"));
    placeholder == Some(host) && !other_key
}

#[cfg(test)]
pub(crate) mod tests;
