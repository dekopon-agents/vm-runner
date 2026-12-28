use crate::{
    config::{Category, Names, Requirements},
    egress::session::{Failed, SignIn, Site},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hyper::HeaderMap;
use poem_openapi::{Enum, Object};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

pub(crate) const HEADER: &str = "x-dekopon-vm-precondition";
pub(crate) const SESSION: &str = "x-dekopon-vm-session";
pub(crate) const JWT: &str = "jwt";
const LIMIT: usize = 16_384;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Enum, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[oai(rename = "PreconditionStage", rename_all = "snake_case")]
enum Stage {
    Verify,
    SignIn,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Enum, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[oai(rename = "PreconditionCode", rename_all = "snake_case")]
enum Code {
    Missing,
    WrongKind,
    Oversize,
    Malformed,
    Duplicate,
    Undeclared,
    ExpiresTooSoon,
    NotAllowed,
    Refused,
    NoSession,
    Unreachable,
}

#[derive(Debug, Deserialize, Serialize, Object, PartialEq, Eq)]
#[oai(rename = "PreconditionFailure")]
pub(crate) struct Failure {
    name: String,
    kind: String,
    stage: Stage,
    code: Code,
    retryable: bool,
    /// What the site answered the sign-in with.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[oai(skip_serializing_if_is_none)]
    status: Option<u16>,
    /// Why. For `refused` it is what the site said, at most 4 KiB of it, and for `no_session` it ends
    /// with that. A copy of the login in it reads `[login]`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[oai(skip_serializing_if_is_none)]
    message: Option<String>,
}

impl Failure {
    fn verify(name: &str, code: Code) -> Self {
        let message = matches!(code, Code::NotAllowed)
            .then(|| "the login's aud must be one https origin that the profile opens".into());
        Self {
            name: name.into(),
            kind: JWT.into(),
            stage: Stage::Verify,
            code,
            retryable: matches!(code, Code::ExpiresTooSoon),
            status: None,
            message,
        }
    }

    pub(crate) fn sign_in(name: &str, failed: Failed) -> Self {
        let said = failed.to_string();
        let (code, status, retryable, message) = match failed {
            Failed::Site(_) => (Code::NotAllowed, None, false, said),
            Failed::Refused(status, words) => {
                (Code::Refused, Some(status), status.is_server_error(), words)
            }
            Failed::NoSession(status, _, words) => {
                let message = match words.as_str() {
                    "" => said,
                    words => format!("{said}: {words}"),
                };
                (Code::NoSession, Some(status), false, message)
            }
            // The site may have taken the login before it went silent.
            Failed::Unreachable(_) => {
                let message = format!("{said}; send the command again with a new login");
                (Code::Unreachable, None, true, message)
            }
        };
        Self {
            name: name.into(),
            kind: JWT.into(),
            stage: Stage::SignIn,
            code,
            retryable,
            status: status.map(|status| status.as_u16()),
            message: Some(message).filter(|message| !message.is_empty()),
        }
    }
}

pub(crate) fn unused(headers: &HeaderMap) {
    if headers.contains_key(HEADER) {
        tracing::info!(name: "vm_runner.exec.preconditions_unused", target: Category::VmLifecycle.target(), {
            telemetry.detail = crate::telemetry::detail!(Category::VmLifecycle),
            outcome = "unused",
        }, "unused preconditions");
    }
}

pub(crate) fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

pub(crate) struct Login {
    pub name: String,
    pub to: SignIn,
}

/// Which declared logins a command must bring.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Needed {
    /// It starts the VM.
    All,
    /// The VM runs, so whatever it brought.
    Any,
}

#[derive(Debug)]
enum JwtProblem {
    Signature,
    Decode,
    Expiry,
    IssuedAt,
}

struct Claims {
    exp: u64,
    aud: Option<String>,
}

fn claims(value: &str, now: u64) -> Result<Claims, JwtProblem> {
    let (_, signature) = value.rsplit_once('.').ok_or(JwtProblem::Signature)?;
    if signature.is_empty() || URL_SAFE_NO_PAD.decode(signature).is_err() {
        return Err(JwtProblem::Signature);
    }
    let Ok(token) = jsonwebtoken::dangerous::insecure_decode::<Names<Value>>(value) else {
        return Err(JwtProblem::Decode);
    };
    let claims = token.claims;
    let exp = claims
        .get("exp")
        .and_then(Value::as_u64)
        .ok_or(JwtProblem::Expiry)?;
    if exp > now.saturating_add(300) || claims.0.iter().filter(|(key, _)| key == "exp").count() != 1
    {
        return Err(JwtProblem::Expiry);
    }
    if let Some(iat) = claims.get("iat") {
        let iat = iat.as_u64().ok_or(JwtProblem::IssuedAt)?;
        if iat >= exp
            || exp - iat > 300
            || claims.0.iter().filter(|(key, _)| key == "iat").count() != 1
        {
            return Err(JwtProblem::IssuedAt);
        }
    }
    let mut audiences = claims.0.iter().filter(|(key, _)| key == "aud");
    let aud = match (audiences.next(), audiences.next()) {
        (Some((_, Value::String(aud))), None) => Some(aud.clone()),
        _ => None,
    };
    Ok(Claims { exp, aud })
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Received {
    Object(Names<Value>),
    Invalid(serde::de::IgnoredAny),
}

fn decode(headers: &HeaderMap) -> Result<Vec<Received>, Vec<Code>> {
    let mut values = headers.get_all(HEADER).iter();
    let Some(value) = values.next() else {
        return Ok(Vec::new());
    };
    let mut errors = Vec::new();
    if values.next().is_some() {
        errors.push(Code::Duplicate);
    }
    if value.len() > LIMIT {
        errors.push(Code::Oversize);
    }
    let Some(encoded) = value.as_bytes().strip_prefix(b"v1.") else {
        errors.push(Code::Malformed);
        return Err(errors);
    };
    if !errors.is_empty() {
        if encoded.len() % 4 == 1
            || !encoded
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            errors.push(Code::Malformed);
        }
        return Err(errors);
    }
    let Ok(bytes) = URL_SAFE_NO_PAD.decode(encoded) else {
        return Err(vec![Code::Malformed]);
    };
    match serde_json::from_slice(&bytes) {
        Ok(entries) => Ok(entries),
        Err(error) => {
            tracing::Span::current().record("json.error", tracing::field::debug(error.classify()));
            Err(vec![Code::Malformed])
        }
    }
}

pub(crate) fn verify(
    required: &Requirements,
    allow: &[String],
    headers: &HeaderMap,
    needed: Needed,
    now: u64,
) -> Result<Vec<Login>, Vec<Failure>> {
    let span = tracing::info_span!(target: Category::VmLifecycle.target(), "precondition.verify",
        telemetry.detail = crate::telemetry::detail!(Category::VmLifecycle),
        ?needed, names = tracing::field::debug(required.keys().collect::<Vec<_>>()),
        kinds = tracing::field::debug(required.0.iter().map(|(_,r)| &r.kind).collect::<Vec<_>>()),
        ids = tracing::field::Empty, outcome = tracing::field::Empty, json.error = tracing::field::Empty, jwt.error = tracing::field::Empty);
    span.in_scope(|| {
        let mut failures = Vec::new();
        let mut seen = BTreeSet::new();
        let mut logins: Vec<Login> = Vec::new();
        let received = match decode(headers) {
            Ok(received) => received,
            Err(codes) => {
                span.record("outcome", "failed");
                return Err(required
                    .keys()
                    .flat_map(|name| codes.iter().map(move |code| Failure::verify(name, *code)))
                    .collect());
            }
        };
        let mut ids = Vec::new();
        for item in received {
            let Received::Object(fields) = item else {
                failures.push(Failure::verify("", Code::Malformed));
                continue;
            };
            let string = |key| fields.get(key).and_then(Value::as_str);
            let name = string("name")
                .filter(|name| valid_name(name))
                .unwrap_or_default();
            let mut fail = |code| failures.push(Failure::verify(name, code));
            let requirement = required.get(name);
            if !name.is_empty() {
                if !seen.insert(name.to_owned()) {
                    fail(Code::Duplicate)
                }
                if requirement.is_none() {
                    fail(Code::Undeclared)
                }
            }
            let kind = string("kind");
            let id = string("id").filter(|id| valid_name(id));
            let value = string("value");
            let expires_at = fields.get("expiresAt").and_then(Value::as_u64);
            let claims = value.and_then(|value| match claims(value, now) {
                Ok(claims) => Some(claims),
                Err(problem) => {
                    span.record("jwt.error", tracing::field::debug(problem));
                    None
                }
            });
            let exp = claims.as_ref().map(|claims| claims.exp);
            if fields.0.len() != 5
                || name.is_empty()
                || kind.is_none()
                || id.is_none()
                || exp.is_none()
                || exp != expires_at
            {
                fail(Code::Malformed);
            }
            if kind.is_some_and(|kind| kind != JWT) {
                fail(Code::WrongKind);
            }
            if exp.into_iter().chain(expires_at).any(|expiry| {
                expiry <= now || requirement.is_some_and(|r| expiry - now < r.min_remaining_seconds)
            }) {
                fail(Code::ExpiresTooSoon);
            }
            if let Some(id) = id {
                ids.push((name.to_owned(), id.to_owned()));
            }
            let (Some(claims), Some(value), Some(requirement)) = (claims, value, requirement)
            else {
                continue;
            };
            let site = claims.aud.and_then(|aud| Site::opened(&aud, allow));
            let Some(site) = site else {
                failures.push(Failure::verify(name, Code::NotAllowed));
                continue;
            };
            // Under two names it would be sent twice.
            if logins
                .iter()
                .any(|login| login.name != name && login.to.login == value)
            {
                failures.push(Failure::verify(name, Code::Duplicate));
                continue;
            }
            logins.push(Login {
                name: name.into(),
                to: SignIn {
                    site,
                    path: requirement.sign_in.clone(),
                    cookie: requirement.cookie.clone(),
                    login: value.into(),
                },
            });
        }
        if let Needed::All = needed {
            for name in required.keys().filter(|name| !seen.contains(*name)) {
                failures.push(Failure::verify(name, Code::Missing));
            }
        }
        span.record("ids", tracing::field::debug(ids));
        if failures.is_empty() {
            span.record("outcome", "verified");
            Ok(logins)
        } else {
            span.record("outcome", "failed");
            Err(failures)
        }
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::{Value, json};

    pub(crate) fn required() -> Requirements {
        let one = json!({"kind":"jwt","signIn":"/sessions/pass","cookie":"_site_session"});
        serde_json::from_value(json!({"one":one,"two":one})).unwrap()
    }

    pub(crate) fn entry(name: &str, exp: u64) -> Value {
        entry_for(name, exp, &json!("https://site.example"), name)
    }

    pub(crate) fn entry_for(name: &str, exp: u64, aud: &Value, id: &str) -> Value {
        let value = format!(
            "{}.{}.AA",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256"}"#),
            URL_SAFE_NO_PAD.encode(json!({"exp":exp,"aud":aud,"jti":id}).to_string())
        );
        json!({"name":name,"kind":"jwt","value":value,"id":format!("receipt-{name}"),"expiresAt":exp})
    }

    pub(crate) fn header(entries: &Value) -> String {
        format!("v1.{}", URL_SAFE_NO_PAD.encode(entries.to_string()))
    }

    fn verified(headers: &HeaderMap, needed: Needed) -> Result<Vec<Login>, Vec<Code>> {
        let allow = [
            "https://site.example".into(),
            "http://plain.example".into(),
            "https://*.family.example:8443".into(),
        ];
        verify(&required(), &allow, headers, needed, 100)
            .map_err(|failures| failures.into_iter().map(|f| f.code).collect())
    }

    fn given(value: &str) -> HeaderMap {
        HeaderMap::from_iter([(HEADER.parse().unwrap(), value.parse().unwrap())])
    }

    fn codes(value: &str) -> Vec<Code> {
        verified(&given(value), Needed::All)
            .err()
            .unwrap_or_default()
    }

    #[test]
    fn a_running_vm_needs_no_login_and_every_one_it_is_brought_is_checked() {
        let brought = |entries: Value| verified(&given(&header(&entries)), Needed::Any);
        assert!(verified(&HeaderMap::new(), Needed::Any).unwrap().is_empty());
        let logins = brought(json!([entry("two", 200)])).unwrap();
        assert_eq!(logins[0].name, "two");
        for (entries, code) in [
            (json!([entry("two", 120)]), Code::ExpiresTooSoon),
            (json!([entry("three", 200)]), Code::Undeclared),
        ] {
            assert_eq!(brought(entries).err().unwrap(), [code]);
        }
        assert_eq!(
            verified(&HeaderMap::new(), Needed::All).err().unwrap(),
            [Code::Missing; 2]
        );
    }

    #[test]
    fn one_login_under_two_names_is_refused_so_it_is_never_sent_twice() {
        let one = entry("one", 200);
        let mut two = entry("two", 200);
        two["value"] = one["value"].clone();
        assert_eq!(codes(&header(&json!([one, two]))), [Code::Duplicate]);
    }

    #[test]
    fn a_login_is_only_for_one_exact_https_origin_that_the_profile_opens() {
        let site = |aud: Value| {
            let one = entry_for("one", 200, &aud, "one");
            verified(&given(&header(&json!([one]))), Needed::Any).map(|l| l[0].to.site.to_string())
        };
        for (aud, origin) in [
            ("https://site.example", "https://site.example"),
            ("https://SITE.example.:443/", "https://site.example"),
            (
                "https://a.family.example:8443",
                "https://a.family.example:8443",
            ),
        ] {
            assert_eq!(site(json!(aud)).unwrap(), origin);
        }
        for aud in [
            json!("https://elsewhere.example"),
            json!("https://site.example:8443"),
            json!("https://a.family.example"),
            json!("https://*.family.example:8443"),
            json!("http://plain.example"),
            json!("https://plain.example"),
            json!("https://site.example/path"),
            json!("https://user@site.example"),
            json!("site.example"),
            json!(["https://site.example", "https://elsewhere.example"]),
            json!(null),
        ] {
            assert_eq!(site(aud.clone()).unwrap_err(), [Code::NotAllowed], "{aud}");
        }
    }

    #[test]
    fn preconditions_check_every_entry_and_both_lifetime_boundaries() {
        let one = entry("one", 130);
        let two = entry("two", 400);
        assert!(codes(&header(&json!([one, two]))).is_empty());
        let mut wrong = entry("one", 129);
        wrong["kind"] = json!("other");
        let mut bad = entry("two", 400);
        bad["value"] = json!("invalid");
        assert_eq!(
            codes(&header(&json!([wrong, bad]))),
            [Code::WrongKind, Code::ExpiresTooSoon, Code::Malformed]
        );
        bad = entry("two", 401);
        assert_eq!(codes(&header(&json!([one, bad]))), [Code::Malformed]);
        bad = entry("two", 129);
        bad["expiresAt"] = json!(400);
        assert_eq!(
            codes(&header(&json!([one, bad]))),
            [Code::Malformed, Code::ExpiresTooSoon]
        );
        assert_eq!(
            codes(&header(&json!([one, one, two, entry("extra", 200)]))),
            [Code::Duplicate, Code::Undeclared]
        );
        assert_eq!(
            codes(&header(&json!([{"name":"one"},entry("two",120)]))),
            [Code::Malformed, Code::ExpiresTooSoon]
        );
    }

    #[test]
    fn malformed_preconditions_still_report_other_kind_and_lifetime_errors() {
        let two = entry("two", 200);
        for field in ["id", "expiresAt", "value"] {
            let mut one = entry("one", 125);
            one["kind"] = json!("other");
            one.as_object_mut().unwrap().remove(field);
            assert_eq!(
                codes(&header(&json!([one, two]))),
                [Code::Malformed, Code::WrongKind, Code::ExpiresTooSoon],
                "{field}"
            );
        }
    }

    #[test]
    fn preconditions_require_an_exp_claim_in_a_json_object() {
        let mut one = entry("one", 180);
        one["value"] = json!(format!(
            "{}.{}.AA",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256"}"#),
            URL_SAFE_NO_PAD.encode("[180,90]")
        ));
        assert_eq!(
            codes(&header(&json!([one, entry("two", 180)]))),
            [Code::Malformed]
        );
    }

    #[test]
    fn preconditions_reject_repeated_malformed_and_oversize_headers() {
        for value in ["v2.AA", "v1.!!", "v1.e30", &"x".repeat(LIMIT)] {
            assert_eq!(codes(value), [Code::Malformed; 2]);
        }
        assert_eq!(
            codes(&format!("v1.{}", "A".repeat(LIMIT))),
            [Code::Oversize; 2]
        );
        assert_eq!(
            codes(&"x".repeat(LIMIT + 1)),
            [
                Code::Oversize,
                Code::Malformed,
                Code::Oversize,
                Code::Malformed
            ]
        );
        let mut headers = HeaderMap::new();
        headers.append(HEADER, "v1.W10".parse().unwrap());
        headers.append(HEADER, "v1.W10".parse().unwrap());
        assert_eq!(
            verified(&headers, Needed::Any).err().unwrap(),
            [Code::Duplicate; 2]
        );
    }

    #[test]
    fn precondition_config_collects_bad_names_kinds_and_minimums() {
        let mut config: crate::config::Config =
            serde_yaml_ng::from_str(include_str!("../examples/vm-runner.yaml")).unwrap();
        let profile = &mut config.profiles.0[0].1;
        assert!(profile.models_enabled());
        profile.preconditions = required();
        assert_eq!(
            profile
                .preconditions
                .get("one")
                .unwrap()
                .min_remaining_seconds,
            30
        );
        assert!(!profile.models_enabled());
        profile.models = Some(true);
        assert!(profile.models_enabled());
        profile.preconditions = serde_json::from_value(json!({"../bad":{"kind":"bad","minRemainingSeconds":300,"signIn":"/","cookie":"c"},"two":{"kind":"jwt","minRemainingSeconds":299,"signIn":"/in?to=home","cookie":"c"}})).unwrap();
        let errors = config
            .conflicts()
            .into_iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>();
        assert_eq!(errors.len(), 3);
        for key in ["../bad", "../bad.kind", "../bad.minRemainingSeconds"] {
            assert!(errors.iter().any(|e| e.ends_with(key)));
        }
    }
}
