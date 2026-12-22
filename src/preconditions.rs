use crate::config::{Category, Names, Requirements};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hyper::HeaderMap;
use poem_openapi::{Enum, Object};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

pub(crate) const HEADER: &str = "x-dekopon-vm-precondition";
pub(crate) use crate::controller::SESSION_HEADER as SESSION;
pub(crate) const WAITING: &str = "awaiting preconditions";
pub(crate) const JWT: &str = "jwt";
const LIMIT: usize = 16_384;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Enum, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[oai(rename = "PreconditionStage", rename_all = "snake_case")]
pub(crate) enum Stage {
    Verify,
    Deliver,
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
    DeliverIo,
}

#[derive(Debug, Deserialize, Serialize, Object, PartialEq, Eq)]
#[oai(rename = "PreconditionFailure")]
pub(crate) struct Failure {
    name: String,
    kind: String,
    stage: Stage,
    code: Code,
    retryable: bool,
}

impl Failure {
    pub fn is_delivery_for(&self, required: &Requirements) -> bool {
        required.get(&self.name).is_some()
            && *self == Self::new(&self.name, Stage::Deliver, self.code)
    }

    fn new(name: &str, stage: Stage, code: Code) -> Self {
        Self {
            name: name.into(),
            kind: JWT.into(),
            stage,
            code,
            retryable: matches!(code, Code::ExpiresTooSoon | Code::DeliverIo),
        }
    }
}

pub(crate) fn delivery_failed(required: &Requirements) -> Vec<Failure> {
    required
        .keys()
        .map(|name| Failure::new(name, Stage::Deliver, Code::DeliverIo))
        .collect()
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Unconfirmed {
    preconditions: Vec<usize>,
}

impl Unconfirmed {
    pub fn files(required: &[String], installed: &[String]) -> Self {
        let mut preconditions: Vec<_> = required
            .iter()
            .enumerate()
            .filter_map(|(i, name)| (!installed.contains(name)).then_some(i))
            .collect();
        if preconditions.is_empty() {
            preconditions.extend(0..required.len());
        }
        Self { preconditions }
    }

    pub fn failures(&self, required: &Requirements) -> Option<Vec<Failure>> {
        let names = required.sorted_names();
        if self.preconditions.is_empty() || !self.preconditions.is_sorted_by(|a, b| a < b) {
            return None;
        }
        self.preconditions
            .iter()
            .map(|&i| {
                names
                    .get(i)
                    .map(|name| Failure::new(name, Stage::Deliver, Code::DeliverIo))
            })
            .collect()
    }
}

pub(crate) fn unused(headers: &HeaderMap) {
    if headers.contains_key(HEADER) {
        tracing::info!(name: "vm_runner.boot.preconditions_unused", target: Category::VmLifecycle.target(), {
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

pub(crate) struct Entry {
    pub name: String,
    pub value: String,
}

#[derive(Debug)]
enum JwtProblem {
    Signature,
    Decode,
    Expiry,
    IssuedAt,
}

fn jwt_expiry(value: &str, now: u64) -> Result<u64, JwtProblem> {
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
    Ok(exp)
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
    headers: &HeaderMap,
    stage: Stage,
    now: u64,
) -> Result<Vec<Entry>, Vec<Failure>> {
    let span = tracing::info_span!(target: Category::VmLifecycle.target(), "precondition.verify",
        telemetry.detail = crate::telemetry::detail!(Category::VmLifecycle),
        ?stage, names = tracing::field::debug(required.keys().collect::<Vec<_>>()),
        kinds = tracing::field::debug(required.0.iter().map(|(_,r)| &r.kind).collect::<Vec<_>>()),
        ids = tracing::field::Empty, outcome = tracing::field::Empty, json.error = tracing::field::Empty, jwt.error = tracing::field::Empty);
    span.in_scope(|| {
        let mut failures = Vec::new();
        let mut seen = BTreeSet::new();
        let mut entries = Vec::new();
        let received = match decode(headers) {
            Ok(received) => received,
            Err(codes) => {
                span.record("outcome", "failed");
                return Err(required
                    .keys()
                    .flat_map(|name| {
                        codes
                            .iter()
                            .map(move |code| Failure::new(name, stage, *code))
                    })
                    .collect());
            }
        };
        let mut ids = Vec::new();
        for item in received {
            let Received::Object(fields) = item else {
                failures.push(Failure::new("", stage, Code::Malformed));
                continue;
            };
            let string = |key| fields.get(key).and_then(Value::as_str);
            let name = string("name")
                .filter(|name| valid_name(name))
                .unwrap_or_default();
            let mut fail = |code| failures.push(Failure::new(name, stage, code));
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
            let exp = value.and_then(|value| match jwt_expiry(value, now) {
                Ok(exp) => Some(exp),
                Err(problem) => {
                    span.record("jwt.error", tracing::field::debug(problem));
                    None
                }
            });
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
            if let Some(value) = value {
                entries.push(Entry {
                    name: name.into(),
                    value: value.into(),
                });
            }
        }
        for name in required.keys().filter(|name| !seen.contains(*name)) {
            failures.push(Failure::new(name, stage, Code::Missing));
        }
        span.record("ids", tracing::field::debug(ids));
        if failures.is_empty() {
            span.record("outcome", "verified");
            Ok(entries)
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
        serde_json::from_value(json!({"one":{"kind":"jwt"},"two":{"kind":"jwt"}})).unwrap()
    }

    pub(crate) fn entry(name: &str, exp: u64) -> Value {
        let value = format!(
            "{}.{}.AA",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256"}"#),
            URL_SAFE_NO_PAD
                .encode(json!({"exp":exp,"aud":"https://site.example","jti":name}).to_string())
        );
        json!({"name":name,"kind":"jwt","value":value,"id":format!("receipt-{name}"),"expiresAt":exp})
    }

    pub(crate) fn header(entries: &Value) -> String {
        format!("v1.{}", URL_SAFE_NO_PAD.encode(entries.to_string()))
    }

    fn codes(value: &str) -> Vec<Code> {
        let mut headers = HeaderMap::new();
        headers.insert(HEADER, value.parse().unwrap());
        match verify(&required(), &headers, Stage::Verify, 100) {
            Ok(_) => Vec::new(),
            Err(errors) => errors.into_iter().map(|f| f.code).collect(),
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
        assert!(
            verify(&required(), &headers, Stage::Verify, 100)
                .err()
                .unwrap()
                .iter()
                .all(|f| f.code == Code::Duplicate)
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
        profile.preconditions = serde_json::from_value(json!({"../bad":{"kind":"bad","minRemainingSeconds":300},"two":{"kind":"jwt","minRemainingSeconds":299}})).unwrap();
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
