use crate::config::{Category, Requirements};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hyper::HeaderMap;
use poem_openapi::{Enum, Object};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub(crate) const HEADER: &str = "x-dekopon-vm-precondition";
pub(crate) use crate::controller::SESSION_HEADER as SESSION;
pub(crate) const WAITING: &str = "awaiting preconditions";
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
    fn new(name: &str, stage: Stage, code: Code) -> Self {
        Self {
            name: name.into(),
            kind: "jwt".into(),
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Entry {
    pub name: String,
    kind: String,
    pub value: String,
    id: String,
    expires_at: u64,
}

#[derive(Deserialize)]
struct Claims {
    exp: u64,
    iat: Option<u64>,
}

impl Entry {
    fn expiry(&self, now: u64) -> Result<u64, Code> {
        let Some((_, signature)) = self.value.rsplit_once('.') else {
            return Err(Code::Malformed);
        };
        if signature.is_empty() || URL_SAFE_NO_PAD.decode(signature).is_err() {
            return Err(Code::Malformed);
        }
        let Ok(token) = jsonwebtoken::dangerous::insecure_decode::<Claims>(&self.value) else {
            return Err(Code::Malformed);
        };
        let Claims { exp, iat } = token.claims;
        if exp != self.expires_at
            || exp > now.saturating_add(300)
            || iat.is_some_and(|iat| iat >= exp || exp - iat > 300)
        {
            return Err(Code::Malformed);
        }
        Ok(exp)
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Received {
    Entry(Entry),
    Invalid(serde_json::Value),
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
        kinds = tracing::field::debug(required.values().map(|r| &r.kind).collect::<Vec<_>>()),
        ids = tracing::field::Empty, outcome = tracing::field::Empty, json.error = tracing::field::Empty);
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
        for item in received {
            let name = match &item {
                Received::Entry(entry) => Some(entry.name.as_str()),
                Received::Invalid(value) => value.get("name").and_then(|v| v.as_str()),
            };
            let Some(name) = name.filter(|name| valid_name(name)) else {
                failures.push(Failure::new("", stage, Code::Malformed));
                continue;
            };
            let mut fail = |code| failures.push(Failure::new(name, stage, code));
            if !seen.insert(name.to_owned()) {
                fail(Code::Duplicate)
            }
            let requirement = required.get(name);
            if requirement.is_none() {
                fail(Code::Undeclared)
            }
            let Received::Entry(entry) = &item else {
                fail(Code::Malformed);
                continue;
            };
            if entry.kind != "jwt" {
                fail(Code::WrongKind)
            }
            let expiry = entry.expiry(now);
            if !valid_name(&entry.id) && expiry.is_ok() {
                fail(Code::Malformed)
            }
            match expiry {
                Err(code) => fail(code),
                Ok(exp)
                    if exp <= now
                        || requirement.is_some_and(|r| exp - now < r.min_remaining_seconds) =>
                {
                    fail(Code::ExpiresTooSoon)
                }
                Ok(_) => (),
            }
            if let Received::Entry(entry) = item {
                entries.push(entry)
            }
        }
        for name in required.keys().filter(|name| !seen.contains(*name)) {
            failures.push(Failure::new(name, stage, Code::Missing));
        }
        span.record(
            "ids",
            tracing::field::debug(
                entries
                    .iter()
                    .filter(|e| valid_name(&e.id))
                    .map(|e| (&e.name, &e.id))
                    .collect::<Vec<_>>(),
            ),
        );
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
        assert_eq!(codes(&header(&json!([one, bad]))), [Code::Malformed]);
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
        assert_eq!(profile.preconditions["one"].min_remaining_seconds, 30);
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
