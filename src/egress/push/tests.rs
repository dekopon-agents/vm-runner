use super::*;
use crate::egress::tests::{EventServer, Proxy, answer};
use serde_json::{Value, json};

pub(crate) fn header(content: &Value) -> String {
    format!("v1.{}", URL_SAFE_NO_PAD.encode(content.to_string()))
}
pub(crate) fn bearer(token: &str, host: &str, paths: &Value) -> Value {
    json!({"profile":"drn:example:login","cookies":[],
        "tokens":[{"token":token,"on":[{"form":"bearer","host":host,"paths":paths}]}]})
}
fn decode(values: &[&str]) -> Result<Option<Push>, Refused> {
    let mut headers = HeaderMap::new();
    for value in values {
        headers.append(HEADER, value.parse().unwrap());
    }
    Push::decode(&headers)
}
fn refusal(values: &[&str]) -> String {
    let Err(error) = decode(values) else {
        panic!("accepted {values:?}")
    };
    format!("{error}")
}
fn push(token: &str, host: &str) -> Push {
    let content = bearer(token, host, &json!(["/v1/messages"]));
    decode(&[&header(&content)]).unwrap().unwrap()
}

#[test]
fn a_push_is_refused_whole_for_anything_this_gateway_would_otherwise_drop() {
    let target = json!({"form":"bearer","host":"api.example","paths":["/v1/messages"]});
    let content = |change: &dyn Fn(&mut Value)| {
        let mut content = bearer("sentinel", "api.example", &json!(["/v1/messages"]));
        change(&mut content);
        header(&content)
    };
    assert!(decode(&[]).unwrap().is_none());
    assert!(decode(&[&content(&|_| ())]).unwrap().is_some());
    for (change, reason) in [
        (
            &(|c: &mut Value| c["tokens"][0]["on"][0]["paths"] = Value::Null)
                as &dyn Fn(&mut Value),
            "a token names no paths",
        ),
        (
            &|c| c["tokens"][0]["on"][0]["paths"] = json!([]),
            "a token names no paths",
        ),
        (
            &|c| c["tokens"][0]["on"] = json!([]),
            "a token names no paths",
        ),
        (
            &|c| c["tokens"][0]["on"] = json!([target, {"form":"token","host":"api.example"}]),
            "a token is sent in a form other than bearer",
        ),
        (
            &|c| {
                c["tokens"][0]["on"] =
                    json!([{"form":"basic","host":"api.example","user":"u","paths":["/"]}])
            },
            "a token is sent in a form other than bearer",
        ),
        (
            &|c| c["tokens"][0]["token"] = json!("sentinel\n"),
            "a token is not a valid header value",
        ),
        (
            &|c| {
                c["tokens"] =
                    json!([{"token":"sentinel","on":[target]},{"token":"other","on":[target]}])
            },
            "two tokens name the same host and path",
        ),
        (
            &|c| {
                c["cookies"] =
                    json!([{"host":"api.example","name":"n","value":"sentinel","seed":1,"rev":1}]);
                c["grant"] = json!({});
                c["tokens"][0]["on"][0]["paths"] = json!([]);
            },
            "cookies are not supported; a grant is not supported; a token names no paths",
        ),
        (&|c| c["later"] = json!("sentinel"), "invalid JSON (Data)"),
        (&|c| c["tokens"] = json!("sentinel"), "invalid JSON (Data)"),
        (
            &|c| c["tokens"][0]["on"][0]["form"] = json!("sentinel"),
            "invalid JSON (Data)",
        ),
        (
            &|c| c["tokens"][0]["on"][0]["user"] = json!("sentinel"),
            "invalid JSON (Data)",
        ),
    ] {
        assert_eq!(
            refusal(&[&content(change)]),
            format!("egress push refused: {reason}")
        );
    }
    let valid = content(&|_| ());
    assert_eq!(
        refusal(&[&valid, &valid]),
        "egress push refused: the header is repeated"
    );
    assert_eq!(
        refusal(&[&valid.replacen("v1.", "v2.", 1)]),
        "egress push refused: the header is not version 1"
    );
    assert_eq!(
        refusal(&["v1.sentinel!"]),
        "egress push refused: invalid base64url"
    );
}
#[test]
fn a_push_may_fill_the_released_header_bound_and_no_more() {
    let sized = |length: usize| {
        let mut content = bearer("made-up", "api.example", &json!(["/"]));
        let spare = length / 4 * 3 - content.to_string().len();
        let profile = content["profile"].as_str().unwrap().to_owned();
        content["profile"] = json!(format!("{profile}{}", "x".repeat(spare)));
        header(&content)
    };
    let largest = sized(MAX_BYTES - VERSION.len());
    assert_eq!(largest.len(), MAX_BYTES - 1);
    assert!(decode(&[&largest]).unwrap().is_some());
    let over = sized(MAX_BYTES);
    assert_eq!(over.len(), MAX_BYTES + VERSION.len());
    assert_eq!(
        refusal(&[&over]),
        "egress push refused: the header is longer than 16384 bytes"
    );
}
#[tokio::test]
async fn a_newer_login_replaces_the_older_one_and_a_host_the_profile_does_not_allow_keeps_none() {
    let server = EventServer::new().await;
    server.resume.add_permits(8);
    let logins = Logins::new(vec![format!("https://localhost:{}", server.port)]);
    let proxy = Proxy::with_logins(server.roots.clone(), server.port, logins.reader()).await;
    let ask = async |authorization: &str| {
        let headers = format!("Authorization: Bearer {authorization}\r\n");
        let stream = proxy.ask(server.port, "POST /v1/messages", &headers).await;
        answer(stream).await
    };
    let sent = || {
        let received = server.received.lock().unwrap();
        received.last().unwrap().1[header::AUTHORIZATION].clone()
    };
    logins.keep(push("elsewhere", "elsewhere.example"));
    assert!(ask("own-key").await.starts_with("HTTP/1.1 200 "));
    assert_eq!(sent(), "Bearer own-key");
    for token in ["first", "second"] {
        logins.keep(push(token, "LOCALHOST."));
        let response = ask("dekopon-placeholder.localhost").await;
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        assert_eq!(sent(), format!("Bearer {token}").as_str());
    }
    logins.keep(push("elsewhere", "elsewhere.example"));
    ask("dekopon-placeholder.localhost").await;
    assert_eq!(sent(), "Bearer second");
    assert!(ask("own-key").await.starts_with("HTTP/1.1 403 "));
    assert_eq!(server.received.lock().unwrap().len(), 4);
    let kept: Vec<_> = logins.kept.borrow().keys().cloned().collect();
    assert_eq!(kept, ["localhost"]);
    proxy.finish_with_telemetry().await;
}
#[test]
fn a_kept_login_leaves_only_over_https_beside_no_other_key() {
    let logins = Logins::new(vec![
        "http://api.example".into(),
        "https://api.example".into(),
    ]);
    logins.keep(push("real", "api.example"));
    let reader = logins.reader();
    let login = |uri: &str, given: &[(&'static str, &str)]| {
        let mut headers = HeaderMap::new();
        for (name, value) in given {
            headers.append(*name, value.parse().unwrap());
        }
        reader
            .login(&uri.parse().unwrap(), &headers)
            .map_err(Refusal::decision)
    };
    let ours = ("authorization", "bearer dekopon-placeholder.api.example");
    for uri in [
        "https://api.example:443/v1/messages",
        "https://API.example.:443/v1/messages?beta=true",
    ] {
        assert_eq!(
            login(uri, &[ours]),
            Ok(Some("Bearer real".parse().unwrap()))
        );
    }
    assert_eq!(login("https://other.example:443/", &[]), Ok(None));
    let uri = "https://api.example:443/v1/messages";
    for (uri, given) in [
        ("http://api.example:80/v1/messages", &[ours][..]),
        ("https://api.example:443/v1/messages/", &[ours]),
        ("https://api.example:443/v1/%6dessages", &[ours]),
        (uri, &[]),
        (
            uri,
            &[("authorization", "Bearer dekopon-placeholder.other.example")],
        ),
        (
            uri,
            &[("authorization", "Basic dekopon-placeholder.api.example")],
        ),
        (uri, &[("authorization", "Bearer somebody-else")]),
        (uri, &[ours, ("authorization", "Bearer somebody-else")]),
        (uri, &[ours, ("x-api-key", "somebody-else")]),
        (uri, &[ours, ("cookie", "session=somebody-else")]),
    ] {
        assert_eq!(
            login(uri, given),
            Err("refused:credential"),
            "{uri} {given:?}"
        );
    }
}
