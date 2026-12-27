use mitomein::{
    broker::{BrokerClient, BrokerConfig, BrokerOrigin, Error, transport::*},
    command::{self, Command},
    presets::{Action, execute},
};
use mitomein_httpsig::SessionKey;
use serde_json::{Value, json};
use std::{collections::VecDeque, ffi::OsString};
use zeroize::Zeroizing;

struct Time;
impl Clock for Time {
    fn now(&self) -> u64 {
        100
    }
}
struct Random;
impl Entropy for Random {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
        bytes.fill(1);
        Ok(())
    }
}
struct Fake {
    replies: VecDeque<HttpResponse>,
    requests: Vec<HttpRequest>,
}
impl Transport for &mut Fake {
    fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        assert!(request.headers.iter().any(|(name, _)| name == "Signature"));
        self.requests.push(HttpRequest {
            method: request.method,
            url: request.url.clone(),
            headers: request.headers.clone(),
            body: request.body.clone(),
        });
        Ok(self
            .replies
            .pop_front()
            .expect("unexpected network operation"))
    }
}
fn response(status: u16, body: Value) -> HttpResponse {
    HttpResponse {
        status,
        content_type: Some("application/json".into()),
        retry_after_seconds: None,
        body: Zeroizing::new(body.to_string().into_bytes()),
    }
}
fn catalog() -> Value {
    json!({"presets":[{"provider":"github","name":"reader","version":3,"builtin":false,"permissions":["metadata:read","contents:read"]}],"permissions":[
        {"name":"metadata","level":"read","resource":"repository","levels":["read"],"mandatory":false},
        {"name":"contents","level":"write","resource":"repository","levels":["read","write"],"mandatory":false}
    ],"proposals":[]})
}
fn run(action: Action, replies: Vec<HttpResponse>) -> (Result<Value, Error>, Vec<HttpRequest>) {
    let key = SessionKey::from_seed([7; 32]);
    let mut transport = Fake {
        replies: replies.into(),
        requests: vec![],
    };
    let mut client = BrokerClient::new(
        &key,
        &mut transport,
        Time,
        Random,
        BrokerConfig {
            origin: BrokerOrigin::parse("https://broker.test").unwrap(),
            signature_lifetime_seconds: 30,
        },
    )
    .unwrap();
    let result = execute(&mut client, &action);
    (result, transport.requests)
}
#[test]
fn clone_proposes_exact_source_permissions_without_mutating_source() {
    let (result, requests) = run(
        Action::Clone {
            source: "reader".into(),
            name: "copy".into(),
        },
        vec![
            response(200, catalog()),
            response(202, json!({"pending":true})),
        ],
    );
    assert_eq!(result.unwrap(), json!({"pending":true}));
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].method, Method::Get);
    assert_eq!(requests[1].url, "https://broker.test/v1/presets");
    assert_eq!(
        serde_json::from_slice::<Value>(requests[1].body.as_ref().unwrap()).unwrap(),
        json!({"provider":"github","name":"copy","baseVersion":0,"permissions":["metadata:read","contents:read"]})
    );
}
#[test]
fn update_pins_observed_version_and_does_not_retry_stale_proposal() {
    let (result, requests) = run(
        Action::Update {
            name: "reader".into(),
            permissions: vec!["metadata:read".into()],
        },
        vec![response(200, catalog()), response(409, json!({}))],
    );
    assert!(matches!(result, Err(Error::Conflict)));
    assert_eq!(requests.len(), 2);
    let body: Value = serde_json::from_slice(requests[1].body.as_ref().unwrap()).unwrap();
    assert_eq!(body["baseVersion"], 3);
    assert_eq!(body["permissions"], json!(["metadata:read"]));
}
#[test]
fn invalid_permissions_never_post_and_missing_source_is_not_found() {
    for permissions in [
        vec!["unknown:read".into()],
        vec!["metadata:read".into(), "contents:admin".into()],
    ] {
        let (result, requests) = run(
            Action::Create {
                name: "copy".into(),
                permissions,
            },
            vec![response(200, catalog())],
        );
        assert!(matches!(result, Err(Error::Invalid)));
        assert_eq!(requests.len(), 1);
    }
    let (result, requests) = run(
        Action::Delete {
            name: "missing".into(),
        },
        vec![response(200, catalog())],
    );
    assert!(matches!(result, Err(Error::NotFound)));
    assert_eq!(requests.len(), 1);
}
#[test]
fn deletion_uses_empty_permissions_and_pending_is_not_successfully_applied() {
    let (result, requests) = run(
        Action::Delete {
            name: "reader".into(),
        },
        vec![response(200, catalog()), response(201, json!({"ok":true}))],
    );
    assert!(matches!(result, Err(Error::InvalidResponse)));
    let body: Value = serde_json::from_slice(requests[1].body.as_ref().unwrap()).unwrap();
    assert_eq!(
        body,
        json!({"provider":"github","name":"reader","baseVersion":3,"permissions":[]})
    );
}
#[test]
fn exact_levels_are_not_collapsed_and_metadata_is_not_implicitly_added() {
    let permissions = vec!["contents:read".into(), "contents:write".into()];
    let (result, requests) = run(
        Action::Create {
            name: "both".into(),
            permissions,
        },
        vec![
            response(200, catalog()),
            response(202, json!({"pending":true})),
        ],
    );
    result.unwrap();
    let body: Value = serde_json::from_slice(requests[1].body.as_ref().unwrap()).unwrap();
    assert_eq!(
        body["permissions"],
        json!(["contents:read", "contents:write"])
    );
}
#[test]
fn read_operations_never_post_and_proposals_are_not_retried_on_unavailable() {
    for (action, expected) in [
        (Action::List, catalog()["presets"].clone()),
        (
            Action::Show {
                name: "reader".into(),
            },
            catalog()["presets"][0].clone(),
        ),
        (Action::Permissions, catalog()["permissions"].clone()),
    ] {
        let (result, requests) = run(action, vec![response(200, catalog())]);
        assert_eq!(result.unwrap(), expected);
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, Method::Get);
    }
    let (result, requests) = run(
        Action::Delete {
            name: "reader".into(),
        },
        vec![response(200, catalog()), response(503, json!({}))],
    );
    assert!(matches!(result, Err(Error::Unavailable)));
    assert_eq!(requests.len(), 2);
}
#[test]
fn parser_accepts_named_session_commands_and_rejects_ambiguous_arguments() {
    let parse = |args: &[&str]| command::parse(args.iter().map(OsString::from));
    assert!(matches!(
        parse(&[
            "preset",
            "clone",
            "reader",
            "copy",
            "--provider",
            "github",
            "--config",
            "config.json",
            "--session",
            "dev"
        ])
        .unwrap(),
        Command::Presets {
            action: Action::Clone { .. },
            ..
        }
    ));
    assert!(matches!(
        parse(&[
            "permissions",
            "list",
            "--provider",
            "github",
            "--config",
            "config.json",
            "--session",
            "dev"
        ])
        .unwrap(),
        Command::Presets {
            action: Action::Permissions,
            ..
        }
    ));
    for args in [
        vec!["preset", "list"],
        vec![
            "preset",
            "list",
            "--provider",
            "other",
            "--config",
            "c",
            "--session",
            "s",
        ],
        vec![
            "preset",
            "delete",
            "reader",
            "--permission",
            "metadata:read",
            "--provider",
            "github",
            "--config",
            "c",
            "--session",
            "s",
        ],
    ] {
        assert!(parse(&args).is_err());
    }
}
