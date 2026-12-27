use mitomein::{
    broker::{BrokerClient, BrokerConfig, BrokerOrigin, Error, transport::*},
    command::{self, Command},
    delegation::{Action, Target, execute},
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
    lose_post: bool,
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
        if self.lose_post && request.method == Method::Post {
            return Err(TransportError::Lost);
        }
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
fn id() -> String {
    "a".repeat(43)
}
fn permissions() -> Value {
    json!([{"provider":"github","resource":"github:repository:42","operation":"github:contents:read"}])
}
fn catalog() -> Value {
    json!({"now":100,"humanId":"human","sets":[{"id":id(),"name":"Reader","description":"Read code","permissions":permissions(),"createdAt":90,"retiredAt":null}],"policies":[],"sessions":[{"id":"actual-session","label":"dev","expiresAt":1000}],"proposals":[]})
}
fn run(action: Action, replies: Vec<HttpResponse>) -> (Result<Value, Error>, Vec<HttpRequest>) {
    run_case(action, replies, false)
}
fn run_case(
    action: Action,
    replies: Vec<HttpResponse>,
    lose_post: bool,
) -> (Result<Value, Error>, Vec<HttpRequest>) {
    let key = SessionKey::from_seed([7; 32]);
    let mut transport = Fake {
        replies: replies.into(),
        requests: vec![],
        lose_post,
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
    let result = execute(&mut client, &action, "actual-session");
    (result, transport.requests)
}
fn body(request: &HttpRequest) -> Value {
    serde_json::from_slice(request.body.as_ref().unwrap()).unwrap()
}
#[test]
fn clone_is_new_immutable_set_proposal_and_preserves_permissions() {
    let (result, requests) = run(
        Action::Clone {
            target: Target::Set,
            source: id(),
            name: "Copy".into(),
        },
        vec![response(200, catalog()), response(202, json!({"id":id()}))],
    );
    assert_eq!(result.unwrap(), json!({"pending":true,"id":id()}));
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].url, "https://broker.test/v1/delegation");
    assert_eq!(
        body(&requests[1]),
        json!({"kind":"set_create","name":"Copy","description":"Read code","permissions":permissions()})
    );
}
#[test]
fn discovery_is_independent_and_has_no_provider_query() {
    let values = json!([{"name":"contents","levels":["read","write"],"mandatory":false}]);
    let (result, requests) = run(
        Action::Permissions,
        vec![response(200, json!({"permissions":values}))],
    );
    assert_eq!(result.unwrap(), values);
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url, "https://broker.test/v1/permissions");
}
#[test]
fn self_is_exact_session_id_and_does_not_extend_expiry() {
    let change = json!({"kind":"policy_create","name":"Task","description":"","condition":{"kind":"cli-session","sessionId":"self"},"permissionSetId":id(),"rule":"ApprovalRequest","expiresAt":null,"maxGrantDuration":600});
    let (result, requests) = run(
        Action::Create { change },
        vec![response(200, catalog()), response(202, json!({"id":id()}))],
    );
    result.unwrap();
    assert_eq!(
        body(&requests[1])["condition"],
        json!({"kind":"cli-session","sessionId":"actual-session"})
    );
    assert_eq!(body(&requests[1])["expiresAt"], Value::Null);
}
#[test]
fn writes_never_retry_or_accept_an_applied_response() {
    for (status, error) in [
        (409, Error::Conflict),
        (503, Error::Unavailable),
        (201, Error::InvalidResponse),
    ] {
        let (result, requests) = run(
            Action::Remove {
                target: Target::Set,
                id: id(),
            },
            vec![
                response(200, catalog()),
                response(status, json!({"id":id()})),
            ],
        );
        assert_eq!(result.unwrap_err(), error);
        assert_eq!(requests.len(), 2);
        assert_eq!(body(&requests[1]), json!({"kind":"set_retire","id":id()}));
    }
}
#[test]
fn invalid_sets_and_nonexistent_sessions_never_post() {
    let permission = permissions()[0].clone();
    for permissions in [
        json!([]),
        json!([permission.clone(), permission]),
        json!([{"provider":"other","resource":"x","operation":"x"}]),
    ] {
        let (result, requests) = run(
            Action::Create {
                change: json!({"kind":"set_create","name":"New","description":"","permissions":permissions}),
            },
            vec![response(200, catalog())],
        );
        assert_eq!(result.unwrap_err(), Error::Invalid);
        assert_eq!(requests.len(), 1);
    }
    let (result, requests) = run(
        Action::Create {
            change: json!({"kind":"policy_create","name":"Task","description":"","condition":{"kind":"cli-session","sessionId":"dev"},"permissionSetId":id(),"rule":"Permit","expiresAt":null,"maxGrantDuration":600}),
        },
        vec![response(200, catalog())],
    );
    assert_eq!(result.unwrap_err(), Error::Invalid);
    assert_eq!(requests.len(), 1);
}
#[test]
fn reads_do_not_post() {
    for (action, expected) in [
        (Action::List(Target::Set), catalog()["sets"].clone()),
        (
            Action::Show {
                target: Target::Set,
                id: id(),
            },
            catalog()["sets"][0].clone(),
        ),
    ] {
        let (result, requests) = run(action, vec![response(200, catalog())]);
        assert_eq!(result.unwrap(), expected);
        assert_eq!(requests.len(), 1);
    }
}
#[test]
fn policy_clone_keeps_condition_rule_and_expiry_but_not_identity() {
    let original = json!({"id":"b".repeat(43),"name":"Original","description":"Task","condition":{"kind":"cli-session","sessionId":"actual-session"},"permissionSetId":id(),"rule":"ApprovalRequest","expiresAt":500,"maxGrantDuration":240,"createdAt":90,"revokedAt":null});
    let mut view = catalog();
    view["policies"] = json!([original.clone()]);
    let (result, requests) = run(
        Action::Clone {
            target: Target::Policy,
            source: "b".repeat(43),
            name: "Copy".into(),
        },
        vec![response(200, view), response(202, json!({"id":id()}))],
    );
    result.unwrap();
    assert_eq!(
        body(&requests[1]),
        json!({"kind":"policy_create","name":"Copy","description":"Task","condition":original["condition"],"permissionSetId":id(),"rule":"ApprovalRequest","expiresAt":500,"maxGrantDuration":240})
    );
}
#[test]
fn policy_revoke_never_uses_set_retirement_or_approval_endpoints() {
    let mut view = catalog();
    view["policies"] = json!([{"id":"b".repeat(43),"name":"Original","description":"","condition":{"kind":"cli"},"permissionSetId":id(),"rule":"Permit","expiresAt":null,"maxGrantDuration":600,"createdAt":90,"revokedAt":null}]);
    let (result, requests) = run(
        Action::Remove {
            target: Target::Policy,
            id: "b".repeat(43),
        },
        vec![response(200, view), response(202, json!({"id":id()}))],
    );
    result.unwrap();
    assert_eq!(
        body(&requests[1]),
        json!({"kind":"policy_revoke","id":"b".repeat(43)})
    );
    assert!(requests.iter().all(|r| !r.url.contains("console")));
}
#[test]
fn retired_sets_and_expired_policy_inputs_never_post() {
    let change = json!({"kind":"policy_create","name":"Task","description":"","condition":{"kind":"cli"},"permissionSetId":id(),"rule":"Permit","expiresAt":null,"maxGrantDuration":600});
    let mut view = catalog();
    view["sets"][0]["retiredAt"] = json!(99);
    let (result, requests) = run(
        Action::Create {
            change: change.clone(),
        },
        vec![response(200, view)],
    );
    assert_eq!(result.unwrap_err(), Error::Invalid);
    assert_eq!(requests.len(), 1);
    for (field, value) in [
        ("expiresAt", json!(100)),
        ("maxGrantDuration", json!(0)),
        ("maxGrantDuration", json!(3601)),
        ("rule", json!("Deny")),
    ] {
        let mut change = change.clone();
        change[field] = value;
        let (result, requests) = run(Action::Create { change }, vec![response(200, catalog())]);
        assert_eq!(result.unwrap_err(), Error::Invalid);
        assert_eq!(requests.len(), 1);
    }
}
#[test]
fn mixed_resources_are_exact_and_do_not_add_metadata() {
    let permissions = json!([
        {"provider":"github","resource":"github:repository:42","operation":"github:contents:read"},
        {"provider":"github","resource":"github:organization:7","operation":"github:members:read"},
        {"provider":"github","resource":"github:repositories:7","operation":"github:contents:write"}
    ]);
    let change =
        json!({"kind":"set_create","name":"Mixed","description":"","permissions":permissions});
    let (result, requests) = run(
        Action::Create {
            change: change.clone(),
        },
        vec![response(200, catalog()), response(202, json!({"id":id()}))],
    );
    result.unwrap();
    assert_eq!(body(&requests[1]), change);
}
#[test]
fn a_lost_proposal_response_is_not_resent() {
    let (result, requests) = run_case(
        Action::Remove {
            target: Target::Set,
            id: id(),
        },
        vec![response(200, catalog())],
        true,
    );
    assert_eq!(result.unwrap_err(), Error::Lost);
    assert_eq!(requests.len(), 2);
}
#[test]
fn management_errors_never_retry_and_missing_proposal_id_is_invalid() {
    for (status, value, error) in [
        (400, json!({}), Error::Invalid),
        (401, json!({}), Error::SessionRejected),
        (403, json!({}), Error::InvalidResponse),
        (202, json!({"pending":true}), Error::InvalidResponse),
        (202, json!({"id":"bad"}), Error::InvalidResponse),
    ] {
        let (result, requests) = run(
            Action::Remove {
                target: Target::Set,
                id: id(),
            },
            vec![response(200, catalog()), response(status, value)],
        );
        assert_eq!(result.unwrap_err(), error);
        assert_eq!(requests.len(), 2);
    }
}
#[test]
fn parser_rejects_old_commands_and_irrelevant_options() {
    let parse = |args: &[&str]| command::parse(args.iter().map(OsString::from));
    for args in [
        vec!["preset", "list"],
        vec!["policy", "update", "x"],
        vec!["permissions", "list", "--provider", "github"],
        vec!["permission-set", "delete", "x", "--rule", "Permit"],
    ] {
        assert!(parse(&args).is_err());
    }
    assert!(matches!(
        parse(&[
            "permission-set",
            "clone",
            &id(),
            "Copy",
            "--config",
            "c",
            "--session",
            "dev"
        ])
        .unwrap(),
        Command::Delegation {
            action: Action::Clone { .. },
            ..
        }
    ));
    assert!(matches!(
        parse(&[
            "policy",
            "create",
            "Task",
            "--permission-set",
            &id(),
            "--cli-session",
            "self",
            "--rule",
            "ApprovalRequest",
            "--config",
            "c",
            "--session",
            "dev"
        ])
        .unwrap(),
        Command::Delegation {
            action: Action::Create { .. },
            ..
        }
    ));
}
