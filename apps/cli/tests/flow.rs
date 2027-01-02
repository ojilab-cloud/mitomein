//! Signed application and single presentation through a named session.
#![cfg(unix)]
use mitomein::{
    broker::{Id, transport::*},
    command::SessionName,
    config::{RunConfig, request_body},
    exec::{Credential, Revocation},
    flow::ProviderRevoker,
    runtime_store::RuntimeStore,
    session,
    stored_session::{Binding, SessionRecord},
};
use mitomein_httpsig::SessionKey;
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::ExitCode,
    rc::Rc,
    sync::atomic::{AtomicUsize, Ordering},
};
use zeroize::Zeroizing;

const ID: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const ORIGIN: &str = "https://broker.test";
const TOKEN: &str = "synthetic-assertion-private-token";
const ASSERTIONS: [&str; 2] = ["contents.synthetic.proof", "metadata.synthetic.proof"];
const PRESENT: &str = "/v1/credentials";
const APPLY: &str = "/v1/requests";

struct Time;
impl Clock for Time {
    fn now(&self) -> u64 {
        100
    }
}
struct Random(u8);
impl Entropy for Random {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        self.0 = self.0.wrapping_add(1);
        out.fill(self.0);
        Ok(())
    }
}
struct NoSleep;
impl Sleep for NoSleep {
    fn sleep(&mut self, _: u64) {}
}

type Answer = Result<(u16, &'static str, Value), TransportError>;
const JSON: &str = "application/json";
const PROBLEM: &str = "application/problem+json";

/// Every request and the Provider revocation, in order.
type Events = Rc<RefCell<Vec<(String, Option<Value>)>>>;

struct Broker {
    events: Events,
    binding: Answer,
    /// Pending answers before the assertions are returned.
    pending: usize,
    assertions: Value,
    presentation: Answer,
    report: Value,
}
impl Transport for Broker {
    fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        let path = request.url.strip_prefix(ORIGIN).unwrap().to_owned();
        let body = request
            .body
            .as_ref()
            .map(|b| serde_json::from_slice(b).unwrap());
        let tag = if path == PRESENT {
            "tag=\"mitomein-delegation-presentation-v1\""
        } else {
            "tag=\"mitomein-v1\""
        };
        let key_id = SessionKey::from_seed([9; 32]).key_id();
        assert!(request.headers[0].1.ends_with(tag));
        assert!(request.headers[0].1.contains(&key_id));
        self.events.borrow_mut().push((path.clone(), body));
        let (status, content_type, value) = match path.as_str() {
            "/v1/session" => Ok((
                200,
                JSON,
                json!({"workloadSessionId":ID,"humanSessionId":ID,"humanId":ID,"keyThumbprint":key_id,"expiresAt":300}),
            )),
            "/v1/github/installation-binding" => self.binding.clone(),
            APPLY if self.pending > 0 => {
                self.pending -= 1;
                Ok((202, JSON, json!({"status":"pending","id":ID})))
            }
            APPLY => Ok((
                200,
                JSON,
                json!({"status":"issued","assertions":self.assertions}),
            )),
            PRESENT => self.presentation.clone(),
            p if p == format!("/v1/issuances/{ID}/revocation") => {
                Ok((200, JSON, self.report.clone()))
            }
            p => panic!("the assertion path must not call {p}"),
        }?;
        Ok(HttpResponse {
            status,
            content_type: Some(content_type.into()),
            retry_after_seconds: None,
            body: Zeroizing::new(value.to_string().into_bytes()),
        })
    }
}
struct Provider(Events);
impl ProviderRevoker for Provider {
    fn revoke(&mut self, credential: &Credential) -> Revocation {
        assert_eq!(credential.expose(), TOKEN);
        self.0.borrow_mut().push(("revoke".into(), None));
        Revocation::Confirmed
    }
}

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "mitomein-assertion-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

fn issued() -> Value {
    json!({"issuanceId":ID,"credential":TOKEN,"expiresAt":200})
}
fn reported(state: &str) -> Value {
    json!({"issuanceId":ID,"expiresAt":200,"revocation":{"state":state,"actor":"recipient","updatedAt":101}})
}
fn read_scope() -> Value {
    json!({"installationId":1,"organizationId":2,"repositoryIds":[3],"permissions":{"contents":"read","metadata":"read"}})
}

struct Run {
    github: Value,
    provider_revocation: &'static str,
    wait_seconds: u64,
    broker: Broker,
}
struct Observed {
    code: ExitCode,
    output: String,
    events: Vec<(String, Option<Value>)>,
    child_ran: bool,
}
impl Observed {
    fn count(&self, path: &str) -> usize {
        self.events.iter().filter(|(p, _)| p == path).count()
    }
}
impl Run {
    fn new() -> Self {
        Self {
            github: read_scope(),
            provider_revocation: "recipient",
            wait_seconds: 10,
            broker: Broker {
                events: Events::default(),
                binding: Ok((200, JSON, json!({"bindingId":"earlier_binding-1"}))),
                pending: 0,
                assertions: json!(ASSERTIONS),
                presentation: Ok((201, JSON, issued())),
                report: reported("confirmed"),
            },
        }
    }
    fn run(mut self) -> Observed {
        let config = RunConfig::parse(&serde_json::to_vec(&json!({
            "brokerOrigin":ORIGIN,"trustAnchorsFile":"/synthetic/ca.pem","label":"test","signatureLifetimeSeconds":30,
            "connectTimeoutSeconds":1,"requestTimeoutSeconds":1,"loginWaitSeconds":1,"approvalWaitSeconds":self.wait_seconds,
            "approvalPollIntervalSeconds":1,"providerRevocation":self.provider_revocation})).unwrap()).unwrap();
        let submission = request_body(
            &serde_json::to_vec(&json!({"intent":"read","environment":"offline","github":self.github,"grantDurationSeconds":60})).unwrap(),
            &mut Random(0),
        )
        .unwrap();
        let directory = Directory::new();
        let store = RuntimeStore::open(&directory.0).unwrap();
        let name = SessionName::parse("test").unwrap();
        let record = SessionRecord::new(
            Zeroizing::new([9; 32]),
            Binding::new(config.broker_origin.clone(), &config.trust_anchors).unwrap(),
            300,
            Id::parse(&SessionKey::from_seed([9; 32]).key_id()).unwrap(),
            ID.into(),
            ID.into(),
        )
        .unwrap();
        store
            .lock("test")
            .unwrap()
            .replace(&record.encode())
            .unwrap();
        let loaded = session::load_stored(&store, &name, &config, 100)
            .ok()
            .unwrap();
        let marker = directory.0.join("child");
        let mut command = std::process::Command::new("/bin/sh");
        command
            .args(["-c", "printf %s \"$GH_TOKEN\" > \"$1\"; exit 23", "sh"])
            .arg(&marker);
        let events = self.broker.events.clone();
        let mut out = vec![];
        let code = session::run_stored_command(
            loaded,
            &store,
            &name,
            &mut self.broker,
            &Time,
            &mut Random(0),
            &mut NoSleep,
            &config,
            &submission,
            command,
            &mut out,
            &mut Provider(events.clone()),
        );
        let output = String::from_utf8(out).unwrap();
        assert!(!output.contains(TOKEN));
        for secret in self.broker.assertions.as_array().unwrap() {
            assert!(!output.contains(secret.as_str().unwrap()));
        }
        let child_ran = match std::fs::read_to_string(&marker) {
            Ok(received) => {
                assert_eq!(received, TOKEN);
                true
            }
            Err(_) => false,
        };
        Observed {
            code,
            output,
            events: events.take(),
            child_ran,
        }
    }
}

#[test]
fn one_approved_application_leads_to_one_child_then_revocation_and_report() {
    let mut run = Run::new();
    run.broker.pending = 2;
    let seen = run.run();
    assert_eq!(seen.code, ExitCode::from(23));
    assert!(seen.child_ran);
    let paths: Vec<_> = seen.events.iter().map(|(p, _)| p.as_str()).collect();
    let report = format!("/v1/issuances/{ID}/revocation");
    assert_eq!(
        paths,
        [
            "/v1/session",
            "/v1/github/installation-binding",
            APPLY,
            APPLY,
            APPLY,
            PRESENT,
            "revoke",
            &report
        ]
    );
    // Asking again is the same application, and every Permission names the integration.
    let application = seen.events[2].1.as_ref().unwrap();
    assert_eq!(application["audience"], format!("{ORIGIN}{PRESENT}"));
    assert_eq!(
        seen.output
            .matches(&format!("{ORIGIN}/#request={ID}"))
            .count(),
        1
    );
    assert_eq!(seen.events[3].1.as_ref(), Some(application));
    assert_eq!(seen.events[4].1.as_ref(), Some(application));
    let applied: Vec<_> = application["requests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            assert_eq!(
                r["conditions"],
                json!([{"type":"github:installation-binding","value":"earlier_binding-1"}])
            );
            r["permission"].clone()
        })
        .collect();
    // What is presented is what was applied for.
    let presented = seen.events[5].1.as_ref().unwrap();
    assert_eq!(presented["permissions"], json!(applied));
    assert_eq!(presented["assertions"], json!(ASSERTIONS));
}

#[test]
fn development_and_workflow_scopes_preserve_every_permission_through_approval() {
    for permissions in [
        json!({"metadata":"read"}),
        json!({"contents":"write","metadata":"read","workflows":"write"}),
        json!({"actions":"write","checks":"read","contents":"write","issues":"write",
            "metadata":"read","pull_requests":"write","statuses":"read"}),
    ] {
        let mut run = Run::new();
        run.github["permissions"] = permissions.clone();
        run.broker.pending = 2;
        // Maximum accepted JWS lengths must fit even at the seven-Permission ceiling.
        let proofs: Vec<_> = (0..permissions.as_object().unwrap().len())
            .map(|i| format!("{}.b.{i}", "a".repeat(8188)))
            .collect();
        run.broker.assertions = json!(proofs);
        let seen = run.run();
        assert_eq!(seen.code, ExitCode::from(23));
        assert!(seen.child_ran);
        let applications: Vec<_> = seen
            .events
            .iter()
            .filter(|(p, _)| p == APPLY)
            .map(|(_, body)| body.as_ref().unwrap())
            .collect();
        assert_eq!(applications.len(), 3);
        assert!(applications.iter().all(|body| *body == applications[0]));
        let expected: Vec<_> = permissions
            .as_object()
            .unwrap()
            .iter()
            .map(|(name, level)| {
                json!({"rprv":"github","resource":"github:repository:3",
                "operation":format!("github:{name}:{}", level.as_str().unwrap())})
            })
            .collect();
        let applied: Vec<_> = applications[0]["requests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                assert_eq!(
                    entry["conditions"],
                    json!([{"type":"github:installation-binding","value":"earlier_binding-1"}])
                );
                entry["permission"].clone()
            })
            .collect();
        assert_eq!(applied, expected);
        let presentation = seen
            .events
            .iter()
            .find(|(p, _)| p == PRESENT)
            .unwrap()
            .1
            .as_ref()
            .unwrap();
        assert_eq!(presentation["permissions"], json!(expected));
        assert_eq!(presentation["assertions"], json!(proofs));
        assert_eq!(seen.count(PRESENT), 1);
    }
}

#[test]
fn malformed_or_incomplete_assertion_sets_never_reach_presentation() {
    for proofs in [
        json!([]),
        json!(["a.b.c", "d.e.f"]),
        json!(["a.b.c", "d.e.f", "g.h.i", "j.k.l"]),
        json!(["a.b.c", "a.b.c", "g.h.i"]),
        json!(["a.b.c", "d.e.f", "not-a-jws"]),
        json!(["a.b.c", "d.e.f", format!("{}.b.c", "a".repeat(8189))]),
    ] {
        let mut run = Run::new();
        run.github["permissions"] =
            json!({"contents":"write","metadata":"read","workflows":"write"});
        run.broker.assertions = proofs;
        let seen = run.run();
        assert_eq!(seen.code, ExitCode::from(4));
        assert!(!seen.child_ran);
        assert_eq!(seen.count(APPLY), 1);
        assert_eq!(seen.count(PRESENT), 0);
    }
}

#[test]
fn nothing_is_sent_without_revocation() {
    let mut run = Run::new();
    run.provider_revocation = "not-requested";
    let seen = run.run();
    assert_eq!(seen.code, ExitCode::from(2));
    assert!(seen.events.is_empty() && !seen.child_ran);
}

#[test]
fn nothing_is_applied_for_without_the_current_integration() {
    for binding in [
        Ok((404, PROBLEM, json!({}))),
        Ok((200, JSON, json!({"bindingId":""}))),
        Ok((200, JSON, json!({"bindingId":"a\u{1b}[2J"}))),
        Ok((200, JSON, json!({"bindingId":"a".repeat(129)}))),
        Err(TransportError::Lost),
    ] {
        let mut run = Run::new();
        run.broker.binding = binding;
        let seen = run.run();
        assert_eq!(seen.code, ExitCode::from(4));
        assert_eq!(seen.count(APPLY), 0);
        assert!(!seen.child_ran);
    }
}

#[test]
fn nothing_is_presented_after_the_wait_limit() {
    for wait_seconds in [0, 3] {
        let mut run = Run::new();
        run.wait_seconds = wait_seconds;
        run.broker.pending = usize::MAX;
        let seen = run.run();
        assert_eq!(seen.code, ExitCode::from(4));
        assert_eq!(seen.count(PRESENT), 0);
        assert!(!seen.child_ran);
    }
}

#[test]
fn a_presentation_is_sent_once_and_an_unclear_outcome_is_never_called_unissued() {
    let body = |status: &str| json!({"issuanceId":ID,"status":status,"revocation":"unknown"});
    for (presentation, certainly_unissued) in [
        (Err(TransportError::NotSent), true),
        (Ok((401, PROBLEM, json!({}))), true),
        (Ok((403, PROBLEM, json!({}))), true),
        (Ok((409, PROBLEM, json!({}))), true),
        (
            Ok((502, JSON, json!({"issuanceId":ID,"status":"failed"}))),
            true,
        ),
        (Err(TransportError::Lost), false),
        (Ok((307, PROBLEM, json!({}))), false),
        (Ok((500, PROBLEM, json!({}))), false),
        (Ok((503, PROBLEM, json!({}))), false),
        (
            Ok((502, JSON, json!({"issuanceId":ID,"status":"unknown"}))),
            false,
        ),
        (Ok((503, JSON, body("unconfirmed"))), false),
        (Ok((409, JSON, body("withheld"))), false),
        // A status that contradicts its body proves nothing.
        (Ok((403, JSON, body("failed"))), false),
        (Ok((201, JSON, json!({"credential":TOKEN}))), false),
        (Ok((201, PROBLEM, issued())), false),
    ] {
        let mut run = Run::new();
        run.broker.presentation = presentation.clone();
        let seen = run.run();
        assert_eq!(seen.code, ExitCode::from(4), "{presentation:?}");
        assert_eq!(seen.count(PRESENT), 1, "{presentation:?}");
        assert!(!seen.child_ran, "{presentation:?}");
        assert_eq!(
            seen.output.contains("発行されていません"),
            certainly_unissued,
            "{presentation:?}"
        );
    }
}

#[test]
fn an_unusable_expiry_reaches_revocation_but_no_child() {
    for expires_at in [json!(100), json!("200"), Value::Null] {
        let mut run = Run::new();
        let mut body = issued();
        body["expiresAt"] = expires_at;
        run.broker.presentation = Ok((201, JSON, body));
        let seen = run.run();
        assert_eq!(seen.code, ExitCode::from(4));
        assert!(!seen.child_ran);
        assert_eq!(seen.count("revoke"), 1);
    }
}

#[test]
fn only_the_reported_result_counts_as_a_confirmed_report() {
    let mut by_broker = reported("confirmed");
    by_broker["revocation"]["actor"] = json!("broker");
    for (report, confirmed) in [
        (reported("confirmed"), true),
        (reported("failed"), false),
        (by_broker, false),
        (json!({}), false),
    ] {
        let mut run = Run::new();
        run.broker.report = report;
        let seen = run.run();
        assert_eq!(seen.code, ExitCode::from(23));
        assert_eq!(seen.output.contains("報告: 確認済み"), confirmed);
        // The Provider's own evidence does not depend on the report.
        assert!(seen.output.contains("GitHub トークンの失効を確認しました"));
    }
}
