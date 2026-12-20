use mitomein::broker::{
    BrokerOrigin,
    transport::{Clock, HttpRequest, HttpResponse, Method, Sleep, Transport, TransportError},
};
use mitomein_github_app::{
    command::{self, AdminAction, Command as ToolCommand},
    github_api::GithubApi,
    github_app::{
        Manifest, OrgLogin,
        admin::{AdminSession, Wait, difference},
        status::StatusCredentials,
    },
};
use serde_json::{Value, json};
use std::{cell::Cell, collections::VecDeque, io::Write, process::Command, rc::Rc, sync::OnceLock};
use zeroize::Zeroizing;

fn credentials() -> StatusCredentials {
    static PEM: OnceLock<Vec<u8>> = OnceLock::new();
    let pem = PEM.get_or_init(|| {
        let output = Command::new("openssl")
            .args(["genrsa", "-traditional", "2048"])
            .output()
            .unwrap();
        assert!(output.status.success());
        output.stdout
    });
    StatusCredentials::read(&mut &pem[..], false, Some("client")).unwrap()
}
struct Fake {
    replies: VecDeque<(u16, Value)>,
    seen: Vec<String>,
}
impl Transport for Fake {
    fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        assert_eq!(
            request.method,
            Method::Get,
            "administration must never write to GitHub"
        );
        assert!(
            request
                .headers
                .iter()
                .any(|(k, v)| k == "Authorization" && v.starts_with("Bearer "))
        );
        self.seen.push(request.url.clone());
        let (status, value) = self.replies.pop_front().expect("unexpected API request");
        Ok(HttpResponse {
            status,
            content_type: None,
            retry_after_seconds: None,
            body: Zeroizing::new(serde_json::to_vec(&value).unwrap()),
        })
    }
}
struct Retry;
impl Sleep for Retry {
    fn sleep(&mut self, _: u64) {}
}
struct Timer {
    time: Rc<Cell<u64>>,
    delays: Vec<u64>,
}
impl Wait for Timer {
    fn elapsed(&self) -> u64 {
        self.time.get()
    }
    fn sleep(&mut self, seconds: u64) {
        self.delays.push(seconds);
        self.time.set(self.time.get() + seconds);
    }
}
struct Wall(Rc<Cell<u64>>);
impl Clock for Wall {
    fn now(&self) -> u64 {
        1000 + self.0.get()
    }
}
fn manifest() -> Manifest {
    Manifest::parse(br#"{"name":"Example","url":"https://example.invalid","default_permissions":{"metadata":"read","members":"read"},"default_events":["installation"]}"#).unwrap()
}
fn app(updated: bool) -> Value {
    json!({"id":1,"slug":"test-app","client_id":"client","owner":{"id":2,"login":"Owner","type":"Organization"},"permissions": if updated { json!({"metadata":"read","members":"read"}) } else { json!({"metadata":"read"}) },"events":["installation"]})
}
fn installation(updated: bool) -> Value {
    json!({"id":7,"account":{"id":3,"login":"Target"},"html_url":"https://github.com/organizations/Target/settings/installations/7","repository_selection":"all","permissions": if updated { json!({"metadata":"read","members":"read"}) } else { json!({"metadata":"read"}) },"events":["installation"],"suspended_at":null,"created_at":"now","updated_at":"now"})
}
fn snapshot(registration: bool, approved: bool) -> Vec<(u16, Value)> {
    vec![
        (200, app(registration)),
        (200, json!([installation(approved)])),
        (200, installation(approved)),
    ]
}
struct ResultRun {
    code: u8,
    output: Value,
    stderr: String,
    delays: Vec<u64>,
}
fn run(action: AdminAction, replies: Vec<(u16, Value)>, seconds: u64) -> ResultRun {
    let fake = Fake {
        replies: replies.into(),
        seen: vec![],
    };
    let mut api = GithubApi::new(
        BrokerOrigin::parse("https://api.test").unwrap(),
        fake,
        Retry,
    );
    let time = Rc::new(Cell::new(0));
    let mut timer = Timer {
        time: time.clone(),
        delays: vec![],
    };
    let mut stdout = vec![];
    let mut stderr = vec![];
    let code = AdminSession {
        action,
        org: &OrgLogin::parse("target").unwrap(),
        manifest: &manifest(),
        credentials: &credentials(),
        wait_seconds: seconds,
    }
    .run(&mut api, &Wall(time), &mut timer, &mut stdout, &mut stderr);
    ResultRun {
        code,
        output: if stdout.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&stdout).unwrap()
        },
        stderr: String::from_utf8(stderr).unwrap(),
        delays: timer.delays,
    }
}
#[test]
fn diff_covers_add_change_remove_events_metadata_and_escaped_unknown_keys() {
    let manifest = Manifest::parse(br#"{"name":"x","url":"x","default_permissions":{"contents":"write","quoted\"key":"read"},"default_events":["push"]}"#).unwrap();
    let diff = difference(
        &manifest,
        &json!({"contents":"read","metadata":"read","old":"admin"}),
        &["issues".into()],
    );
    assert_eq!(
        diff,
        json!({"permissions":{
        "contents":{"desired":"write","actual":"read"},"metadata":{"desired":null,"actual":"read"},
        "old":{"desired":null,"actual":"admin"},"quoted\"key":{"desired":"read","actual":null}
    },"events":{"add":["push"],"remove":["issues"]}})
    );
    assert_eq!(
        serde_json::from_str::<Value>(&diff.to_string()).unwrap(),
        diff
    );
}
#[test]
fn plan_and_apply_do_not_conflate_registration_and_approval() {
    let equal = run(AdminAction::Plan, snapshot(true, true), 900);
    assert_eq!(equal.code, 0);
    assert_eq!(
        equal.output["compared"],
        json!(["default_permissions", "default_events"])
    );
    let pending = run(AdminAction::Plan, snapshot(true, false), 900);
    assert_eq!(pending.code, 4);
    assert!(pending.delays.is_empty());
    let apply = run(AdminAction::Apply, snapshot(true, false), 900);
    assert_eq!(apply.code, 0);
    assert_eq!(apply.output["installation"]["pending"], true);
    assert!(
        apply
            .stderr
            .contains("Approve: https://github.com/organizations/Target/settings/installations/7")
    );
}
#[test]
fn waits_for_verified_manual_changes_and_approval_with_monotonic_deadline() {
    let mut replies = snapshot(false, false);
    replies.extend(snapshot(true, false));
    let applied = run(AdminAction::Apply, replies, 900);
    assert_eq!(applied.code, 0);
    assert_eq!(applied.delays, [5]);
    assert!(
        applied
            .stderr
            .contains("https://github.com/organizations/Owner/settings/apps/test-app/permissions")
    );
    assert!(
        applied
            .stderr
            .contains("App: https://github.com/apps/test-app")
    );
    let mut replies = snapshot(true, false);
    replies.extend(snapshot(true, true));
    let approved = run(AdminAction::Approval, replies, 900);
    assert_eq!(approved.code, 0);
    assert_eq!(approved.delays, [5]);
    let mut replies = snapshot(false, false);
    replies.extend(snapshot(false, false));
    replies.extend(snapshot(false, false));
    let timeout = run(AdminAction::Apply, replies, 7);
    assert_eq!(timeout.code, 4);
    assert_eq!(timeout.delays, [5, 2]);
    assert_eq!(timeout.output["registration"]["matches"], false);
}
#[test]
fn approval_prerequisites_and_absent_installation_do_not_wait() {
    let blocked = run(AdminAction::Approval, snapshot(false, false), 900);
    assert_eq!(blocked.code, 4);
    assert!(blocked.delays.is_empty());
    assert!(blocked.stderr.contains("Run apply"));
    let absent = run(
        AdminAction::Approval,
        vec![(200, app(true)), (200, json!([]))],
        900,
    );
    assert_eq!(absent.code, 4);
    assert!(absent.delays.is_empty());
    assert!(absent.stderr.contains("Install:"));
    assert_eq!(absent.output["installation"], Value::Null);
}
#[test]
fn transient_failures_retry_but_auth_and_invalid_responses_fail_immediately() {
    let mut replies = vec![(500, Value::Null); 3];
    replies.extend(snapshot(true, false));
    let recovered = run(AdminAction::Apply, replies, 900);
    assert_eq!(recovered.code, 0);
    assert_eq!(recovered.delays, [5]);
    let failed = run(AdminAction::Apply, vec![(500, Value::Null); 6], 5);
    assert_eq!(failed.code, 4);
    assert_eq!(failed.output["observationFresh"], false);
    for status in [401, 200] {
        let failed = run(AdminAction::Apply, vec![(status, Value::Null)], 900);
        assert_eq!(failed.code, 3);
        assert!(failed.output.is_null());
        assert!(failed.delays.is_empty());
    }
}
#[test]
fn urls_and_identity_are_constrained_and_api_fields_are_required() {
    for bad in [
        "https://evil.invalid",
        "https://github.com/organizations/Target/settings/installations/7?secret",
        "https://github.com/organizations/Other/settings/installations/7",
    ] {
        let mut replies = snapshot(true, false);
        replies[2].1["html_url"] = json!(bad);
        let failed = run(AdminAction::Approval, replies, 900);
        assert_eq!(failed.code, 3);
        assert!(!failed.stderr.contains(bad));
    }
    for path in ["/owner/type", "/permissions", "/events", "/client_id"] {
        let mut value = app(true);
        *value.pointer_mut(path).unwrap() = json!("invalid");
        assert_eq!(run(AdminAction::Plan, vec![(200, value)], 900).code, 3);
    }
    let mut replies = snapshot(true, false);
    replies[2].1["account"]["id"] = json!(4);
    assert_eq!(run(AdminAction::Approval, replies, 900).code, 3);
    let mut user = app(false);
    user["owner"]["type"] = json!("User");
    let mut replies = snapshot(false, false);
    replies[0].1 = user;
    replies.extend(snapshot(true, false));
    assert!(
        run(AdminAction::Apply, replies, 900)
            .stderr
            .contains("https://github.com/settings/apps/test-app/permissions")
    );
}
#[test]
fn permission_reductions_warn_and_output_failure_is_five() {
    let mut replies = snapshot(false, false);
    replies[0].1["permissions"]["contents"] = json!("write");
    assert!(
        run(AdminAction::Plan, replies, 900)
            .stderr
            .contains("Removal is immediate")
    );
    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
    }
    let mut api = GithubApi::new(
        BrokerOrigin::parse("https://api.test").unwrap(),
        Fake {
            replies: snapshot(true, true).into(),
            seen: vec![],
        },
        Retry,
    );
    let time = Rc::new(Cell::new(0));
    let code = AdminSession {
        action: AdminAction::Plan,
        org: &OrgLogin::parse("target").unwrap(),
        manifest: &manifest(),
        credentials: &credentials(),
        wait_seconds: 900,
    }
    .run(
        &mut api,
        &Wall(time.clone()),
        &mut Timer {
            time,
            delays: vec![],
        },
        &mut Broken,
        &mut vec![],
    );
    assert_eq!(code, 5);
}
#[test]
fn not_sent_and_lost_retry_without_turning_old_observations_into_success() {
    struct Flicker {
        error: TransportError,
        left: u8,
        inner: Fake,
    }
    impl Transport for Flicker {
        fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
            if self.left > 0 {
                self.left -= 1;
                Err(self.error)
            } else {
                self.inner.send(request)
            }
        }
    }
    for error in [TransportError::NotSent, TransportError::Lost] {
        let mut api = GithubApi::new(
            BrokerOrigin::parse("https://api.test").unwrap(),
            Flicker {
                error,
                left: 3,
                inner: Fake {
                    replies: snapshot(true, false).into(),
                    seen: vec![],
                },
            },
            Retry,
        );
        let time = Rc::new(Cell::new(0));
        let mut timer = Timer {
            time: time.clone(),
            delays: vec![],
        };
        let mut stdout = vec![];
        let code = AdminSession {
            action: AdminAction::Apply,
            org: &OrgLogin::parse("target").unwrap(),
            manifest: &manifest(),
            credentials: &credentials(),
            wait_seconds: 900,
        }
        .run(&mut api, &Wall(time), &mut timer, &mut stdout, &mut vec![]);
        assert_eq!(code, 0);
        assert_eq!(timer.delays, [5]);
    }
    let mut replies = snapshot(true, false);
    replies.extend(vec![(500, Value::Null); 3]);
    let stale = run(AdminAction::Approval, replies, 5);
    assert_eq!(stale.code, 4);
    assert_eq!(stale.output["observationFresh"], false);
    assert_eq!(stale.output["installation"]["pending"], true);
}
#[test]
fn every_api_query_gets_a_newly_signed_jwt_even_across_its_lifetime() {
    use std::cell::RefCell;
    struct AdvancingClock(Cell<u64>);
    impl Clock for AdvancingClock {
        fn now(&self) -> u64 {
            let now = self.0.get();
            self.0.set(now + 600);
            now
        }
    }
    struct Capture {
        tokens: Rc<RefCell<Vec<String>>>,
        inner: Fake,
    }
    impl Transport for Capture {
        fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
            self.tokens.borrow_mut().push(
                request
                    .headers
                    .iter()
                    .find(|(key, _)| key == "Authorization")
                    .unwrap()
                    .1
                    .clone(),
            );
            self.inner.send(request)
        }
    }
    let tokens = Rc::new(RefCell::new(vec![]));
    let mut api = GithubApi::new(
        BrokerOrigin::parse("https://api.test").unwrap(),
        Capture {
            tokens: tokens.clone(),
            inner: Fake {
                replies: snapshot(true, true).into(),
                seen: vec![],
            },
        },
        Retry,
    );
    let code = AdminSession {
        action: AdminAction::Plan,
        org: &OrgLogin::parse("target").unwrap(),
        manifest: &manifest(),
        credentials: &credentials(),
        wait_seconds: 900,
    }
    .run(
        &mut api,
        &AdvancingClock(Cell::new(1000)),
        &mut Timer {
            time: Rc::new(Cell::new(0)),
            delays: vec![],
        },
        &mut vec![],
        &mut vec![],
    );
    assert_eq!(code, 0);
    let tokens = tokens.borrow();
    assert_eq!(tokens.len(), 3);
    assert_ne!(tokens[0], tokens[1]);
    assert_ne!(tokens[1], tokens[2]);
}
#[test]
fn partial_final_cycle_does_not_query_faster_than_five_seconds() {
    let timeout = run(AdminAction::Apply, snapshot(false, false), 1);
    assert_eq!(timeout.code, 4);
    assert_eq!(timeout.delays, [1]);
}
#[test]
fn admin_arguments_are_strict() {
    let parse = |args: &[&str]| command::parse(args.iter().map(std::ffi::OsString::from));
    for action in ["plan", "apply", "approval"] {
        let args = [
            action,
            "--org",
            "target",
            "--manifest",
            "desired.json",
            "--client-id",
            "client",
        ];
        assert!(matches!(parse(&args).unwrap(), ToolCommand::GithubAdmin(_)));
        for invalid in ["--port", "--unknown", "--org"] {
            let mut args = args.to_vec();
            args.extend([invalid, "1"]);
            assert!(parse(&args).is_err());
        }
        for wait in ["0", "18446744073709551615", "-1"] {
            let mut args = args.to_vec();
            args.extend(["--wait-seconds", wait]);
            assert!(parse(&args).is_err());
        }
    }
    assert!(
        parse(&[
            "plan",
            "--org",
            "target",
            "--manifest",
            "x",
            "--wait-seconds",
            "1"
        ])
        .is_err()
    );
}
