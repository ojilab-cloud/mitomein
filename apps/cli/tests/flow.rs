#![cfg(unix)]
use mitomein::{
    broker::{transport::*, *},
    exec::{Credential, ProcessResult, Revocation},
    flow::{self, *},
    report::{summarize, summarize_flow},
};
use mitomein_httpsig::SessionKey;
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    path::PathBuf,
    rc::Rc,
    sync::atomic::{AtomicU64, Ordering},
};
use zeroize::Zeroizing;

const ID: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const TOKEN: &str = "synthetic-flow-private-token";
const BODY: &str = "synthetic-private-response-body";
const ORIGIN: &str = "https://broker.test";

struct Time;
impl Clock for Time {
    fn now(&self) -> u64 {
        100
    }
}
struct Random(u8);
impl Entropy for Random {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        self.0 += 1;
        out.fill(self.0);
        Ok(())
    }
}
#[derive(Default)]
struct Observed {
    creates: usize,
    gets: usize,
    cancels: usize,
    acquisitions: Vec<Value>,
    reports: Vec<Value>,
    sleeps: Vec<u64>,
    revokes: usize,
    approved: bool,
    acquisition: Option<String>,
}
#[derive(Clone, Copy)]
enum Acquire {
    Delivered,
    DeliveredWithoutExpiry,
    DeliveredExpired,
    Withheld,
    Failed,
    Unknown,
    Lost,
    LostThenDeliveredState,
}
struct Fake {
    key_id: String,
    decision: &'static str,
    next_state: &'static str,
    acquire: Acquire,
    session_status: u16,
    report_status: u16,
    report_result: &'static str,
    o: Rc<RefCell<Observed>>,
    marker: PathBuf,
    change_identity: bool,
    missing_grant: bool,
}
fn response(status: u16, value: Value) -> Result<HttpResponse, TransportError> {
    Ok(HttpResponse {
        status,
        content_type: Some("application/json".into()),
        retry_after_seconds: None,
        body: Zeroizing::new(value.to_string().into_bytes()),
    })
}
fn problem(status: u16) -> Result<HttpResponse, TransportError> {
    Ok(HttpResponse {
        status,
        content_type: Some("application/problem+json".into()),
        retry_after_seconds: None,
        body: Zeroizing::new(BODY.as_bytes().to_vec()),
    })
}
fn issuance(acquisition: &str, state: &str, revocation: &str) -> Value {
    json!({"issuanceId":ID,"acquisitionId":acquisition,"state":state,"claimedAt":100,"providerResultAt":101,"expiresAt":200,"possiblyValidUntil":200,"withheldReason":null,"revocation":{"state":revocation,"actor":"recipient","updatedAt":102}})
}
impl Fake {
    fn request(&self, state: &str) -> Value {
        let grant = (!self.missing_grant && (self.decision == "permit" || state == "approved"))
            .then_some(ID);
        json!({"requestId":ID,"contentHash":ID,"decision":self.decision,"reason":BODY,"grantId":grant,"approvalPath":format!("/#request={ID}"),"state":state})
    }
}
impl Transport for Fake {
    fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        let path = request.url.strip_prefix(ORIGIN).unwrap();
        let mut o = self.o.borrow_mut();
        match path {
            "/v1/session" => {
                if self.session_status != 200 {
                    return problem(self.session_status);
                }
                response(
                    200,
                    json!({"workloadSessionId":"ws","humanSessionId":"hs","humanId":"human","keyThumbprint":self.key_id,"expiresAt":1100}),
                )
            }
            "/v1/requests" => {
                o.creates += 1;
                response(201, self.request("pending"))
            }
            p if p == format!("/v1/requests/{ID}") => {
                assert!(!self.marker.exists(), "child must not run before approval");
                o.gets += 1;
                o.approved = self.next_state == "approved";
                let mut value = self.request(self.next_state);
                if self.change_identity {
                    value["contentHash"] = json!("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB");
                }
                response(200, value)
            }
            p if p == format!("/v1/requests/{ID}/cancel") => {
                o.cancels += 1;
                assert_eq!(request.body.as_deref(), Some(b"{}".as_slice()));
                response(200, self.request("cancelled"))
            }
            p if p == format!("/v1/grants/{ID}/credentials") => {
                assert!(self.decision == "permit" || o.approved);
                let body: Value = serde_json::from_slice(request.body.as_ref().unwrap()).unwrap();
                let id = body["acquisitionId"].as_str().unwrap().to_owned();
                if let Some(first) = &o.acquisition {
                    assert_eq!(&id, first);
                }
                o.acquisition = Some(id.clone());
                o.acquisitions.push(body);
                match self.acquire {
                    Acquire::Delivered => response(
                        201,
                        json!({"issuanceId":ID,"token":TOKEN,"expiresAt":200,"revocation":{"target":"github-installation-access-token"}}),
                    ),
                    Acquire::DeliveredWithoutExpiry => response(
                        201,
                        json!({"issuanceId":ID,"token":TOKEN,"revocation":{"target":"github-installation-access-token"}}),
                    ),
                    Acquire::DeliveredExpired => response(
                        201,
                        json!({"issuanceId":ID,"token":TOKEN,"expiresAt":100,"revocation":{"target":"github-installation-access-token"}}),
                    ),
                    Acquire::Withheld => response(409, issuance(&id, "issued", "unknown")),
                    Acquire::Failed => response(502, issuance(&id, "failed", "not_requested")),
                    Acquire::Unknown => response(502, issuance(&id, "unknown", "unknown")),
                    Acquire::Lost => Err(TransportError::Lost),
                    Acquire::LostThenDeliveredState if o.acquisitions.len() == 1 => {
                        Err(TransportError::Lost)
                    }
                    Acquire::LostThenDeliveredState => {
                        response(409, issuance(&id, "delivered", "not_requested"))
                    }
                }
            }
            p if p == format!("/v1/issuances/{ID}/revocation") => {
                assert_eq!(o.revokes, 1, "Provider must run before Broker report");
                let body: Value = serde_json::from_slice(request.body.as_ref().unwrap()).unwrap();
                assert_eq!(body, json!({"result":self.report_result}));
                o.reports.push(body);
                if self.report_status != 200 {
                    return problem(self.report_status);
                }
                response(
                    200,
                    issuance(
                        o.acquisition.as_ref().unwrap(),
                        "delivered",
                        self.report_result,
                    ),
                )
            }
            p if p == format!("/v1/grants/{ID}") => response(
                200,
                json!({"grantId":ID,"validUntil":200,"claimCount":1,"maxIssuances":1,"issuances":[issuance(o.acquisition.as_ref().unwrap(), "delivered", self.report_result)]}),
            ),
            _ => panic!("unexpected protocol operation"),
        }
    }
}
struct Sleeper(Rc<RefCell<Observed>>);
impl Sleep for Sleeper {
    fn sleep(&mut self, seconds: u64) {
        self.0.borrow_mut().sleeps.push(seconds);
    }
}
struct Revoker(Rc<RefCell<Observed>>, &'static str);
impl ProviderRevoker for Revoker {
    fn revoke(&mut self, credential: &Credential) -> Revocation {
        assert_eq!(credential.expose(), TOKEN);
        self.0.borrow_mut().revokes += 1;
        match self.1 {
            "confirmed" => Revocation::Confirmed,
            "failed" => Revocation::Failed,
            _ => Revocation::Unknown,
        }
    }
}
struct Fixture {
    key: SessionKey,
    fake: Fake,
    observed: Rc<RefCell<Observed>>,
    marker: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let key = SessionKey::from_seed([8; 32]);
        let marker = std::env::temp_dir().join(format!(
            "mitomein-flow-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        assert!(!marker.exists());
        let observed = Rc::new(RefCell::new(Observed::default()));
        let fake = Fake {
            key_id: key.key_id().to_owned(),
            decision: "permit",
            next_state: "approved",
            acquire: Acquire::Delivered,
            session_status: 200,
            report_status: 200,
            report_result: "confirmed",
            o: observed.clone(),
            marker: marker.clone(),
            change_identity: false,
            missing_grant: false,
        };
        Self {
            key,
            fake,
            observed,
            marker,
        }
    }
    fn run(
        self,
        script: &str,
        spawn_failure: bool,
        config: FlowConfig,
    ) -> (FlowOutcome, Rc<RefCell<Observed>>, PathBuf) {
        let result = self.fake.report_result;
        let mut client = BrokerClient::new(
            &self.key,
            self.fake,
            Time,
            Random(0),
            BrokerConfig {
                origin: BrokerOrigin::parse(ORIGIN).unwrap(),
                signature_lifetime_seconds: 37,
            },
        )
        .unwrap();
        let submission = Submission::parse(json!({"idempotencyKey":"flow-key","intent":"synthetic-private-intent","environment":"synthetic-private-environment","github":{"installationId":1,"organizationId":2,"repositoryIds":[3],"permissions":{"contents":"read"}},"grantDurationSeconds":60})).unwrap();
        let outcome = flow::run(
            &mut client,
            &submission,
            if spawn_failure {
                "/nonexistent-mitomein-flow-program"
            } else {
                "/bin/sh"
            },
            [
                "-c",
                script,
                "synthetic-private-argument",
                self.marker.to_str().unwrap(),
            ],
            &mut Revoker(self.observed.clone(), result),
            &mut Sleeper(self.observed.clone()),
            config,
        );
        (outcome, self.observed, self.marker)
    }
}
fn config() -> FlowConfig {
    FlowConfig {
        approval_wait_seconds: 3,
        poll_interval_seconds: 1,
    }
}
fn assert_private(outcome: &FlowOutcome) {
    for text in [summarize_flow(outcome), format!("{outcome:?}")] {
        for secret in [
            TOKEN,
            BODY,
            "synthetic-private-argument",
            "synthetic-private-environment",
            "synthetic-private-intent",
            "GH_TOKEN",
        ] {
            assert!(
                !text.contains(secret),
                "summary or Debug leaked private input"
            );
        }
    }
}
const MARKER: &str = ": > \"$1\"";
#[test]
fn denied_failed_and_session_rejected_never_spawn() {
    for decision in ["deny", "failed", "permit"] {
        let mut f = Fixture::new();
        f.fake.decision = decision;
        if decision == "permit" {
            f.fake.session_status = 401;
        }
        let (out, o, marker) = f.run(MARKER, false, config());
        assert!(!marker.exists());
        assert!(out.execution.is_none());
        assert_eq!(o.borrow().creates, usize::from(decision != "permit"));
        assert!(o.borrow().acquisitions.is_empty());
        assert!(o.borrow().reports.is_empty());
        assert_private(&out);
        assert!(!summarize_flow(&out).contains("/#request="));
    }
}
#[test]
fn terminal_approval_states_never_spawn_or_cancel() {
    for state in ["rejected", "expired", "cancelled"] {
        let mut f = Fixture::new();
        f.fake.decision = "require_approval";
        f.fake.next_state = state;
        let (out, o, marker) = f.run(MARKER, false, config());
        assert!(!marker.exists());
        assert!(matches!(out.wait, Some(WaitResult::Stopped(_))));
        assert_eq!(o.borrow().cancels, 0);
        assert_eq!(o.borrow().gets, 1);
        assert!(o.borrow().acquisitions.is_empty());
        assert_private(&out);
    }
}
#[test]
fn wait_limit_cancels_once_and_never_acquires_even_with_zero_limit() {
    for limit in [0, 3] {
        let mut f = Fixture::new();
        f.fake.decision = "require_approval";
        f.fake.next_state = "pending";
        let (out, o, marker) = f.run(
            MARKER,
            false,
            FlowConfig {
                approval_wait_seconds: limit,
                poll_interval_seconds: 2,
            },
        );
        assert!(!marker.exists());
        assert!(matches!(out.wait, Some(WaitResult::Limit { .. })));
        assert_eq!(o.borrow().cancels, 1);
        assert_eq!(o.borrow().sleeps.iter().sum::<u64>(), limit);
        assert!(o.borrow().acquisitions.is_empty());
        assert_private(&out);
    }
}
#[test]
fn acquisition_failures_and_lost_delivery_never_spawn_or_reacquire() {
    for acquire in [
        Acquire::Withheld,
        Acquire::Failed,
        Acquire::Unknown,
        Acquire::Lost,
        Acquire::LostThenDeliveredState,
    ] {
        let mut f = Fixture::new();
        f.fake.acquire = acquire;
        let (out, o, marker) = f.run(MARKER, false, config());
        assert!(!marker.exists());
        assert!(out.execution.is_none());
        assert_eq!(o.borrow().creates, 1);
        assert_eq!(
            o.borrow().acquisitions.len(),
            if matches!(acquire, Acquire::Lost | Acquire::LostThenDeliveredState) {
                2
            } else {
                1
            }
        );
        assert_eq!(o.borrow().revokes, 0);
        assert!(o.borrow().reports.is_empty());
        assert_private(&out);
        if matches!(
            acquire,
            Acquire::Unknown | Acquire::Withheld | Acquire::LostThenDeliveredState
        ) {
            assert!(summarize_flow(&out).contains("200（Unix"));
        }
    }
}
#[test]
fn unusable_expiry_never_spawns_but_revokes_and_reports_once() {
    for acquire in [Acquire::DeliveredWithoutExpiry, Acquire::DeliveredExpired] {
        for result in ["confirmed", "failed", "unknown"] {
            let mut f = Fixture::new();
            f.fake.acquire = acquire;
            f.fake.report_result = result;
            let (out, o, marker) = f.run(MARKER, false, config());
            assert!(!marker.exists());
            let execution = out.execution.as_ref().unwrap();
            assert_eq!(execution.process, ProcessResult::UnusableExpiry);
            assert_eq!(o.borrow().acquisitions.len(), 1);
            assert_eq!(o.borrow().revokes, 1);
            assert_eq!(o.borrow().reports.as_slice(), &[json!({"result":result})]);
            assert!(matches!(out.report, Some(ReportResult::Accepted(_))));
            let text = summarize_flow(&out);
            assert!(!text.contains("Unix 時刻"), "no expiry may be invented");
            assert_eq!(
                text.contains("期限は確認できていません"),
                result != "confirmed"
            );
            assert_private(&out);
        }
    }
}
#[test]
fn permit_and_approved_execute_once_with_child_only_environment() {
    let parent: Vec<_> = std::env::vars_os().collect();
    for decision in ["permit", "require_approval"] {
        let mut f = Fixture::new();
        f.fake.decision = decision;
        let (out, o, marker) = f.run(&format!("test \"$GH_TOKEN\" = '{TOKEN}' && test -z \"${{GITHUB_TOKEN+x}}${{GH_ENTERPRISE_TOKEN+x}}${{GITHUB_ENTERPRISE_TOKEN+x}}\" && : > \"$1\""), false, config());
        assert!(marker.exists());
        std::fs::remove_file(marker).unwrap();
        assert!(
            matches!(&out.execution.as_ref().unwrap().process, ProcessResult::Exited(status) if status.success())
        );
        assert_eq!(o.borrow().creates, 1);
        assert_eq!(o.borrow().acquisitions.len(), 1);
        assert_eq!(o.borrow().gets, usize::from(decision == "require_approval"));
        assert_eq!(o.borrow().revokes, 1);
        assert_eq!(o.borrow().reports.len(), 1);
        assert_eq!(
            summarize_flow(&out).contains(&format!("{ORIGIN}/#request={ID}")),
            decision == "require_approval"
        );
        assert_private(&out);
    }
    assert_eq!(std::env::vars_os().collect::<Vec<_>>(), parent);
}
#[test]
fn every_process_outcome_revokes_and_reports_provider_result_once() {
    use std::os::unix::process::ExitStatusExt;
    for result in ["confirmed", "failed", "unknown"] {
        for case in ["exit 0", "exit 23", "kill -TERM $$", "spawn failure"] {
            let mut f = Fixture::new();
            f.fake.report_result = result;
            let (out, o, _) = f.run(case, case == "spawn failure", config());
            let execution = out.execution.as_ref().unwrap();
            match (&execution.process, case) {
                (ProcessResult::Exited(status), "exit 0") => assert_eq!(status.code(), Some(0)),
                (ProcessResult::Exited(status), "exit 23") => assert_eq!(status.code(), Some(23)),
                (ProcessResult::Exited(status), "kill -TERM $$") => {
                    assert_eq!(status.signal(), Some(15))
                }
                (ProcessResult::SpawnFailed(_), "spawn failure") => {}
                _ => panic!("wrong process result"),
            }
            assert_eq!(o.borrow().revokes, 1);
            assert_eq!(o.borrow().reports.as_slice(), &[json!({"result":result})]);
            assert!(matches!(out.report, Some(ReportResult::Accepted(_))));
            assert_private(&out);
        }
    }
}
#[test]
fn report_conflict_and_unavailability_do_not_change_provider_summary() {
    for result in ["confirmed", "failed", "unknown"] {
        let mut expected = None;
        for status in [200, 409, 503] {
            let mut f = Fixture::new();
            f.fake.report_result = result;
            f.fake.report_status = status;
            let (out, o, _) = f.run("exit 0", false, config());
            let text = summarize(out.execution.as_ref().unwrap());
            if let Some(expected) = &expected {
                assert_eq!(&text, expected);
            } else {
                expected = Some(text);
            }
            assert_eq!(o.borrow().revokes, 1);
            assert_eq!(o.borrow().reports.len(), if status == 503 { 2 } else { 1 });
            match status {
                409 => assert!(matches!(out.report, Some(ReportResult::Reconciled))),
                503 => assert!(matches!(
                    out.report,
                    Some(ReportResult::Failed(Error::Unavailable))
                )),
                _ => assert!(matches!(out.report, Some(ReportResult::Accepted(_)))),
            }
            assert_private(&out);
        }
    }
}
#[test]
fn invalid_config_missing_grant_and_changed_request_fail_closed() {
    for case in 0..3 {
        let mut f = Fixture::new();
        let mut cfg = config();
        match case {
            0 => cfg.poll_interval_seconds = 0,
            1 => f.fake.missing_grant = true,
            _ => {
                f.fake.decision = "require_approval";
                f.fake.change_identity = true;
            }
        }
        let (out, o, marker) = f.run(MARKER, false, cfg);
        assert!(!marker.exists());
        assert!(out.execution.is_none());
        assert!(o.borrow().acquisitions.is_empty());
        assert_private(&out);
    }
}
