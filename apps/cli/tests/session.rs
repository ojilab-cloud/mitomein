#![cfg(unix)]
use mitomein::{
    broker::{transport::*, *},
    config::{RunConfig, request_body},
    session,
};
use serde_json::{Value, json};
use std::{ffi::OsString, os::unix::ffi::OsStringExt, process::ExitCode};
use zeroize::Zeroizing;
const ID: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const CODE: &str = "ABCD-EF01";
const TOKEN: &str = "synthetic-session-private-token";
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
        self.0 = self.0.wrapping_add(1);
        out.fill(self.0);
        Ok(())
    }
}
#[derive(Default)]
struct NoSleep(Vec<u64>);
impl Sleep for NoSleep {
    fn sleep(&mut self, n: u64) {
        self.0.push(n);
    }
}
fn config() -> RunConfig {
    RunConfig::parse(&serde_json::to_vec(&json!({"brokerOrigin":ORIGIN,"trustAnchorsFile":"/synthetic/ca.pem","label":"test device",
        "signatureLifetimeSeconds":30,"connectTimeoutSeconds":1,"requestTimeoutSeconds":1,"loginWaitSeconds":10,
        "approvalWaitSeconds":0,"approvalPollIntervalSeconds":1,"providerRevocation":"not-requested"})).unwrap()).unwrap()
}
fn submission() -> Submission {
    request_body(&serde_json::to_vec(&json!({"intent":"test","environment":"offline","github":{"installationId":1,"organizationId":2,
        "repositoryIds":[3],"permissions":{"contents":"read"}},"grantDurationSeconds":10})).unwrap(), &mut Random(0)).unwrap()
}
fn response(status: u16, v: Value) -> Result<HttpResponse, TransportError> {
    Ok(HttpResponse {
        status,
        content_type: Some("application/json".into()),
        retry_after_seconds: None,
        body: Zeroizing::new(v.to_string().into_bytes()),
    })
}
#[derive(Default)]
struct Fake {
    calls: Vec<String>,
    keys: Vec<String>,
    conflicts: usize,
    rejected: bool,
    pending: bool,
    recover: bool,
    deny: bool,
    failed: bool,
    acquisition_failed: bool,
    logout_failed: bool,
    approval: bool,
    acquisition_id: String,
    request_failed: bool,
    session_failed: bool,
    start_error: Option<TransportError>,
}
impl Transport for Fake {
    fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        let path = request.url.strip_prefix(ORIGIN).unwrap();
        self.calls.push(path.into());
        let input = &request
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("signature-input"))
            .unwrap()
            .1;
        let key_id = input
            .split("keyid=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        match path {
            "/v1/cli-logins" => {
                self.keys.push(key_id.into());
                assert_eq!(request.method, Method::Post);
                if let Some(error) = self.start_error {
                    return Err(error);
                }
                if self.keys.len() <= self.conflicts {
                    return response(409, json!({}));
                }
                response(
                    201,
                    json!({"loginId":ID,"verificationUrl":format!("{ORIGIN}/#cli-login={ID}"),"confirmationCode":CODE,"expiresAt":200,"pollIntervalSeconds":5}),
                )
            }
            p if p == format!("/v1/cli-logins/{ID}/session") => {
                if self.rejected {
                    return response(401, json!({"untrusted":TOKEN}));
                }
                if self.pending {
                    return response(202, json!({"status":"pending","retryAfterSeconds":5}));
                }
                if self.recover {
                    self.recover = false;
                    return Err(TransportError::Lost);
                }
                response(
                    201,
                    json!({"humanSessionId":ID,"workloadSessionId":ID,"expiresAt":300}),
                )
            }
            "/v1/session" => {
                if self.session_failed {
                    return response(401, json!({}));
                }
                response(
                    200,
                    json!({"workloadSessionId":ID,"humanSessionId":ID,"humanId":ID,"keyThumbprint":key_id,"expiresAt":1100}),
                )
            }
            "/v1/requests" => {
                if self.request_failed {
                    return response(400, json!({}));
                }
                response(201, self.request("pending"))
            }
            p if p == format!("/v1/requests/{ID}/cancel") => {
                response(200, self.request("cancelled"))
            }
            p if p == format!("/v1/grants/{ID}/credentials") => {
                if self.acquisition_failed {
                    return response(400, json!({"untrusted":TOKEN}));
                }
                let body: Value = serde_json::from_slice(request.body.as_ref().unwrap()).unwrap();
                self.acquisition_id = body["acquisitionId"].as_str().unwrap().into();
                response(
                    201,
                    json!({"issuanceId":ID,"token":TOKEN,"expiresAt":200,"revocation":{"target":"github-installation-access-token"}}),
                )
            }
            p if p == format!("/v1/issuances/{ID}/revocation") => {
                let body: Value = serde_json::from_slice(request.body.as_ref().unwrap()).unwrap();
                assert_eq!(body, json!({"result":"unknown"}));
                response(
                    200,
                    json!({"issuanceId":ID,"acquisitionId":self.acquisition_id,"state":"delivered","claimedAt":100,"providerResultAt":100,
                    "expiresAt":200,"possiblyValidUntil":200,"withheldReason":null,"revocation":{"state":"unknown","actor":"recipient","updatedAt":101}}),
                )
            }
            "/v1/session/logout" => {
                assert_eq!(request.body.as_deref(), Some(b"{}".as_slice()));
                response(
                    if self.logout_failed { 401 } else { 200 },
                    json!({"humanSessionId":ID}),
                )
            }
            _ => panic!("unexpected local test endpoint"),
        }
    }
}
impl Fake {
    fn request(&self, state: &str) -> Value {
        let decision = if self.deny {
            "deny"
        } else if self.failed {
            "failed"
        } else if self.approval {
            "require_approval"
        } else {
            "permit"
        };
        json!({"requestId":ID,"contentHash":ID,"decision":decision,"reason":null,"grantId":if self.deny || self.failed || self.approval {Value::Null} else {json!(ID)},
            "approvalPath":if self.approval {json!(format!("/#request={ID}"))} else {Value::Null},"state":state})
    }
}
fn run(fake: &mut Fake, program: &str, args: Vec<OsString>) -> (ExitCode, String) {
    let mut out = vec![];
    let code = session::run(
        fake,
        &Time,
        &mut Random(0),
        &mut NoSleep::default(),
        &config(),
        &submission(),
        program,
        args,
        &mut out,
    );
    let output = String::from_utf8(out).unwrap();
    assert!(!output.contains(TOKEN));
    assert!(output.matches(CODE).count() <= 1);
    (code, output)
}
fn logout_count(fake: &Fake) -> usize {
    fake.calls
        .iter()
        .filter(|p| *p == "/v1/session/logout")
        .count()
}
#[test]
fn executes_reports_unknown_and_logs_out_in_order() {
    let mut fake = Fake::default();
    let (code, output) = run(
        &mut fake,
        "/bin/sh",
        vec![
            "-c".into(),
            "test \"$GH_TOKEN\" = synthetic-session-private-token; exit 7".into(),
        ],
    );
    assert_eq!(code, ExitCode::from(7));
    assert_eq!(
        fake.calls,
        [
            "/v1/cli-logins".into(),
            format!("/v1/cli-logins/{ID}/session"),
            "/v1/session".into(),
            "/v1/requests".into(),
            format!("/v1/grants/{ID}/credentials"),
            format!("/v1/issuances/{ID}/revocation"),
            "/v1/session/logout".into()
        ]
    );
    let lines: Vec<_> = output.lines().collect();
    assert_eq!(
        &lines[..3],
        &[
            format!("Open: {ORIGIN}/#cli-login={ID}"),
            format!("Code: {CODE}"),
            "Expires: 200".into()
        ]
    );
    assert_eq!(output.matches("Open: ").count(), 1);
    assert_eq!(output.matches("Code: ").count(), 1);
    assert_eq!(output.matches("Expires: ").count(), 1);
    assert!(output.contains("Provider での失効は要求していない"));
    assert!(output.contains("ログアウトした"));
}
#[test]
fn recovery_establishes_the_same_memory_only_key() {
    let mut fake = Fake {
        recover: true,
        ..Fake::default()
    };
    let mut out = vec![];
    let (key, session) = session::establish(
        &mut fake,
        &Time,
        &mut Random(0),
        &mut NoSleep::default(),
        &config(),
        &mut out,
    )
    .unwrap();
    assert!(matches!(session, LoginSession::Recovered(_)));
    assert_eq!(key.key_id(), fake.keys[0]);
    assert_eq!(fake.calls.last().unwrap(), "/v1/session");
}
#[test]
fn conflict_restarts_once_with_a_new_key() {
    for conflicts in [1, 2] {
        let mut fake = Fake {
            conflicts,
            ..Fake::default()
        };
        let (code, output) = run(&mut fake, "/bin/true", vec![]);
        assert_eq!(fake.keys.len(), 2);
        assert_ne!(fake.keys[0], fake.keys[1]);
        assert_eq!(code, ExitCode::from(if conflicts == 1 { 0 } else { 3 }));
        assert_eq!(logout_count(&fake), usize::from(conflicts == 1));
        assert_eq!(output.matches(CODE).count(), usize::from(conflicts == 1));
    }
}
#[test]
fn rejected_locked_and_expired_pairings_never_start_a_child_or_logout() {
    // The protocol intentionally gives the same 401 for refusal, lock and expiry.
    for _ in 0..3 {
        let mut fake = Fake {
            rejected: true,
            ..Fake::default()
        };
        let (code, _) = run(&mut fake, "/not/a/program", vec![]);
        assert_eq!(code, ExitCode::from(3));
        assert_eq!(logout_count(&fake), 0);
        assert_eq!(fake.calls.len(), 2);
    }
}
#[test]
fn login_wait_is_bounded_without_real_waiting() {
    let mut fake = Fake {
        pending: true,
        ..Fake::default()
    };
    let mut sleep = NoSleep::default();
    let result = session::establish(
        &mut fake,
        &Time,
        &mut Random(0),
        &mut sleep,
        &config(),
        &mut vec![],
    );
    assert!(matches!(
        result,
        Err(session::LoginFailure::Broker(Error::WaitLimit))
    ));
    assert_eq!(sleep.0, [5, 5]);
    assert_eq!(logout_count(&fake), 0);
    let (code, _) = run(
        &mut Fake {
            pending: true,
            ..Fake::default()
        },
        "/not/a/program",
        vec![],
    );
    assert_eq!(code, ExitCode::from(3));
}
#[test]
fn all_post_establishment_failures_still_logout() {
    for mut fake in [
        Fake {
            deny: true,
            ..Fake::default()
        },
        Fake {
            failed: true,
            ..Fake::default()
        },
        Fake {
            acquisition_failed: true,
            ..Fake::default()
        },
        Fake {
            approval: true,
            ..Fake::default()
        },
        Fake {
            request_failed: true,
            ..Fake::default()
        },
        Fake {
            session_failed: true,
            ..Fake::default()
        },
    ] {
        let (code, _) = run(&mut fake, "/not/a/program", vec![]);
        assert_eq!(code, ExitCode::from(4));
        assert_eq!(logout_count(&fake), 1);
    }
    let mut fake = Fake::default();
    let (code, _) = run(&mut fake, "/not/a/program", vec![]);
    assert_eq!(code, ExitCode::from(5));
    assert_eq!(logout_count(&fake), 1);
    assert!(fake.calls.iter().any(|p| p.ends_with("/revocation")));
}
#[test]
fn logout_failure_does_not_replace_child_status() {
    let mut fake = Fake {
        logout_failed: true,
        ..Fake::default()
    };
    let (code, output) = run(&mut fake, "/bin/sh", vec!["-c".into(), "exit 9".into()]);
    assert_eq!(code, ExitCode::from(9));
    assert_eq!(logout_count(&fake), 1);
    assert!(output.contains("ログアウトを確認できなかった"));
}
#[test]
fn child_receives_non_unicode_arguments_unchanged_and_signal_code_is_preserved() {
    let (code, _) = run(
        &mut Fake::default(),
        "/bin/sh",
        vec![
            "-c".into(),
            "test \"$1\" = \"$(printf '\\377')\"".into(),
            "test".into(),
            OsString::from_vec(vec![0xff]),
        ],
    );
    assert_eq!(code, ExitCode::SUCCESS);
    let (code, _) = run(
        &mut Fake::default(),
        "/bin/sh",
        vec!["-c".into(), "kill -TERM $$".into()],
    );
    assert_eq!(code, ExitCode::from(143));
}
#[test]
fn transport_and_entropy_failures_are_pairing_failures() {
    for error in [TransportError::NotSent, TransportError::Lost] {
        let mut fake = Fake {
            start_error: Some(error),
            ..Fake::default()
        };
        let (code, output) = run(&mut fake, "/not/a/program", vec![]);
        assert_eq!(code, ExitCode::from(3));
        assert_eq!(logout_count(&fake), 0);
        assert!(!output.contains(CODE));
    }
    struct NoEntropy;
    impl Entropy for NoEntropy {
        fn fill(&mut self, _: &mut [u8]) -> Result<(), EntropyError> {
            Err(EntropyError)
        }
    }
    let mut fake = Fake::default();
    let code = session::run(
        &mut fake,
        &Time,
        &mut NoEntropy,
        &mut NoSleep::default(),
        &config(),
        &submission(),
        "/not/a/program",
        Vec::<OsString>::new(),
        &mut vec![],
    );
    assert_eq!(code, ExitCode::from(3));
    assert!(fake.calls.is_empty());
}
#[test]
fn failed_summary_output_does_not_skip_logout() {
    struct BreakAfterPairing(bool);
    impl std::io::Write for BreakAfterPairing {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.0 {
                Err(std::io::ErrorKind::BrokenPipe.into())
            } else {
                Ok(bytes.len())
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.0 = true;
            Ok(())
        }
    }
    let mut fake = Fake::default();
    let code = session::run(
        &mut fake,
        &Time,
        &mut Random(0),
        &mut NoSleep::default(),
        &config(),
        &submission(),
        "/bin/true",
        Vec::<OsString>::new(),
        &mut BreakAfterPairing(false),
    );
    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(logout_count(&fake), 1);
}
#[test]
fn output_failure_before_establishment_discards_the_key() {
    struct Broken;
    impl std::io::Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut fake = Fake::default();
    let result = session::establish(
        &mut fake,
        &Time,
        &mut Random(0),
        &mut NoSleep::default(),
        &config(),
        &mut Broken,
    );
    assert!(matches!(result, Err(session::LoginFailure::Output)));
    assert_eq!(fake.calls, ["/v1/cli-logins"]);
}
#[test]
fn isolated_invocation_does_not_persist_or_disclose_secrets() {
    const CHILD: &str = "MITOMEIN_TEST_ISOLATED_INVOCATION";
    if std::env::var_os(CHILD).is_some() {
        // Nothing private is placed in the parent environment; the only added
        // child credential is the synthetic GH_TOKEN required by exec's contract.
        let (code, output) = run(&mut Fake::default(), "/bin/sh", vec!["-c".into(),
            "test \"$GH_TOKEN\" = synthetic-session-private-token && test -z \"$GITHUB_TOKEN\" && test -z \"$GH_ENTERPRISE_TOKEN\" && test -z \"$GITHUB_ENTERPRISE_TOKEN\" && test \"$(env | grep -Ei 'seed|session.key|confirmation.code' | wc -l)\" = 0".into()]);
        assert_eq!(code, ExitCode::SUCCESS);
        // Output has only the three pairing fields and locally generated summaries.
        assert_eq!(output.matches(CODE).count(), 1);
        assert!(!output.contains("signature-input"));
        assert!(!output.contains("publicKey"));
        print!("{output}");
        return;
    }
    let dir = std::env::temp_dir().join(format!(
        "mitomein-session-no-persistence-{}",
        std::process::id()
    ));
    std::fs::create_dir(&dir).unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "isolated_invocation_does_not_persist_or_disclose_secrets",
            "--nocapture",
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env(CHILD, "1")
        .env("HOME", &dir)
        .env("XDG_RUNTIME_DIR", &dir)
        .env("XDG_CONFIG_HOME", &dir)
        .env("TMPDIR", &dir)
        .output()
        .unwrap();
    let entries = std::fs::read_dir(&dir).unwrap().count();
    std::fs::remove_dir(&dir).unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(entries, 0);
    assert!(!String::from_utf8_lossy(&output.stdout).contains(TOKEN));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(TOKEN));
}
