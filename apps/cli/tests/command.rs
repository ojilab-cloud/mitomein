use mitomein::{
    broker::{transport::*, *},
    command::{self, Command},
    config::{RunConfig, request_body},
};
use mitomein_httpsig::SessionKey;
use serde_json::{Value, json};
use std::ffi::OsString;

fn parse(args: &[&str]) -> Result<Command, command::UsageError> {
    command::parse(args.iter().map(OsString::from))
}
#[test]
fn github_app_management_is_not_a_workload_command() {
    for args in [
        vec!["github"],
        vec![
            "github",
            "app",
            "create",
            "--org",
            "Example",
            "--manifest",
            "m",
        ],
        vec!["github", "app", "install", "--app", "test-app"],
        vec!["github", "app", "status", "--org", "Example"],
    ] {
        assert!(parse(&args).is_err(), "{args:?}");
    }
}

#[test]
fn arguments_require_exact_options_and_separator() {
    assert_eq!(parse(&["--help"]).unwrap(), Command::Help);
    assert_eq!(parse(&["--version"]).unwrap(), Command::Version);
    for args in [
        vec![],
        vec!["login"],
        vec!["--help", "run"],
        vec!["run"],
        vec!["run", "--config", "c", "--request", "r", "sh"],
        vec![
            "run",
            "--config",
            "c",
            "--config",
            "d",
            "--request",
            "r",
            "--",
            "sh",
        ],
        vec!["run", "--unknown", "x", "--", "sh"],
        vec!["run", "--config", "c", "--request", "r", "--", ""],
        vec!["run", "--config", "c", "--", "sh"],
        vec!["run", "--config", "--request", "r", "--", "sh"],
        vec!["run", "--config", "c", "--request", "r", "--"],
    ] {
        assert!(parse(&args).is_err(), "{args:?}");
    }
    assert_eq!(
        parse(&[
            "run",
            "--request",
            "r",
            "--config",
            "c",
            "--",
            "sh",
            "--config"
        ])
        .unwrap(),
        Command::Run {
            config: "c".into(),
            request: "r".into(),
            session: None,
            program: "sh".into(),
            args: vec!["--config".into()],
        }
    );
}
#[cfg(unix)]
#[test]
fn paths_program_and_arguments_preserve_non_unicode_bytes() {
    use std::os::unix::ffi::OsStringExt;
    let raw = OsString::from_vec(vec![0xff]);
    let args = [
        "run".into(),
        "--config".into(),
        raw.clone(),
        "--request".into(),
        raw.clone(),
        "--".into(),
        raw.clone(),
        raw.clone(),
    ];
    assert_eq!(
        command::parse(args.into_iter()).unwrap(),
        Command::Run {
            config: raw.clone().into(),
            request: raw.clone().into(),
            session: None,
            program: raw.clone(),
            args: vec![raw],
        }
    );
}
#[cfg(unix)]
#[test]
fn named_commands_fail_closed_on_invalid_config_without_touching_runtime_or_child() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!(
        "mitomein-invalid-named-config-{}",
        std::process::id()
    ));
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let config_path = dir.join("sensitive-config");
    let marker = dir.join("child-started");
    // Missing files, malformed JSON, and well-formed but incomplete configuration
    // must all stop before reading request/trust files or opening runtime storage.
    for contents in [None, Some("synthetic-private-config-not-json"), Some("{}")] {
        if let Some(contents) = contents {
            std::fs::write(&config_path, contents).unwrap();
        }
        for command in ["login", "run", "logout"] {
            for with_runtime in [false, true] {
                let mut invocation = std::process::Command::new(env!("CARGO_BIN_EXE_mitomein"));
                invocation
                    .arg(command)
                    .arg("--config")
                    .arg(&config_path)
                    .args(["--session", "dev"])
                    .env_clear();
                if with_runtime {
                    invocation.env("XDG_RUNTIME_DIR", &dir);
                }
                if command == "run" {
                    invocation
                        .arg("--request")
                        .arg(dir.join("unread-request"))
                        .args(["--", "/bin/sh", "-c", ": > \"$1\"", "test"])
                        .arg(&marker);
                }
                let result = invocation.output().unwrap();
                assert_eq!(result.status.code(), Some(2));
                assert!(result.stdout.is_empty());
                assert_eq!(
                    result.stderr,
                    b"Invalid or unreadable configuration, request, or trust anchors.\n"
                );
                assert!(!marker.exists());
                assert!(!dir.join("mitomein").exists());
                assert_eq!(
                    std::fs::read_dir(&dir).unwrap().count(),
                    usize::from(contents.is_some())
                );
                if let Some(contents) = contents {
                    assert_eq!(std::fs::read(&config_path).unwrap(), contents.as_bytes());
                }
            }
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn session_name_rejects_non_unicode_bytes() {
    use std::os::unix::ffi::OsStringExt;
    assert!(
        command::parse(
            [
                "login".into(),
                "--config".into(),
                "c".into(),
                "--session".into(),
                OsString::from_vec(vec![0xff]),
            ]
            .into_iter()
        )
        .is_err()
    );
}

fn config() -> Value {
    json!({"brokerOrigin":"https://broker.test", "trustAnchorsFile":"/synthetic/ca.pem", "label":"test device",
        "signatureLifetimeSeconds":30, "connectTimeoutSeconds":1, "requestTimeoutSeconds":2,
        "loginWaitSeconds":10, "approvalWaitSeconds":0, "approvalPollIntervalSeconds":1, "providerRevocation":"not-requested"})
}
fn parsed(v: &Value) -> bool {
    RunConfig::parse(&serde_json::to_vec(v).unwrap()).is_ok()
}
#[test]
fn config_is_explicit_exact_and_bounded() {
    let good = config();
    assert!(parsed(&good));
    assert_eq!(good.as_object().unwrap().len(), 10);
    for (value, expected) in [
        (
            "not-requested",
            mitomein::config::ProviderRevocation::NotRequested,
        ),
        ("recipient", mitomein::config::ProviderRevocation::Recipient),
    ] {
        let mut v = good.clone();
        v["providerRevocation"] = json!(value);
        assert_eq!(
            RunConfig::parse(&serde_json::to_vec(&v).unwrap())
                .unwrap()
                .provider_revocation,
            expected
        );
    }
    for key in good.as_object().unwrap().keys() {
        let mut v = good.clone();
        v.as_object_mut().unwrap().remove(key);
        assert!(!parsed(&v), "missing {key}");
        for wrong in [Value::Null, json!(false), json!(-1), json!([]), json!({})] {
            let mut v = good.clone();
            v[key] = wrong;
            assert!(!parsed(&v), "wrong {key}");
        }
    }
    let mut v = good.clone();
    v["extra"] = json!(0);
    assert!(!parsed(&v));
    for key in [
        "signatureLifetimeSeconds",
        "connectTimeoutSeconds",
        "requestTimeoutSeconds",
        "loginWaitSeconds",
        "approvalWaitSeconds",
        "approvalPollIntervalSeconds",
    ] {
        for bad in [
            json!(-1),
            json!(1.5),
            json!(9_007_199_254_740_992u64),
            json!("1"),
        ] {
            let mut v = good.clone();
            v[key] = bad;
            assert!(!parsed(&v), "{key}");
        }
        let mut v = good.clone();
        v[key] = json!(0);
        assert_eq!(parsed(&v), key == "approvalWaitSeconds");
    }
    for (key, bad) in [
        ("brokerOrigin", "http://broker.test"),
        ("trustAnchorsFile", "relative.pem"),
        ("label", ""),
        ("label", "a\n"),
        ("providerRevocation", "requested"),
    ] {
        let mut v = good.clone();
        v[key] = json!(bad);
        assert!(!parsed(&v));
    }
    let mut v = good.clone();
    v["label"] = json!("x".repeat(65));
    assert!(!parsed(&v));
    assert!(RunConfig::parse(b"not json").is_err());
}
struct Random(u8);
impl Entropy for Random {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        self.0 += 1;
        out.fill(self.0);
        Ok(())
    }
}
struct Time;
impl Clock for Time {
    fn now(&self) -> u64 {
        100
    }
}
struct Capture(Vec<Value>);
impl Transport for Capture {
    fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        self.0
            .push(serde_json::from_slice(request.body.as_ref().unwrap()).unwrap());
        Err(TransportError::Lost)
    }
}
// Use the public BrokerClient boundary rather than exposing Submission's contents.
fn capture_submission(submission: Submission) -> Value {
    struct Shared<'a>(&'a mut Capture);
    impl Transport for Shared<'_> {
        fn send(&mut self, r: &HttpRequest) -> Result<HttpResponse, TransportError> {
            self.0.send(r)
        }
    }
    let key = SessionKey::from_seed([7; 32]);
    let mut capture = Capture(vec![]);
    let mut client = BrokerClient::new(
        &key,
        Shared(&mut capture),
        Time,
        Random(0),
        RunConfig::parse(&serde_json::to_vec(&config()).unwrap())
            .unwrap()
            .broker_config(),
    )
    .unwrap();
    let binding = mitomein::broker::assertion::InstallationBindingId::parse("binding").unwrap();
    let application = client
        .assertion_application(&submission, &binding, 200)
        .unwrap();
    assert!(client.submit_application(&application).is_err());
    capture.0.remove(0)
}
fn request() -> Value {
    json!({"intent":"test", "environment":"offline", "github":{"installationId":1,"organizationId":2,"repositoryIds":[3],"permissions":{"contents":"read","metadata":"read"}}, "grantDurationSeconds":10})
}
#[test]
fn requests_reject_user_idempotency_and_generate_distinct_base64url() {
    let mut entropy = Random(0);
    let good = request();
    let bytes = serde_json::to_vec(&good).unwrap();
    let a = capture_submission(request_body(&bytes, &mut entropy).unwrap());
    let b = capture_submission(request_body(&bytes, &mut entropy).unwrap());
    for key in [
        a["applicationId"].as_str().unwrap(),
        b["applicationId"].as_str().unwrap(),
    ] {
        assert_eq!(key.len(), 22);
        assert!(
            key.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
    }
    assert_eq!(a["applicationId"], "AQEBAQEBAQEBAQEBAQEBAQ");
    assert_eq!(b["applicationId"], "AgICAgICAgICAgICAgICAg");
    assert_ne!(a["applicationId"], b["applicationId"]);
    let mut bad = good.clone();
    bad["applicationId"] = json!("user-chosen");
    assert!(request_body(&serde_json::to_vec(&bad).unwrap(), &mut entropy).is_err());
    for key in good.as_object().unwrap().keys() {
        let mut bad = good.clone();
        bad.as_object_mut().unwrap().remove(key);
        assert!(request_body(&serde_json::to_vec(&bad).unwrap(), &mut entropy).is_err());
    }
    let mut bad = good;
    bad["grantDurationSeconds"] = json!(0);
    assert!(request_body(&serde_json::to_vec(&bad).unwrap(), &mut entropy).is_err());
}
#[test]
fn invalid_configuration_and_requests_never_reach_transport() {
    let mut capture = Capture(vec![]);
    let mut bad = config();
    bad["providerRevocation"] = json!("auto");
    if let Ok(config) = RunConfig::parse(&serde_json::to_vec(&bad).unwrap()) {
        let mut output = vec![];
        mitomein::session::establish(
            &mut capture,
            &Time,
            &mut Random(0),
            &mut NoSleep,
            &config,
            &mut output,
        )
        .unwrap();
    }
    assert!(capture.0.is_empty());
}
struct NoSleep;
impl Sleep for NoSleep {
    fn sleep(&mut self, _: u64) {}
}

#[test]
fn login_ttl_is_an_optional_single_integer_hour_preference() {
    for hours in 1..=24 {
        let ttl = format!("{hours}h");
        let got = parse(&[
            "login",
            "--config",
            "c",
            "--session",
            "dev",
            "--session-ttl",
            &ttl,
        ])
        .unwrap();
        assert!(
            matches!(got, Command::Login { session_ttl: Some(value), .. } if value.hours() == hours)
        );
    }
    for value in [
        "", "0h", "25h", "1.5h", "24", "24H", "01h", "+1h", "-1h", "1 h", "3600s", "1d", "１h",
        "24h\n",
    ] {
        assert!(
            parse(&[
                "login",
                "--config",
                "c",
                "--session",
                "dev",
                "--session-ttl",
                value
            ])
            .is_err(),
            "{value:?}"
        );
    }
    for args in [
        vec![
            "login",
            "--config",
            "c",
            "--session",
            "dev",
            "--session-ttl",
        ],
        vec![
            "login",
            "--config",
            "c",
            "--session",
            "dev",
            "--session-ttl",
            "24h",
            "--session-ttl",
            "1h",
        ],
        vec![
            "logout",
            "--config",
            "c",
            "--session",
            "dev",
            "--session-ttl",
            "24h",
        ],
        vec![
            "run",
            "--config",
            "c",
            "--request",
            "r",
            "--session-ttl",
            "24h",
            "--",
            "sh",
        ],
        vec![
            "permissions",
            "list",
            "--config",
            "c",
            "--session",
            "dev",
            "--session-ttl",
            "24h",
        ],
    ] {
        assert!(parse(&args).is_err(), "{args:?}");
    }
}

#[test]
fn named_session_commands_are_explicit_and_strict() {
    use command::SessionName;
    let name = SessionName::parse("dev-1").unwrap();
    for verb in ["login", "logout"] {
        let got = parse(&[verb, "--session", "dev-1", "--config", "c"]).unwrap();
        let expected = if verb == "login" {
            Command::Login {
                config: "c".into(),
                session: name.clone(),
                session_ttl: None,
            }
        } else {
            Command::Logout {
                config: "c".into(),
                session: name.clone(),
            }
        };
        assert_eq!(got, expected);
        for tail in [
            vec![],
            vec!["--session"],
            vec!["--session", "--config"],
            vec!["--session", "dev", "--session", "other"],
            vec!["--session", "dev", "--request", "r"],
            vec!["--session", "dev", "--", "sh"],
        ] {
            let mut args = vec![verb, "--config", "c"];
            args.extend(tail);
            assert!(parse(&args).is_err(), "{args:?}");
        }
    }
    assert_eq!(
        parse(&[
            "run",
            "--config",
            "c",
            "--request",
            "r",
            "--session",
            "dev-1",
            "--",
            "sh"
        ])
        .unwrap(),
        Command::Run {
            config: "c".into(),
            request: "r".into(),
            session: Some(name),
            program: "sh".into(),
            args: vec![]
        }
    );
    for bad in [
        "",
        "-dev",
        "Dev",
        "a_b",
        "../dev",
        "a/b",
        "é",
        "a b",
        "--",
        "--unknown",
    ] {
        assert!(SessionName::parse(bad).is_err());
        assert!(
            parse(&[
                "run",
                "--config",
                "c",
                "--request",
                "r",
                "--session",
                bad,
                "--",
                "sh"
            ])
            .is_err()
        );
    }
    assert!(SessionName::parse(&"a".repeat(32)).is_ok());
    assert!(SessionName::parse(&"a".repeat(33)).is_err());
    assert!(SessionName::parse("0").is_ok());
    assert!(
        parse(&[
            "run",
            "--config",
            "c",
            "--request",
            "r",
            "--session",
            "dev",
            "--session",
            "dev",
            "--",
            "sh"
        ])
        .is_err()
    );
}
