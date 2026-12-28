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
type RequestHook = Box<dyn FnMut(&str)>;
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
    signed_keys: Vec<(String, String)>,
    hook: Option<RequestHook>,
    mismatch: bool,
    revocation_result: Option<&'static str>,
    report_failed: bool,
}
impl Transport for Fake {
    fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        let path = request.url.strip_prefix(ORIGIN).unwrap();
        self.calls.push(path.into());
        if let Some(hook) = &mut self.hook {
            hook(path);
        }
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
        self.signed_keys.push((path.into(), key_id.into()));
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
                    json!({"workloadSessionId":ID,"humanSessionId":ID,"humanId":ID,"keyThumbprint":if self.mismatch { ID } else { key_id },"expiresAt":1100}),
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
                let result = self.revocation_result.unwrap_or("unknown");
                assert_eq!(body, json!({"result":result}));
                assert!(!String::from_utf8_lossy(request.body.as_ref().unwrap()).contains(TOKEN));
                if self.report_failed {
                    return Err(TransportError::Lost);
                }
                response(
                    200,
                    json!({"issuanceId":ID,"acquisitionId":self.acquisition_id,"state":"delivered","claimedAt":100,"providerResultAt":100,
                    "expiresAt":200,"possiblyValidUntil":200,"withheldReason":null,"revocation":{"state":result,"actor":"recipient","updatedAt":101}}),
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
        &mut session::NotRequested,
    );
    let output = String::from_utf8(out).unwrap();
    assert!(!output.contains(TOKEN));
    assert!(output.matches(CODE).count() <= 1);
    (code, output)
}
#[test]
fn recipient_revocation_follows_child_and_precedes_report_for_both_session_modes() {
    use mitomein::{config::ProviderRevocation, github::GithubRevoker};
    use std::{cell::RefCell, rc::Rc};
    struct Provider {
        events: Rc<RefCell<Vec<String>>>,
        marker: std::path::PathBuf,
        result: Result<u16, TransportError>,
    }
    impl Transport for Provider {
        fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
            assert_eq!(request.method, Method::Delete);
            assert_eq!(request.url, "https://api.github.com/installation/token");
            assert!(self.marker.exists(), "child finished before revocation");
            assert_eq!(request.headers[0].1, format!("Bearer {TOKEN}"));
            self.events.borrow_mut().push("github-delete".into());
            self.result
                .and_then(|status| response(status, json!({"untrusted":TOKEN})))
        }
    }
    for stored in [false, true] {
        for (provider_result, result, report_failed) in [
            (Ok(204), "confirmed", false),
            (Ok(401), "failed", false),
            (Err(TransportError::Lost), "unknown", false),
            (Ok(204), "confirmed", true),
        ] {
            let fixture = StoreFixture::new();
            let store = fixture.open();
            let marker = fixture.0.join("child-finished");
            let events = Rc::new(RefCell::new(Vec::new()));
            let broker_events = events.clone();
            let mut fake = Fake {
                revocation_result: Some(result),
                report_failed,
                hook: Some(Box::new(move |path| {
                    broker_events.borrow_mut().push(path.into())
                })),
                ..Fake::default()
            };
            // Existing records bind only the Broker origin and CA, not the new mode.
            store
                .lock("test")
                .unwrap()
                .replace(&record(9, 300, &config()).encode())
                .unwrap();
            let mut cfg = config();
            cfg.provider_revocation = ProviderRevocation::Recipient;
            let mut revoker = GithubRevoker::new(Provider {
                events: events.clone(),
                marker: marker.clone(),
                result: provider_result,
            });
            let args = [
                OsString::from("-c"),
                OsString::from("printf done > \"$1\"; exit 23"),
                OsString::from("sh"),
                marker.into_os_string(),
            ];
            let mut out = vec![];
            let code = if stored {
                let loaded = session::load_stored(&store, &name(), &cfg, 100)
                    .ok()
                    .unwrap();
                session::run_stored(
                    loaded,
                    &store,
                    &name(),
                    &mut fake,
                    &Time,
                    &mut Random(0),
                    &mut NoSleep::default(),
                    &cfg,
                    &submission(),
                    "/bin/sh",
                    args,
                    &mut out,
                    &mut revoker,
                )
            } else {
                session::run(
                    &mut fake,
                    &Time,
                    &mut Random(0),
                    &mut NoSleep::default(),
                    &cfg,
                    &submission(),
                    "/bin/sh",
                    args,
                    &mut out,
                    &mut revoker,
                )
            };
            assert_eq!(code, ExitCode::from(23));
            let out = String::from_utf8(out).unwrap();
            assert!(!out.contains(TOKEN));
            assert!(!out.contains("Provider での失効は要求していない"));
            assert_eq!(
                out.contains("GitHub トークンの失効を確認しました。"),
                result == "confirmed"
            );
            let events = events.borrow();
            let delete = events.iter().position(|p| p == "github-delete").unwrap();
            assert_eq!(events.iter().filter(|p| *p == "github-delete").count(), 1);
            let report = events
                .iter()
                .position(|p| p.ends_with("/revocation"))
                .unwrap();
            assert!(delete < report);
            if stored {
                assert_eq!(logout_count(&fake), 0);
                assert!(session::load_stored(&store, &name(), &cfg, 100).is_ok());
            } else {
                assert_eq!(logout_count(&fake), 1);
                assert!(
                    events
                        .iter()
                        .position(|p| p == "/v1/session/logout")
                        .unwrap()
                        > report
                );
            }
        }
    }
}

fn logout_count(fake: &Fake) -> usize {
    fake.calls
        .iter()
        .filter(|p| *p == "/v1/session/logout")
        .count()
}
struct StoreFixture(std::path::PathBuf);
impl StoreFixture {
    fn new() -> Self {
        use std::os::unix::fs::PermissionsExt;
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "mitomein-wiring-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
    fn open(&self) -> mitomein::runtime_store::RuntimeStore {
        mitomein::runtime_store::RuntimeStore::open(&self.0).unwrap()
    }
}
impl Drop for StoreFixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}
fn name() -> mitomein::command::SessionName {
    mitomein::command::SessionName::parse("test").unwrap()
}
fn record(seed: u8, expires: u64, cfg: &RunConfig) -> mitomein::stored_session::SessionRecord {
    let key = mitomein_httpsig::SessionKey::from_seed([seed; 32]);
    mitomein::stored_session::SessionRecord::new(
        Zeroizing::new([seed; 32]),
        mitomein::stored_session::Binding::new(cfg.broker_origin.clone(), &cfg.trust_anchors)
            .unwrap(),
        expires,
        Id::parse(&key.key_id()).unwrap(),
        ID.into(),
        ID.into(),
    )
    .unwrap()
}
fn named_login(
    store: &mitomein::runtime_store::RuntimeStore,
    fake: &mut Fake,
    cfg: &RunConfig,
) -> ExitCode {
    session::login(
        store,
        &name(),
        None,
        fake,
        &Time,
        &mut Random(0),
        &mut NoSleep::default(),
        cfg,
        &mut vec![],
    )
}
fn named_run(store: &mitomein::runtime_store::RuntimeStore, fake: &mut Fake) -> (ExitCode, String) {
    let cfg = config();
    let loaded = match session::load_stored(store, &name(), &cfg, 100) {
        Ok(loaded) => loaded,
        Err(error) => {
            return (
                ExitCode::from(error.exit_code()),
                format!("{}\n", error.message(&name())),
            );
        }
    };
    let mut out = vec![];
    let code = session::run_stored(
        loaded,
        store,
        &name(),
        fake,
        &Time,
        &mut Random(0),
        &mut NoSleep::default(),
        &cfg,
        &submission(),
        "/bin/true",
        Vec::<OsString>::new(),
        &mut out,
        &mut session::NotRequested,
    );
    (code, String::from_utf8(out).unwrap())
}
#[test]
fn one_shot_never_touches_existing_runtime_record_or_requires_runtime_env() {
    use std::os::unix::fs::MetadataExt;
    const CHILD: &str = "MITOMEIN_ONE_SHOT_WITH_RECORD";
    if std::env::var_os(CHILD).is_some() {
        assert_eq!(
            run(&mut Fake::default(), "/bin/true", vec![]).0,
            ExitCode::SUCCESS
        );
        return;
    }
    let fixture = StoreFixture::new();
    let store = fixture.open();
    let bytes = record(9, 300, &config()).encode();
    store.lock("test").unwrap().replace(&bytes).unwrap();
    let path = fixture.0.join("mitomein/test");
    let inode = std::fs::metadata(&path).unwrap().ino();
    for with_runtime in [true, false] {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "one_shot_never_touches_existing_runtime_record_or_requires_runtime_env",
            ])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env(CHILD, "1");
        if with_runtime {
            command.env("XDG_RUNTIME_DIR", &fixture.0);
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert_eq!(std::fs::read(&path).unwrap(), *bytes);
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode);
    }
}

#[test]
fn failed_pairing_retains_old_record_and_failed_old_logout_keeps_new_record() {
    let fixture = StoreFixture::new();
    let store = fixture.open();
    let old = record(3, 300, &config()).encode();
    store.lock("test").unwrap().replace(&old).unwrap();
    let mut fake = Fake {
        rejected: true,
        ..Fake::default()
    };
    assert_eq!(named_login(&store, &mut fake, &config()), ExitCode::from(3));
    assert_eq!(
        store.read("test").unwrap().unwrap().as_bytes(),
        old.as_slice()
    );
    let mut fake = Fake {
        logout_failed: true,
        ..Fake::default()
    };
    assert_eq!(named_login(&store, &mut fake, &config()), ExitCode::SUCCESS);
    assert_eq!(logout_count(&fake), 1);
    assert_ne!(
        store.read("test").unwrap().unwrap().as_bytes(),
        old.as_slice()
    );
}

#[test]
fn logout_transport_creation_failure_still_discards_local_record() {
    let fixture = StoreFixture::new();
    let store = fixture.open();
    store
        .lock("test")
        .unwrap()
        .replace(&record(3, 300, &config()).encode())
        .unwrap();
    assert_eq!(
        session::logout::<Fake, _, _>(
            &store,
            &name(),
            &config(),
            || Err(()),
            &Time,
            &mut Random(0),
            &mut vec![]
        ),
        ExitCode::from(4)
    );
    assert!(store.read("test").unwrap().is_none());
}

#[test]
fn named_login_created_recovered_fresh_keys_and_replacement() {
    for recover in [false, true] {
        let fixture = StoreFixture::new();
        let store = fixture.open();
        let mut fake = Fake {
            recover,
            ..Fake::default()
        };
        assert_eq!(named_login(&store, &mut fake, &config()), ExitCode::SUCCESS);
        let bytes = store.read("test").unwrap().unwrap();
        let first = mitomein::stored_session::SessionRecord::decode(bytes.as_bytes()).unwrap();
        assert_eq!(first.expires_at(), if recover { 1100 } else { 300 });
        assert_eq!(first.key_thumbprint().as_str(), fake.keys[0]);
        assert_eq!(logout_count(&fake), 0);
        assert_eq!(named_login(&store, &mut fake, &config()), ExitCode::SUCCESS);
        assert_ne!(fake.keys[0], fake.keys[1]);
        assert_eq!(logout_count(&fake), 1);
        assert_eq!(
            fake.signed_keys.last().unwrap().1,
            first.key_thumbprint().as_str()
        );
    }
}
#[test]
fn named_login_preflight_and_post_pairing_storage_failures() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = StoreFixture::new();
    let store = fixture.open();
    let path = fixture.0.join("mitomein/test");
    std::fs::write(&path, b"unsafe").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut fake = Fake::default();
    assert_eq!(named_login(&store, &mut fake, &config()), ExitCode::from(2));
    assert!(fake.calls.is_empty());
    std::fs::remove_file(&path).unwrap();
    fake.hook = Some(Box::new(move |p| {
        if p.ends_with("/session") {
            std::fs::write(&path, b"unsafe").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
    }));
    assert_eq!(named_login(&store, &mut fake, &config()), ExitCode::from(3));
    assert_eq!(logout_count(&fake), 1);
    assert_eq!(fake.signed_keys.last().unwrap().1, fake.keys[0]);
}
#[test]
fn replacement_does_not_send_an_old_key_to_a_different_binding() {
    let fixture = StoreFixture::new();
    let store = fixture.open();
    let mut other = config();
    other.trust_anchors = b"different PEM".to_vec();
    store
        .lock("test")
        .unwrap()
        .replace(&record(5, 300, &other).encode())
        .unwrap();
    let mut fake = Fake::default();
    assert_eq!(named_login(&store, &mut fake, &config()), ExitCode::SUCCESS);
    assert_eq!(logout_count(&fake), 0);
}
#[test]
fn stored_run_uses_only_record_key_without_pairing_or_logout() {
    let fixture = StoreFixture::new();
    let store = fixture.open();
    let record = record(7, 300, &config());
    let key = record.key_thumbprint().as_str().to_owned();
    store
        .lock("test")
        .unwrap()
        .replace(&record.encode())
        .unwrap();
    for _ in 0..2 {
        let mut fake = Fake::default();
        let (code, out) = named_run(&store, &mut fake);
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(fake.keys.is_empty());
        assert_eq!(logout_count(&fake), 0);
        assert!(fake.signed_keys.iter().all(|(_, k)| *k == key));
        assert!(!out.contains(CODE));
        assert!(!out.contains(TOKEN));
        assert!(!out.contains("ログアウトした"));
        assert!(out.contains("Session test remains until 300"));
    }
}
#[test]
fn stored_run_diagnostics_are_specific_redacted_and_never_send() {
    use session::StoredSessionError::*;
    use std::os::unix::fs::PermissionsExt;
    for (variant, code, line) in [
        (Store, 2, "Invalid or unavailable runtime store."),
        (
            Missing,
            3,
            "No stored session test. Run mitomein login --session test.",
        ),
        (
            Corrupt,
            3,
            "Stored session test is unreadable or from another version. Run mitomein logout --session test, then log in again.",
        ),
        (
            Binding,
            2,
            "Stored session test belongs to a different Broker origin or trust anchors. Log in again with this configuration.",
        ),
        (
            Expired,
            3,
            "Stored session test expired and was removed. Log in again.",
        ),
        (
            Cleanup,
            2,
            "Stored session test expired but could not be removed safely.",
        ),
    ] {
        let fixture = StoreFixture::new();
        let store = fixture.open();
        let mut cfg = config();
        cfg.trust_anchors = b"changed".to_vec();
        let bytes = match variant {
            Missing => None,
            Corrupt => Some(b"broken".to_vec()),
            Binding => Some(record(8, 300, &cfg).encode().to_vec()),
            Expired | Cleanup => Some(record(8, 100, &config()).encode().to_vec()),
            Store => Some(record(8, 300, &config()).encode().to_vec()),
        };
        if let Some(bytes) = bytes {
            store.lock("test").unwrap().replace(&bytes).unwrap();
        }
        if variant == Store || variant == Cleanup {
            let file = if variant == Store {
                "test"
            } else {
                ".test.lock"
            };
            std::fs::set_permissions(
                fixture.0.join("mitomein").join(file),
                std::fs::Permissions::from_mode(0o644),
            )
            .unwrap();
        }
        assert_eq!(
            session::load_stored(&store, &name(), &config(), 100).err(),
            Some(variant)
        );
        let mut fake = Fake::default();
        // The first expiry check already removed the record; recreate it for the
        // command adapter's independent exact-line assertion.
        if variant == Expired {
            store
                .lock("test")
                .unwrap()
                .replace(&record(8, 100, &config()).encode())
                .unwrap();
        }
        let (actual_code, output) = named_run(&store, &mut fake);
        assert_eq!(actual_code, ExitCode::from(code));
        assert_eq!(output, format!("{line}\n"));
        assert!(!output.contains(fixture.0.to_str().unwrap()));
        assert!(!output.contains("/synthetic/ca.pem"));
        assert!(!output.contains("CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg"));
        assert!(!output.contains(&"08".repeat(32)));
        assert!(fake.calls.is_empty());
        if variant != Store {
            assert_eq!(
                store.read("test").unwrap().is_none(),
                matches!(variant, Missing | Expired)
            );
        }
    }
    // The other binding component has the same diagnostic and never sends.
    let fixture = StoreFixture::new();
    let store = fixture.open();
    let mut cfg = config();
    cfg.broker_origin = BrokerOrigin::parse("https://other.test").unwrap();
    store
        .lock("test")
        .unwrap()
        .replace(&record(8, 300, &cfg).encode())
        .unwrap();
    let mut fake = Fake::default();
    let (code, output) = named_run(&store, &mut fake);
    assert_eq!(code, ExitCode::from(2));
    assert_eq!(output, format!("{}\n", Binding.message(&name())));
    assert!(!output.contains("other.test"));
    assert!(fake.calls.is_empty());
}

#[test]
fn logout_missing_record_prints_a_redacted_line_without_transport() {
    let fixture = StoreFixture::new();
    let mut output = vec![];
    let code = session::logout::<Fake, _, _>(
        &fixture.open(),
        &name(),
        &config(),
        || panic!("missing record must not construct transport"),
        &Time,
        &mut Random(0),
        &mut output,
    );
    assert_eq!(code, ExitCode::from(3));
    assert_eq!(output, b"No stored session test.\n");
}
#[test]
fn rejection_cleanup_keeps_a_concurrent_replacement_even_with_same_session_id() {
    for replace in [false, true] {
        let fixture = StoreFixture::new();
        let store = fixture.open();
        store
            .lock("test")
            .unwrap()
            .replace(&record(8, 300, &config()).encode())
            .unwrap();
        let mut fake = Fake {
            session_failed: true,
            ..Fake::default()
        };
        if replace {
            let concurrent = fixture.open();
            fake.hook = Some(Box::new(move |p| {
                if p == "/v1/session" {
                    concurrent
                        .lock("test")
                        .unwrap()
                        .replace(&record(9, 400, &config()).encode())
                        .unwrap();
                }
            }));
        }
        let (code, out) = named_run(&store, &mut fake);
        assert_eq!(code, ExitCode::from(4));
        assert!(out.contains("Log in again"));
        assert_eq!(store.read("test").unwrap().is_some(), replace);
        assert!(fake.keys.is_empty());
        assert_eq!(logout_count(&fake), 0);
    }
    let fixture = StoreFixture::new();
    let store = fixture.open();
    store
        .lock("test")
        .unwrap()
        .replace(&record(8, 300, &config()).encode())
        .unwrap();
    assert_eq!(
        named_run(
            &store,
            &mut Fake {
                mismatch: true,
                ..Fake::default()
            }
        )
        .0,
        ExitCode::from(4)
    );
    assert!(store.read("test").unwrap().is_none());
}
#[test]
fn logout_removes_before_sending_and_never_restores_after_failure() {
    for fail in [false, true] {
        let fixture = StoreFixture::new();
        let store = fixture.open();
        store
            .lock("test")
            .unwrap()
            .replace(&record(8, 300, &config()).encode())
            .unwrap();
        let observe = fixture.open();
        let fake = Fake {
            logout_failed: fail,
            hook: Some(Box::new(move |_| {
                assert!(observe.read("test").unwrap().is_none());
            })),
            ..Fake::default()
        };
        let code = session::logout(
            &store,
            &name(),
            &config(),
            || Ok(fake),
            &Time,
            &mut Random(0),
            &mut vec![],
        );
        assert_eq!(code, ExitCode::from(if fail { 4 } else { 0 }));
        assert!(store.read("test").unwrap().is_none());
        assert_eq!(
            session::logout::<Fake, _, _>(
                &store,
                &name(),
                &config(),
                || panic!("no network"),
                &Time,
                &mut Random(0),
                &mut vec![]
            ),
            ExitCode::from(3)
        );
    }
}
#[test]
fn logout_discards_corruption_and_incompatible_binding_without_transport() {
    let fixture = StoreFixture::new();
    let store = fixture.open();
    let mut cfg = config();
    cfg.trust_anchors = b"other".to_vec();
    for bytes in [
        Zeroizing::new(b"broken".to_vec()),
        record(8, 300, &cfg).encode(),
    ] {
        store.lock("test").unwrap().replace(&bytes).unwrap();
        assert_eq!(
            session::logout::<Fake, _, _>(
                &store,
                &name(),
                &config(),
                || panic!("no transport"),
                &Time,
                &mut Random(0),
                &mut vec![]
            ),
            ExitCode::from(4)
        );
        assert!(store.read("test").unwrap().is_none());
    }
}
#[test]
fn concurrent_readers_always_decode_complete_replacements() {
    let fixture = StoreFixture::new();
    let store = fixture.open();
    store
        .lock("test")
        .unwrap()
        .replace(&record(8, 300, &config()).encode())
        .unwrap();
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                for _ in 0..30 {
                    let bytes = store.read("test").unwrap().unwrap();
                    assert!(
                        mitomein::stored_session::SessionRecord::decode(bytes.as_bytes()).is_ok()
                    );
                }
            });
        }
        scope.spawn(|| {
            for i in 0..30 {
                store
                    .lock("test")
                    .unwrap()
                    .replace(&record(i, 300, &config()).encode())
                    .unwrap();
            }
        });
    });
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
fn login_failure_messages_are_fixed_for_named_and_one_shot_commands() {
    use session::LoginFailure::{self, *};
    for (failure, message) in [
        (
            Broker(Error::SessionRejected),
            "Login was denied, locked, or expired.",
        ),
        (
            Broker(Error::WaitLimit),
            "Login was not approved within the wait limit.",
        ),
        (Broker(Error::NotSent), "Broker could not be reached."),
        (Broker(Error::Lost), "Broker could not be reached."),
        (Broker(Error::Unavailable), "Broker could not be reached."),
        (Broker(Error::InvalidResponse), "Login failed."),
        (KeyGeneration, "Login failed."),
        (Output, "Login failed."),
    ] {
        assert_eq!(failure.message(), message);
    }
    for case in 0..4 {
        let make_fake = || match case {
            0 => Fake {
                rejected: true,
                ..Fake::default()
            },
            1 => Fake {
                pending: true,
                ..Fake::default()
            },
            2 => Fake {
                start_error: Some(TransportError::NotSent),
                ..Fake::default()
            },
            _ => Fake {
                conflicts: 2,
                ..Fake::default()
            },
        };
        let failure = match case {
            0 => LoginFailure::Broker(Error::SessionRejected),
            1 => LoginFailure::Broker(Error::WaitLimit),
            2 => LoginFailure::Broker(Error::NotSent),
            _ => LoginFailure::Broker(Error::Conflict),
        };
        let expected = format!("{}\n", failure.message());
        let mut fake = make_fake();
        let (code, output) = run(&mut fake, "/not/a/program", vec![]);
        assert_eq!(code, ExitCode::from(3));
        assert!(output.ends_with(&expected));
        assert!(!output.contains("Broker("));
        let fixture = StoreFixture::new();
        let store = fixture.open();
        let mut output = vec![];
        let mut fake = make_fake();
        let code = session::login(
            &store,
            &name(),
            None,
            &mut fake,
            &Time,
            &mut Random(0),
            &mut NoSleep::default(),
            &config(),
            &mut output,
        );
        assert_eq!(code, ExitCode::from(3));
        let output = String::from_utf8(output).unwrap();
        assert!(output.ends_with(&expected));
        assert!(!output.contains("Broker("));
        assert!(store.read("test").unwrap().is_none());
        assert_eq!(logout_count(&fake), 0);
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
        &mut session::NotRequested,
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
        &mut session::NotRequested,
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
