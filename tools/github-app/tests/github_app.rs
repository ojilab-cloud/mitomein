use mitomein::broker::{
    BrokerOrigin,
    transport::{HttpRequest, HttpResponse, Sleep, Transport, TransportError},
};
use mitomein_github_app::{
    github_api::GithubApi,
    github_app::{Loopback, Manifest, OrgLogin, create::CreateSession, status::StatusCredentials},
};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    io::{Read, Write},
    net::TcpStream,
    process::Command,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};
use zeroize::Zeroizing;

fn pem() -> &'static str {
    static PEM: OnceLock<String> = OnceLock::new();
    PEM.get_or_init(|| {
        let output = Command::new("openssl")
            .args(["genrsa", "-traditional", "2048"])
            .output()
            .expect("openssl required");
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap()
    })
}
struct Fake {
    replies: VecDeque<(u16, Value)>,
    seen: Arc<Mutex<Vec<String>>>,
}
impl Transport for Fake {
    fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        self.seen.lock().unwrap().push(request.url.clone());
        let (status, value) = self.replies.pop_front().expect("unexpected request");
        Ok(HttpResponse {
            status,
            content_type: Some("application/json".into()),
            retry_after_seconds: None,
            body: Zeroizing::new(serde_json::to_vec(&value).unwrap()),
        })
    }
}
struct Pause;
impl Sleep for Pause {
    fn sleep(&mut self, _: u64) {
        panic!("unexpected retry");
    }
}
fn api(replies: Vec<(u16, Value)>) -> (GithubApi<Fake, Pause>, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    (
        GithubApi::new(
            BrokerOrigin::parse("https://api.test").unwrap(),
            Fake {
                replies: replies.into(),
                seen: seen.clone(),
            },
            Pause,
        ),
        seen,
    )
}
fn app() -> Value {
    json!({"id":1,"slug":"test-app","client_id":"Iv1.test","owner":{"id":2,"login":"Example"}})
}
fn created() -> Value {
    let mut value = app();
    value.as_object_mut().unwrap().extend(json!({"name":"Test","node_id":"MD.test","html_url":"https://github.com/apps/test-app","permissions":{"metadata":"read","contents":"read"},"events":[],"created_at":"2026-12-20T00:00:00Z","client_secret":"synthetic-client-secret","webhook_secret":"synthetic-webhook-secret","pem":pem()}).as_object().unwrap().clone());
    value
}
#[derive(Default)]
struct Output {
    bytes: Vec<u8>,
    writes: usize,
    flushes: usize,
    fail_write: bool,
    fail_flush: bool,
}
impl Write for Output {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.writes += 1;
        if self.fail_write {
            return Err(std::io::ErrorKind::BrokenPipe.into());
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.flushes += 1;
        if self.fail_flush {
            Err(std::io::ErrorKind::BrokenPipe.into())
        } else {
            Ok(())
        }
    }
}
fn request(port: u16, path: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}
fn create(response: Value, output: &mut Output) -> (u8, String, String) {
    let listener = Loopback::bind(0).unwrap();
    let port = listener.local_port();
    let path = listener
        .start_url()
        .strip_prefix(&format!("http://127.0.0.1:{port}"))
        .unwrap()
        .to_owned();
    let browser = std::thread::spawn(move || {
        let page = request(port, &path);
        let state = page
            .split_once("?state=")
            .unwrap()
            .1
            .split_once('"')
            .unwrap()
            .0
            .to_owned();
        assert!(
            request(
                port,
                &format!("{path}/callback?code=synthetic_code&state={state}")
            )
            .starts_with("HTTP/1.1 200")
        );
        state
    });
    let org = OrgLogin::parse("example").unwrap();
    let manifest = Manifest::parse(br#"{"name":"Test","url":"https://example.test","default_permissions":{"contents":"read"}}"#).unwrap();
    let (mut api, seen) = api(vec![(201, response)]);
    let mut stderr = Vec::new();
    let exit = CreateSession {
        org: &org,
        manifest: &manifest,
        wait_seconds: 5,
        now: 1000,
        output_available: true,
        paste: None,
    }
    .run(&mut api, || Ok(listener), output, &mut stderr);
    let state = browser.join().unwrap();
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
    let stderr = String::from_utf8(stderr).unwrap();
    for secret in [
        "synthetic-client-secret",
        "synthetic-webhook-secret",
        "synthetic_code",
        &state,
        pem(),
    ] {
        assert!(!stderr.contains(secret));
    }
    assert!(!stderr.contains("BEGIN RSA PRIVATE KEY"));
    (exit, stderr, state)
}
#[test]
fn creates_single_json_and_status_accepts_its_output_or_pem() {
    let mut output = Output::default();
    let (exit, stderr, _) = create(created(), &mut output);
    assert_eq!(exit, 0);
    assert_eq!((output.writes, output.flushes), (1, 1));
    assert_eq!(output.bytes.iter().filter(|b| **b == b'\n').count(), 1);
    let value: Value = serde_json::from_slice(&output.bytes).unwrap();
    assert_eq!(value["version"], 1);
    assert_eq!(value["organization"], "example");
    assert_eq!(
        value["installUrl"],
        "https://github.com/apps/test-app/installations/new"
    );
    for key in [
        "id",
        "slug",
        "name",
        "nodeId",
        "clientId",
        "htmlUrl",
        "ownerId",
        "ownerLogin",
        "permissions",
        "events",
        "createdAt",
    ] {
        assert!(value["app"].get(key).is_some(), "{key}");
    }
    for key in [
        "clientSecret",
        "webhookSecret",
        "privateKeyPem",
        "privateKeyPkcs8Pem",
    ] {
        assert!(value["credentials"].get(key).is_some(), "{key}");
    }
    assert!(stderr.contains("Permissions differ: [\"metadata\"]"));
    assert!(stderr.ends_with("Install: https://github.com/apps/test-app/installations/new\n"));
    for (input, id) in [
        (output.bytes.as_slice(), None),
        (pem().as_bytes(), Some("Iv1.test")),
        (
            value["credentials"]["privateKeyPkcs8Pem"]
                .as_str()
                .unwrap()
                .as_bytes(),
            Some("Iv1.test"),
        ),
    ] {
        let credentials = StatusCredentials::read(&mut &*input, false, id).unwrap();
        let installation = json!({"id":3,"account":{"id":2,"login":"EXAMPLE"},"repository_selection":"selected","permissions":{"contents":"read"},"events":[],"suspended_at":null,"created_at":"now","updated_at":"now"});
        let (mut api, seen) = api(vec![(200, app()), (200, json!([installation]))]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            credentials.run(
                &OrgLogin::parse("example").unwrap(),
                1000,
                &mut api,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(err.is_empty());
        let status: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(status["installation"]["accountLogin"], "EXAMPLE");
        assert_eq!(seen.lock().unwrap().len(), 2);
    }
    assert!(StatusCredentials::read(&mut output.bytes.as_slice(), false, Some("other")).is_err());
    assert!(StatusCredentials::read(&mut output.bytes.as_slice(), true, None).is_err());
}
#[test]
fn terminal_output_neither_binds_nor_sends() {
    let (mut api, seen) = api(vec![]);
    let org = OrgLogin::parse("example").unwrap();
    let manifest = Manifest::parse(br#"{"name":"test","url":"https://test"}"#).unwrap();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    assert_eq!(
        CreateSession {
            org: &org,
            manifest: &manifest,
            wait_seconds: 5,
            now: 1000,
            output_available: false,
            paste: None
        }
        .run(
            &mut api,
            || panic!("must not bind"),
            &mut stdout,
            &mut stderr
        ),
        2
    );
    assert!(seen.lock().unwrap().is_empty());
    assert!(stdout.is_empty());
}
#[test]
fn owner_and_key_failures_withhold_all_credentials() {
    for invalid_key in [false, true] {
        let mut value = created();
        if invalid_key {
            value["pem"] =
                json!("-----BEGIN RSA PRIVATE KEY-----\ninvalid\n-----END RSA PRIVATE KEY-----\n");
        } else {
            value["owner"]["login"] = json!("Other");
        }
        let mut stdout = Output::default();
        let (exit, stderr, _) = create(value, &mut stdout);
        assert_eq!(exit, 3);
        assert!(stdout.bytes.is_empty());
        assert_eq!(stdout.writes, 0);
        assert!(stderr.ends_with("Recover: https://github.com/apps/test-app\n"));
    }
}
#[test]
fn output_write_and_flush_failure_report_only_recovery_url() {
    for flush in [false, true] {
        let mut output = Output {
            fail_write: !flush,
            fail_flush: flush,
            ..Output::default()
        };
        let (exit, stderr, _) = create(created(), &mut output);
        assert_eq!(exit, 5);
        assert!(stderr.ends_with("Recover: https://github.com/apps/test-app\n"));
        assert!(!stderr.contains("Install:"));
        assert_eq!(output.writes, 1);
    }
}
#[test]
fn status_input_rejects_invalid_missing_mismatched_and_oversized_credentials() {
    for bytes in [
        b"invalid".to_vec(),
        vec![b' '; 65537],
        br#"{"app":{"clientId":"test"},"credentials":{}}"#.to_vec(),
    ] {
        assert!(StatusCredentials::read(&mut bytes.as_slice(), false, Some("test")).is_err());
    }
    assert!(StatusCredentials::read(&mut pem().as_bytes(), false, None).is_err());
    struct NeverRead;
    impl Read for NeverRead {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            panic!("terminal must not be read");
        }
    }
    assert!(StatusCredentials::read(&mut NeverRead, true, Some("test")).is_err());
}
#[test]
fn status_absent_installation_is_success_and_auth_failure_is_redacted() {
    for unauthorized in [false, true] {
        let credentials =
            StatusCredentials::read(&mut pem().as_bytes(), false, Some("Iv1.test")).unwrap();
        let replies = if unauthorized {
            vec![(401, json!({"message":"synthetic-client-secret"}))]
        } else {
            vec![(200, app()), (200, json!([]))]
        };
        let (mut api, _) = api(replies);
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            credentials.run(
                &OrgLogin::parse("example").unwrap(),
                1000,
                &mut api,
                &mut out,
                &mut err
            ),
            if unauthorized { 3 } else { 0 }
        );
        if unauthorized {
            assert!(out.is_empty());
            assert_eq!(
                String::from_utf8(err).unwrap(),
                "GitHub operation failed: Unauthorized\n"
            );
        } else {
            assert!(serde_json::from_slice::<Value>(&out).unwrap()["installation"].is_null());
        }
    }
}
