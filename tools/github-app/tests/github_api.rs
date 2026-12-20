use mitomein::{
    broker::{
        BrokerOrigin,
        transport::{HttpRequest, HttpResponse, Method, Sleep, Transport, TransportError},
    },
    github_api::{ApiError, AppKey, GithubApi},
};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    io::Write,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;

struct Seen {
    method: Method,
    url: String,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
}
#[derive(Default)]
struct Trace {
    requests: Vec<Seen>,
    delays: Vec<u64>,
}
struct Fake {
    replies: VecDeque<Result<HttpResponse, TransportError>>,
    trace: Arc<Mutex<Trace>>,
}
impl Transport for Fake {
    fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        self.trace.lock().unwrap().requests.push(Seen {
            method: request.method,
            url: request.url.clone(),
            headers: request.headers.clone(),
            body: request.body.clone(),
        });
        self.replies.pop_front().expect("unexpected request")
    }
}
struct Pause(Arc<Mutex<Trace>>);
impl Sleep for Pause {
    fn sleep(&mut self, seconds: u64) {
        self.0.lock().unwrap().delays.push(seconds);
    }
}
fn client(
    replies: Vec<Result<HttpResponse, TransportError>>,
) -> (GithubApi<Fake, Pause>, Arc<Mutex<Trace>>) {
    let trace = Arc::new(Mutex::new(Trace::default()));
    (
        GithubApi::new(
            BrokerOrigin::parse("https://api.github.test").unwrap(),
            Fake {
                replies: replies.into(),
                trace: trace.clone(),
            },
            Pause(trace.clone()),
        ),
        trace,
    )
}
fn response(status: u16, value: Value) -> Result<HttpResponse, TransportError> {
    Ok(HttpResponse {
        status,
        content_type: Some("application/json".into()),
        retry_after_seconds: None,
        body: Zeroizing::new(serde_json::to_vec(&value).unwrap()),
    })
}
fn app() -> Value {
    json!({"id":1,"slug":"test-app","client_id":"Iv1.test","owner":{"id":2,"login":"Example"}})
}
fn created() -> Value {
    let mut value = app();
    value.as_object_mut().unwrap().extend(json!({"name":"Test App","node_id":"MD.test","html_url":"https://github.com/apps/test-app","permissions":{"contents":"read"},"events":[],"created_at":"2026-12-20T00:00:00Z","client_secret":"synthetic-client-secret","webhook_secret":"synthetic-webhook-secret","pem":"-----BEGIN RSA PRIVATE KEY-----\nsynthetic\n-----END RSA PRIVATE KEY-----\n"}).as_object().unwrap().clone());
    value
}
fn installation(id: u64) -> Value {
    json!({"id":id,"account":{"id":2,"login":"Example"},"repository_selection":"selected","permissions":{"contents":"read"},"events":[],"suspended_at":null,"created_at":"2026-12-20T00:00:00Z","updated_at":"2026-12-20T00:00:00Z"})
}

#[test]
fn conversion_exact_wire_contract_and_201() {
    let (mut api, trace) = client(vec![response(201, created())]);
    let result = api.convert_manifest("test_Code-123").unwrap();
    assert_eq!(result.app.id, 1);
    assert_eq!(result.app.owner_login, "Example");
    assert_eq!(result.client_secret.as_str(), "synthetic-client-secret");
    assert_eq!(
        result.webhook_secret.as_deref().map(|s| s.as_str()),
        Some("synthetic-webhook-secret")
    );
    let trace = trace.lock().unwrap();
    let request = &trace.requests[0];
    assert_eq!(request.method, Method::Post);
    assert_eq!(
        request.url,
        "https://api.github.test/app-manifests/test_Code-123/conversions"
    );
    assert_eq!(
        request.headers,
        vec![
            ("Accept".into(), "application/vnd.github+json".into()),
            ("X-GitHub-Api-Version".into(), "2022-11-28".into())
        ]
    );
    assert_eq!(request.body, Some(vec![]));
    assert!(trace.delays.is_empty());
}
#[test]
fn validates_code_before_network_and_response_fields() {
    for code in ["", "a/b", "a?b", "a\r\nb", &"a".repeat(129)] {
        let (mut api, trace) = client(vec![]);
        assert_eq!(api.convert_manifest(code).err(), Some(ApiError::Invalid));
        assert!(trace.lock().unwrap().requests.is_empty());
    }
    for field in [
        "id",
        "slug",
        "name",
        "node_id",
        "client_id",
        "client_secret",
        "webhook_secret",
        "pem",
        "html_url",
        "permissions",
        "events",
        "created_at",
        "owner",
    ] {
        let mut value = created();
        value.as_object_mut().unwrap().remove(field);
        let (mut api, _) = client(vec![response(201, value)]);
        assert_eq!(
            api.convert_manifest("code").err(),
            Some(ApiError::InvalidResponse),
            "missing {field}"
        );
    }
    for (field, bad) in [
        ("id", json!(0)),
        ("id", json!(9_007_199_254_740_992_u64)),
        ("slug", json!("Bad/slug")),
        ("client_id", json!("")),
        ("client_secret", json!("")),
        ("pem", json!("-----BEGIN PRIVATE KEY-----\n")),
        ("events", json!([3])),
        ("owner", json!({"login":"Example"})),
    ] {
        let mut value = created();
        value[field] = bad;
        let (mut api, _) = client(vec![response(201, value)]);
        assert_eq!(
            api.convert_manifest("code").err(),
            Some(ApiError::InvalidResponse),
            "bad {field}"
        );
    }
    let (mut api, _) = client(vec![Ok(HttpResponse {
        status: 201,
        content_type: None,
        retry_after_seconds: None,
        body: Zeroizing::new(vec![b' '; 65_537]),
    })]);
    assert_eq!(
        api.convert_manifest("code").err(),
        Some(ApiError::InvalidResponse)
    );
    let mut value = created();
    value["webhook_secret"] = Value::Null;
    let (mut api, _) = client(vec![response(201, value)]);
    assert!(
        api.convert_manifest("code")
            .unwrap()
            .webhook_secret
            .is_none()
    );
}
#[test]
fn conversion_retries_are_bounded_and_classify_ambiguous_issuance() {
    for kind in 0..5 {
        let replies = (0..5)
            .map(|_| match kind {
                0 => Err(TransportError::NotSent),
                1 => Err(TransportError::Lost),
                2 => response(503, json!({"message":"must not leak"})),
                _ => {
                    let mut r = response(if kind == 3 { 429 } else { 403 }, json!({})).unwrap();
                    r.retry_after_seconds = Some(5);
                    Ok(r)
                }
            })
            .collect();
        let (mut api, trace) = client(replies);
        assert_eq!(
            api.convert_manifest("code").err(),
            Some(match kind {
                0 => ApiError::NotSent,
                1 => ApiError::Lost,
                _ => ApiError::Unavailable,
            })
        );
        let trace = trace.lock().unwrap();
        assert_eq!(trace.requests.len(), 5);
        assert_eq!(trace.delays, vec![1, 2, 4, 8]);
    }
    for status in [404, 422] {
        let (mut api, _) = client(vec![response(status, json!({"secret":"remote error"}))]);
        assert_eq!(
            api.convert_manifest("code").err(),
            Some(ApiError::CodeRejected)
        );
        let (mut api, trace) = client(vec![Err(TransportError::Lost), response(status, json!({}))]);
        assert_eq!(
            api.convert_manifest("code").err(),
            Some(ApiError::MaybeIssued)
        );
        assert_eq!(trace.lock().unwrap().delays, vec![1]);
    }
    for status in [403, 429, 302, 400] {
        let (mut api, trace) = client(vec![response(status, json!({}))]);
        assert_eq!(
            api.convert_manifest("code").err(),
            Some(ApiError::Unavailable)
        );
        assert!(trace.lock().unwrap().delays.is_empty());
    }
}
#[test]
fn authenticated_app_queries_and_transport_retry_limit() {
    let (mut api, trace) = client(vec![
        Err(TransportError::NotSent),
        Err(TransportError::Lost),
        response(200, app()),
    ]);
    assert_eq!(
        api.get_app("jwt.payload.signature").unwrap().client_id,
        "Iv1.test"
    );
    let trace = trace.lock().unwrap();
    assert_eq!(trace.requests.len(), 3);
    assert_eq!(trace.delays, vec![1, 2]);
    for request in &trace.requests {
        assert_eq!(request.method, Method::Get);
        assert_eq!(request.url, "https://api.github.test/app");
        assert_eq!(request.body, None);
        assert!(request.headers.contains(&(
            "Authorization".into(),
            "Bearer jwt.payload.signature".into()
        )));
    }
    let (mut api, _) = client(vec![response(401, json!({"message":"secret"}))]);
    assert_eq!(api.get_app("jwt").err(), Some(ApiError::Unauthorized));
    let (mut api, trace) = client(vec![]);
    assert_eq!(api.get_app("jwt\r\nheader").err(), Some(ApiError::Invalid));
    assert!(trace.lock().unwrap().requests.is_empty());
}
#[test]
fn successful_status_codes_and_json_shape_are_strict() {
    for status in [200, 202, 204] {
        let (mut api, _) = client(vec![response(status, created())]);
        assert_eq!(
            api.convert_manifest("code").err(),
            Some(ApiError::InvalidResponse)
        );
    }
    let (mut api, _) = client(vec![response(201, app())]);
    assert_eq!(api.get_app("jwt").err(), Some(ApiError::InvalidResponse));
    let (mut api, _) = client(vec![response(201, json!([]))]);
    assert_eq!(
        api.list_installations("jwt").err(),
        Some(ApiError::InvalidResponse)
    );
    let (mut api, _) = client(vec![Ok(HttpResponse {
        status: 201,
        content_type: None,
        retry_after_seconds: None,
        body: Zeroizing::new(b"not JSON".to_vec()),
    })]);
    assert_eq!(
        api.convert_manifest("code").err(),
        Some(ApiError::InvalidResponse)
    );
    let (mut api, trace) = client(vec![Err(TransportError::Lost), response(201, created())]);
    assert!(api.convert_manifest("code").is_ok());
    assert_eq!(trace.lock().unwrap().delays, vec![1]);
}

#[test]
fn installations_paginate_and_match_organization_case_insensitively() {
    let first: Vec<_> = (1..=100).map(installation).collect();
    let (mut api, trace) = client(vec![
        response(200, json!(first)),
        response(200, json!([installation(101)])),
    ]);
    let list = api.list_installations("jwt").unwrap();
    assert_eq!(list.len(), 101);
    assert!(list[100].matches_org("eXAMPLE"));
    assert!(!list[100].matches_org("Other"));
    let trace = trace.lock().unwrap();
    assert_eq!(
        trace.requests[0].url,
        "https://api.github.test/app/installations?per_page=100&page=1"
    );
    assert_eq!(
        trace.requests[1].url,
        "https://api.github.test/app/installations?per_page=100&page=2"
    );
}
#[test]
fn installations_stop_at_ten_pages_and_reject_malformed_data() {
    let page: Vec<_> = (1..=100).map(installation).collect();
    let (mut api, trace) = client((0..10).map(|_| response(200, json!(page))).collect());
    assert_eq!(
        api.list_installations("jwt").err(),
        Some(ApiError::Unavailable)
    );
    assert_eq!(trace.lock().unwrap().requests.len(), 10);
    for value in [
        json!({}),
        json!([{}]),
        json!([installation(0)]),
        json!(vec![installation(1); 101]),
    ] {
        let (mut api, _) = client(vec![response(200, value)]);
        assert_eq!(
            api.list_installations("jwt").err(),
            Some(ApiError::InvalidResponse)
        );
    }
}
fn openssl(args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut child = Command::new("openssl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("openssl is required, never skip key interoperability tests");
    child.stdin.take().unwrap().write_all(input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "openssl failed");
    output.stdout
}
fn unbase64(input: &str) -> Vec<u8> {
    let mut standard = input.replace('-', "+").replace('_', "/");
    while !standard.len().is_multiple_of(4) {
        standard.push('=');
    }
    openssl(&["base64", "-d", "-A"], standard.as_bytes())
}
#[test]
fn rsa_key_conversion_and_jwt_interoperate_with_openssl() {
    let pem = Zeroizing::new(openssl(&["genrsa", "-traditional", "2048"], b""));
    let expected = Zeroizing::new(openssl(&["pkcs8", "-topk8", "-nocrypt"], &pem));
    let key = AppKey::from_pem(&pem).unwrap();
    assert_eq!(key.pkcs8_pem().as_bytes(), expected.as_slice());
    let pkcs8_key = AppKey::from_pem(&expected).unwrap();
    assert_eq!(pkcs8_key.pkcs8_pem().as_bytes(), expected.as_slice());
    let jwt = key.jwt("Iv1.test", 1_800_000_000).unwrap();
    let parts: Vec<_> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3);
    assert_eq!(
        serde_json::from_slice::<Value>(&unbase64(parts[0])).unwrap(),
        json!({"alg":"RS256","typ":"JWT"})
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&unbase64(parts[1])).unwrap(),
        json!({"iat":1_799_999_940_u64,"exp":1_800_000_540_u64,"iss":"Iv1.test"})
    );
    let public = openssl(&["rsa", "-RSAPublicKey_out", "-outform", "DER"], &pem);
    let verifier = ring::signature::UnparsedPublicKey::new(
        &ring::signature::RSA_PKCS1_2048_8192_SHA256,
        public,
    );
    verifier
        .verify(
            format!("{}.{}", parts[0], parts[1]).as_bytes(),
            &unbase64(parts[2]),
        )
        .unwrap();
    assert!(key.jwt("", 1_800_000_000).is_err());
    assert!(key.jwt("client", 59).is_err());
    assert!(key.jwt("client", u64::MAX).is_err());
    let small = Zeroizing::new(openssl(&["genrsa", "-traditional", "1024"], b""));
    assert_eq!(
        AppKey::from_pem(&small).err().map(|e| e.to_string()),
        Some(ApiError::Invalid.to_string())
    );
    assert!(AppKey::from_pem(b"invalid private key").is_err());
}
