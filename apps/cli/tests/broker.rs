use mitomein::{
    broker::{transport::*, *},
    exec::Revocation,
};
use mitomein_httpsig::{Request, SessionKey, content_digest, verify};
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    collections::{HashSet, VecDeque},
    rc::Rc,
};
use zeroize::Zeroizing;
const ORIGIN: &str = "https://broker.test";
const ID: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
fn id() -> Id {
    Id::parse(ID).unwrap()
}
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
    paths: Vec<String>,
    bodies: Vec<Option<Vec<u8>>>,
    nonces: HashSet<String>,
    times: Vec<u64>,
}
struct Fake {
    replies: VecDeque<Result<HttpResponse, TransportError>>,
    observed: Rc<RefCell<Observed>>,
    public: Vec<u8>,
}
fn header<'a>(request: &'a HttpRequest, name: &str) -> &'a str {
    &request.headers.iter().find(|(n, _)| n == name).unwrap().1
}
fn decode(value: &str) -> Vec<u8> {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bits = 0u32;
    let mut count = 0;
    let mut out = Vec::new();
    for b in value.bytes().take_while(|b| *b != b'=') {
        bits = (bits << 6) | alphabet.iter().position(|v| *v == b).unwrap() as u32;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    out
}
impl Transport for Fake {
    fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        let input = header(request, "Signature-Input");
        let nonce = input
            .split("nonce=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        let params = input.strip_prefix("sig1=").unwrap();
        let created = params
            .split("created=")
            .nth(1)
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        assert!(params.contains(&format!("created={created};expires={};", created + 37)));
        let key_id = params
            .split("keyid=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        let prepared = Request {
            method: request.method.as_str(),
            target_uri: &request.url,
            body: request.body.as_deref(),
            created,
            expires: created + 37,
            nonce,
        }
        .prepare(key_id)
        .unwrap();
        assert_eq!(params, prepared.parameters);
        let signature = header(request, "Signature")
            .strip_prefix("sig1=:")
            .unwrap()
            .strip_suffix(':')
            .unwrap();
        let public = if request.url.ends_with("/v1/cli-logins") {
            let body: Value = serde_json::from_slice(request.body.as_ref().unwrap()).unwrap();
            let jwk = &body["publicKey"];
            assert_eq!(jwk.as_object().unwrap().len(), 3);
            assert_eq!(jwk["kty"], "AKP");
            assert_eq!(jwk["alg"], "ML-DSA-65");
            let public = decode(
                &jwk["pub"]
                    .as_str()
                    .unwrap()
                    .replace('-', "+")
                    .replace('_', "/"),
            );
            assert_eq!(public, self.public);
            public
        } else {
            self.public.clone()
        };
        assert!(verify(
            &public,
            prepared.signature_base.as_bytes(),
            &decode(signature)
        ));
        if request.method == Method::Post {
            assert_eq!(
                header(request, "Content-Digest"),
                content_digest(request.body.as_ref().unwrap())
            );
        }
        let mut observed = self.observed.borrow_mut();
        assert!(observed.nonces.insert(nonce.to_owned()));
        observed.times.push(created);
        observed.paths.push(request.url.clone());
        observed.bodies.push(request.body.clone());
        self.replies
            .pop_front()
            .expect("no unexpected third attempt")
    }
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
        body: Zeroizing::new(b"synthetic-private-response".to_vec()),
    })
}
fn client(
    key: &SessionKey,
    replies: Vec<Result<HttpResponse, TransportError>>,
) -> (BrokerClient<'_, Fake, Time, Random>, Rc<RefCell<Observed>>) {
    let observed = Rc::new(RefCell::new(Observed::default()));
    let fake = Fake {
        replies: replies.into(),
        observed: observed.clone(),
        public: key.public_key().to_vec(),
    };
    (
        BrokerClient::new(
            key,
            fake,
            Time,
            Random(0),
            BrokerConfig {
                origin: BrokerOrigin::parse(ORIGIN).unwrap(),
                signature_lifetime_seconds: 37,
            },
        )
        .unwrap(),
        observed,
    )
}
fn submission() -> Value {
    json!({"idempotencyKey":"retry-key","intent":"test","environment":"offline","github":{"installationId":1,"organizationId":2,"repositoryIds":[3],"permissions":{"contents":"read"}},"grantDurationSeconds":60})
}
fn request() -> Value {
    json!({"requestId":ID,"contentHash":ID,"decision":"permit","reason":"policy","grantId":ID,"approvalPath":null,"state":"pending"})
}
fn issuance() -> Value {
    json!({"issuanceId":ID,"acquisitionId":"acquisition","state":"delivered","claimedAt":100,"providerResultAt":101,"expiresAt":200,"possiblyValidUntil":200,"withheldReason":null,"revocation":{"state":"confirmed","actor":"recipient","updatedAt":102}})
}
fn grant() -> Value {
    json!({"grantId":ID,"validUntil":200,"claimCount":1,"maxIssuances":1,"issuances":[issuance()]})
}
fn delivered() -> Value {
    json!({"issuanceId":ID,"token":"synthetic-token-private","expiresAt":200,"revocation":{"target":"github-installation-access-token"}})
}
#[test]
fn all_operations_send_exact_signed_urls() {
    let key = SessionKey::from_seed([7; 32]);
    let session = json!({"workloadSessionId":"ws","humanSessionId":"cli","humanId":"human","keyThumbprint":key.key_id(),"expiresAt":1100});
    let (mut c, o) = client(
        &key,
        vec![
            response(200, session),
            response(201, request()),
            response(200, request()),
            response(200, request()),
            response(200, grant()),
            response(201, delivered()),
            response(200, issuance()),
            response(200, json!({"humanSessionId":"cli"})),
        ],
    );
    let current = c.session().unwrap();
    assert_eq!(current.workload_session_id, "ws");
    assert_eq!(current.expires_at, 1100);
    c.create_request(&Submission::parse(submission()).unwrap())
        .unwrap();
    c.get_request(&id()).unwrap();
    c.cancel_request(&id()).unwrap();
    c.grant_status(&id()).unwrap();
    let a = c
        .acquire(&id(), &AcquisitionId::parse("acquisition").unwrap())
        .unwrap();
    assert!(!format!("{a:?}").contains("synthetic-token-private"));
    c.report_revocation(&id(), Revocation::Confirmed).unwrap();
    assert_eq!(c.logout().unwrap().human_session_id, "cli");
    assert_eq!(
        o.borrow().paths,
        vec![
            format!("{ORIGIN}/v1/session"),
            format!("{ORIGIN}/v1/requests"),
            format!("{ORIGIN}/v1/requests/{ID}"),
            format!("{ORIGIN}/v1/requests/{ID}/cancel"),
            format!("{ORIGIN}/v1/grants/{ID}"),
            format!("{ORIGIN}/v1/grants/{ID}/credentials"),
            format!("{ORIGIN}/v1/issuances/{ID}/revocation"),
            format!("{ORIGIN}/v1/session/logout")
        ]
    );
    assert_eq!(o.borrow().bodies[3], Some(b"{}".to_vec()));
    assert_eq!(o.borrow().bodies[7], Some(b"{}".to_vec()));
}
#[test]
fn logout_rejects_invalid_responses_and_revoked_session() {
    let key = SessionKey::from_seed([7; 32]);
    for value in [
        json!({}),
        json!({"humanSessionId":1}),
        json!({"humanSessionId":"cli","extra":true}),
    ] {
        let (mut c, _) = client(&key, vec![response(200, value)]);
        assert_eq!(c.logout().unwrap_err(), Error::InvalidResponse);
    }
    let (mut c, o) = client(&key, vec![problem(401)]);
    assert_eq!(c.logout().unwrap_err(), Error::SessionRejected);
    assert_eq!(o.borrow().paths.len(), 1);
}
#[test]
fn input_validation() {
    for origin in [
        "http://broker.test",
        "https://broker.test/path",
        "https://broker.test/",
        "https://u:p@broker.test",
        "https://broker.test?q=x",
        "https://broker.test#x",
        "https://BROKER.test",
        "https://broker.test:443",
    ] {
        assert_eq!(BrokerOrigin::parse(origin).unwrap_err(), Error::Invalid);
    }
    for invalid in [
        "A".repeat(42),
        "A".repeat(44),
        format!("/{}", "A".repeat(42)),
    ] {
        assert_eq!(Id::parse(&invalid).unwrap_err(), Error::Invalid);
    }
    for (pointer, value) in [
        ("/idempotencyKey", json!("")),
        ("/idempotencyKey", json!("x".repeat(257))),
        ("/idempotencyKey", json!("a\0b")),
        ("/intent", json!("")),
        ("/intent", json!("😀".repeat(1001))),
        ("/environment", json!("")),
        ("/environment", json!("x".repeat(2001))),
        ("/grantDurationSeconds", json!(0)),
        ("/grantDurationSeconds", json!(1.5)),
        ("/grantDurationSeconds", json!(9007199254740992u64)),
        ("/github/installationId", json!(-1)),
        ("/github/organizationId", json!(0)),
        ("/github/repositoryIds", json!([])),
        ("/github/repositoryIds", json!([1, 1])),
        ("/github/repositoryIds", json!([0])),
        ("/github/repositoryIds", json!([1.1])),
        ("/github/permissions", json!({})),
        ("/github/permissions", json!({"contents":"admin"})),
        ("/github/permissions", json!({"":"read"})),
    ] {
        let mut v = submission();
        *v.pointer_mut(pointer).unwrap() = value;
        assert!(
            matches!(Submission::parse(v), Err(Error::Invalid)),
            "{pointer}"
        );
    }
    let mut v = submission();
    v["extra"] = json!(true);
    assert!(Submission::parse(v).is_err());
    let mut v = submission();
    v["github"]["permissions"] = json!({"x".repeat(101):"read"});
    assert!(Submission::parse(v).is_err());
}
#[test]
fn retries_preserve_logical_request_and_stop_after_two() {
    let key = SessionKey::from_seed([7; 32]);
    for first in [
        Err(TransportError::Lost),
        Err(TransportError::NotSent),
        problem(503),
    ] {
        let (mut c, o) = client(&key, vec![first, response(201, request())]);
        c.create_request(&Submission::parse(submission()).unwrap())
            .unwrap();
        assert_eq!(o.borrow().bodies[0], o.borrow().bodies[1]);
        assert_eq!(o.borrow().nonces.len(), 2);
    }
    let (mut c, o) = client(
        &key,
        vec![Err(TransportError::Lost), response(409, issuance())],
    );
    assert!(matches!(
        c.acquire(&id(), &AcquisitionId::parse("acquisition").unwrap()),
        Ok(Acquisition::Issuance(_))
    ));
    assert_eq!(o.borrow().bodies[0], o.borrow().bodies[1]);
    let (mut c, o) = client(
        &key,
        vec![Err(TransportError::Lost), Err(TransportError::Lost)],
    );
    assert_eq!(
        c.acquire(&id(), &AcquisitionId::parse("acquisition").unwrap())
            .unwrap_err(),
        Error::Lost
    );
    assert_eq!(o.borrow().paths.len(), 2);
}
#[test]
fn errors_are_categories_and_never_echo_secrets() {
    let key = SessionKey::from_seed([7; 32]);
    for (status, error) in [
        (400, Error::Invalid),
        (401, Error::SessionRejected),
        (404, Error::NotFound),
        (409, Error::Conflict),
        (503, Error::Unavailable),
        (302, Error::Redirect),
    ] {
        let (mut c, _) = client(&key, vec![problem(status), problem(status)]);
        assert_eq!(
            c.create_request(&Submission::parse(submission()).unwrap())
                .unwrap_err(),
            error
        );
    }
    for error in [
        Error::Invalid,
        Error::NotFound,
        Error::Conflict,
        Error::Unavailable,
        Error::SessionRejected,
        Error::SessionMismatch,
        Error::InvalidResponse,
        Error::Redirect,
        Error::ResponseTooLarge,
        Error::NotSent,
        Error::Lost,
        Error::Entropy,
        Error::Signing,
    ] {
        let text = format!("{error} {error:?}");
        for secret in [
            "synthetic-token-private",
            "synthetic-private-response",
            "07070707",
        ] {
            assert!(!text.contains(secret));
        }
    }
    let mut bads = vec![json!("synthetic-private-response")];
    let mut v = delivered();
    v["extra"] = json!("synthetic-token-private");
    bads.push(v);
    let mut v = delivered();
    v["revocation"]["target"] = json!("other");
    bads.push(v);
    let mut v = delivered();
    v["token"] = json!("");
    bads.push(v);
    let mut v = delivered();
    v["token"] = json!("a\0b");
    bads.push(v);
    // An unusable expiry does not excuse any other defect.
    for mut value in bads.clone() {
        if let Some(object) = value.as_object_mut() {
            object.remove("expiresAt");
            bads.push(value);
        }
    }
    for value in bads {
        let (mut c, _) = client(&key, vec![response(201, value)]);
        assert_eq!(
            c.acquire(&id(), &AcquisitionId::parse("acquisition").unwrap())
                .unwrap_err(),
            Error::InvalidResponse
        );
    }
    for (body, error) in [
        (
            b"synthetic-private-response".to_vec(),
            Error::InvalidResponse,
        ),
        (vec![b'x'; MAX_RESPONSE_BYTES + 1], Error::ResponseTooLarge),
    ] {
        let (mut c, _) = client(
            &key,
            vec![Ok(HttpResponse {
                status: 201,
                content_type: Some("application/json".into()),
                retry_after_seconds: None,
                body: Zeroizing::new(body),
            })],
        );
        assert_eq!(
            c.acquire(&id(), &AcquisitionId::parse("acquisition").unwrap())
                .unwrap_err(),
            error
        );
    }
    let (mut c, _) = client(
        &key,
        vec![response(
            200,
            json!({"workloadSessionId":ID,"humanSessionId":ID,"humanId":ID,"keyThumbprint":ID,"expiresAt":1100}),
        )],
    );
    assert_eq!(c.session().unwrap_err(), Error::SessionMismatch);
}
#[test]
fn state_enums_and_conflict_media_type() {
    let key = SessionKey::from_seed([7; 32]);
    for (reason, expected) in [
        (json!("preapproved"), Some(RequestReason::Preapproved)),
        (
            json!("approval-required"),
            Some(RequestReason::ApprovalRequired),
        ),
        (
            json!("synthetic-private-response"),
            Some(RequestReason::Unrecognized),
        ),
        (Value::Null, None),
    ] {
        let mut value = request();
        value["reason"] = reason;
        let (mut c, _) = client(&key, vec![response(200, value)]);
        let parsed = c.get_request(&id()).unwrap();
        assert_eq!(parsed.reason, expected);
        assert!(!format!("{parsed:?}").contains("synthetic-private-response"));
    }
    for (decision, expected) in [
        ("permit", Decision::Permit),
        ("require_approval", Decision::RequireApproval),
        ("deny", Decision::Deny),
        ("failed", Decision::Failed),
    ] {
        let mut v = request();
        v["decision"] = json!(decision);
        let (mut c, _) = client(&key, vec![response(201, v)]);
        assert_eq!(
            c.create_request(&Submission::parse(submission()).unwrap())
                .unwrap()
                .decision,
            expected
        );
    }
    for (state, expected) in [
        ("pending", RequestState::Pending),
        ("approved", RequestState::Approved),
        ("rejected", RequestState::Rejected),
        ("expired", RequestState::Expired),
        ("cancelled", RequestState::Cancelled),
    ] {
        let mut v = request();
        v["state"] = json!(state);
        let (mut c, _) = client(&key, vec![response(200, v)]);
        assert_eq!(c.get_request(&id()).unwrap().state, expected);
    }
    for (state, expected) in [
        ("claimed", IssuanceState::Claimed),
        ("issued", IssuanceState::Issued),
        ("unknown", IssuanceState::Unknown),
        ("failed", IssuanceState::Failed),
        ("delivered", IssuanceState::Delivered),
    ] {
        for status in [409, 502] {
            let mut v = issuance();
            v["state"] = json!(state);
            let (mut c, _) = client(&key, vec![response(status, v)]);
            let Acquisition::Issuance(i) = c
                .acquire(&id(), &AcquisitionId::parse("acquisition").unwrap())
                .unwrap()
            else {
                panic!()
            };
            assert_eq!(i.state, expected);
        }
    }
    let (mut c, _) = client(&key, vec![problem(409)]);
    assert_eq!(
        c.acquire(&id(), &AcquisitionId::parse("acquisition").unwrap())
            .unwrap_err(),
        Error::Conflict
    );
    let (mut c, _) = client(&key, vec![problem(409), response(200, request())]);
    c.cancel_request(&id()).unwrap();
    let (mut c, _) = client(&key, vec![problem(409)]);
    assert_eq!(
        c.report_revocation(&id(), Revocation::Unknown).unwrap_err(),
        Error::Conflict
    );
}

#[test]
fn revocation_and_withholding_enums() {
    let key = SessionKey::from_seed([7; 32]);
    for (state, expected) in [
        ("not_requested", RevocationState::NotRequested),
        ("requested", RevocationState::Requested),
        ("confirmed", RevocationState::Confirmed),
        ("failed", RevocationState::Failed),
        ("unknown", RevocationState::Unknown),
    ] {
        for actor in [Some("broker"), Some("recipient"), None] {
            for (reason, expected_reason) in [
                (None, None),
                (Some("scope-mismatch"), Some(WithheldReason::ScopeMismatch)),
                (
                    Some("expiry-out-of-range"),
                    Some(WithheldReason::ExpiryOutOfRange),
                ),
                (Some("basis-changed"), Some(WithheldReason::BasisChanged)),
            ] {
                let mut v = issuance();
                v["revocation"]["state"] = json!(state);
                v["revocation"]["actor"] = json!(actor);
                v["withheldReason"] = json!(reason);
                let (mut c, _) = client(&key, vec![response(200, v)]);
                let parsed = c.report_revocation(&id(), Revocation::Failed).unwrap();
                assert_eq!(parsed.revocation.state, expected);
                assert_eq!(parsed.withheld_reason, expected_reason);
                assert_eq!(
                    parsed.revocation.actor,
                    match actor {
                        Some("broker") => Some(RevocationActor::Broker),
                        Some(_) => Some(RevocationActor::Recipient),
                        None => None,
                    }
                );
            }
        }
    }
}

#[test]
fn response_types_and_other_operations_fail_closed() {
    let key = SessionKey::from_seed([7; 32]);
    for status in [400, 401, 404, 503] {
        let expected = match status {
            400 => Error::Invalid,
            401 => Error::SessionRejected,
            404 => Error::NotFound,
            _ => Error::Unavailable,
        };
        let (mut c, _) = client(&key, vec![problem(status), problem(status)]);
        assert_eq!(c.get_request(&id()).unwrap_err(), expected);
        let (mut c, _) = client(&key, vec![problem(status), problem(status)]);
        assert_eq!(c.cancel_request(&id()).unwrap_err(), expected);
        let (mut c, _) = client(&key, vec![problem(status), problem(status)]);
        assert_eq!(c.grant_status(&id()).unwrap_err(), expected);
        let (mut c, _) = client(&key, vec![problem(status), problem(status)]);
        assert_eq!(
            c.report_revocation(&id(), Revocation::Confirmed)
                .unwrap_err(),
            expected
        );
        let (mut c, _) = client(&key, vec![problem(status), problem(status)]);
        assert_eq!(
            c.acquire(&id(), &AcquisitionId::parse("acquisition").unwrap())
                .unwrap_err(),
            expected
        );
    }
    for media in [None, Some("text/html"), Some("application/problem+json")] {
        let (mut c, _) = client(
            &key,
            vec![Ok(HttpResponse {
                status: 201,
                content_type: media.map(str::to_owned),
                retry_after_seconds: None,
                body: Zeroizing::new(delivered().to_string().into_bytes()),
            })],
        );
        assert_eq!(
            c.acquire(&id(), &AcquisitionId::parse("acquisition").unwrap())
                .unwrap_err(),
            Error::InvalidResponse
        );
    }
    for pointer in [
        "/state",
        "/revocation/state",
        "/revocation/actor",
        "/withheldReason",
    ] {
        let mut v = issuance();
        *v.pointer_mut(pointer).unwrap() = json!("synthetic-private-response");
        let (mut c, _) = client(&key, vec![response(502, v)]);
        assert_eq!(
            c.acquire(&id(), &AcquisitionId::parse("acquisition").unwrap())
                .unwrap_err(),
            Error::InvalidResponse
        );
    }
    let mut v = issuance();
    v["acquisitionId"] = json!("different");
    let (mut c, _) = client(&key, vec![response(409, v)]);
    assert_eq!(
        c.acquire(&id(), &AcquisitionId::parse("acquisition").unwrap())
            .unwrap_err(),
        Error::InvalidResponse
    );
}

fn login_started() -> Value {
    json!({"loginId":ID,"verificationUrl":format!("{ORIGIN}/#cli-login={ID}"),"confirmationCode":CODE,"expiresAt":200,"pollIntervalSeconds":5})
}
fn login_created() -> Value {
    json!({"humanSessionId":ID,"workloadSessionId":ID,"expiresAt":300})
}
fn login_client(
    replies: Vec<Result<HttpResponse, TransportError>>,
) -> (LoginClient<Fake, Time, Random>, Rc<RefCell<Observed>>) {
    let key = SessionKey::from_seed([42; 32]);
    let observed = Rc::new(RefCell::new(Observed::default()));
    let fake = Fake {
        replies: replies.into(),
        observed: observed.clone(),
        public: key.public_key().to_vec(),
    };
    (
        LoginClient::new(
            key,
            fake,
            Time,
            Random(0),
            BrokerConfig {
                origin: BrokerOrigin::parse(ORIGIN).unwrap(),
                signature_lifetime_seconds: 37,
            },
        )
        .unwrap(),
        observed,
    )
}
const LABEL: &str = "ssh-host";
const CODE: &str = "ABCD-EF01";
#[derive(Default)]
struct Sleeper(Vec<u64>);
impl Sleep for Sleeper {
    fn sleep(&mut self, seconds: u64) {
        self.0.push(seconds);
    }
}
#[derive(Clone)]
struct TickClock(Rc<std::cell::Cell<u64>>);
impl Clock for TickClock {
    fn now(&self) -> u64 {
        self.0.get()
    }
}
struct TickSleep {
    clock: TickClock,
    delays: Vec<u64>,
}
impl Sleep for TickSleep {
    fn sleep(&mut self, seconds: u64) {
        self.delays.push(seconds);
        self.clock.0.set(self.clock.now() + seconds);
    }
}
#[test]
fn login_accepts_ungrouped_code_for_display_only() {
    let mut started = login_started();
    started["confirmationCode"] = json!("ABCDEF01");
    let (mut c, _) = login_client(vec![response(201, started)]);
    let started = c.begin_login(LABEL).unwrap();
    assert_eq!(started.confirmation_code, CODE);
    assert!(!format!("{started:?}").contains("ABCDEF01"));
}
struct LateReply {
    fake: Fake,
    clock: TickClock,
}
impl Transport for LateReply {
    fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        let reply = self.fake.send(request);
        if request.url.ends_with("/session") || request.url.ends_with("/credentials") {
            self.clock.0.set(200);
        }
        reply
    }
}
#[test]
fn login_does_not_accept_a_session_returned_after_wait_limit() {
    let key = SessionKey::from_seed([42; 32]);
    let observed = Rc::new(RefCell::new(Observed::default()));
    let clock = TickClock(Rc::new(std::cell::Cell::new(100)));
    let fake = Fake {
        replies: vec![
            response(201, login_started()),
            response(201, login_created()),
        ]
        .into(),
        observed,
        public: key.public_key().to_vec(),
    };
    let transport = LateReply {
        fake,
        clock: clock.clone(),
    };
    let mut c = LoginClient::new(
        key,
        transport,
        clock,
        Random(0),
        BrokerConfig {
            origin: BrokerOrigin::parse(ORIGIN).unwrap(),
            signature_lifetime_seconds: 37,
        },
    )
    .unwrap();
    c.begin_login(LABEL).unwrap();
    assert_eq!(
        c.wait_for_session(60, &mut Sleeper::default()).unwrap_err(),
        Error::WaitLimit
    );
    assert!(c.into_key().is_none());
}
#[test]
fn login_pending_and_rate_limit_respect_server_and_start_intervals() {
    let key = SessionKey::from_seed([42; 32]);
    let observed = Rc::new(RefCell::new(Observed::default()));
    let clock = TickClock(Rc::new(std::cell::Cell::new(100)));
    let mut sleeper = TickSleep {
        clock: clock.clone(),
        delays: vec![],
    };
    let mut limited = problem(429).unwrap();
    limited.retry_after_seconds = Some(9);
    let fake = Fake {
        replies: vec![
            response(201, login_started()),
            response(202, json!({"status":"pending","retryAfterSeconds":2})),
            Ok(limited),
            response(202, json!({"status":"pending","retryAfterSeconds":7})),
            response(201, login_created()),
        ]
        .into(),
        observed: observed.clone(),
        public: key.public_key().to_vec(),
    };
    let mut c = LoginClient::new(
        key,
        fake,
        clock,
        Random(0),
        BrokerConfig {
            origin: BrokerOrigin::parse(ORIGIN).unwrap(),
            signature_lifetime_seconds: 37,
        },
    )
    .unwrap();
    c.begin_login(LABEL).unwrap();
    assert!(matches!(
        c.wait_for_session(60, &mut sleeper).unwrap(),
        LoginSession::Created { .. }
    ));
    assert_eq!(sleeper.delays, [5, 9, 7]);
    assert_eq!(observed.borrow().times, [100, 100, 105, 114, 121]);
    assert!(c.into_key().is_some());
}
#[test]
fn login_wait_limit_and_expiry_discard_keys_without_late_polls() {
    for (limit, expires, delays, count) in [
        (0, 200, vec![], 1),
        (12, 200, vec![5, 5, 2], 4),
        (60, 106, vec![5, 1], 3),
    ] {
        let mut started = login_started();
        started["expiresAt"] = json!(expires);
        let mut replies = vec![response(201, started)];
        replies.extend(
            (0..3).map(|_| response(202, json!({"status":"pending","retryAfterSeconds":5}))),
        );
        let (mut c, observed) = login_client(replies);
        c.begin_login(LABEL).unwrap();
        let mut sleeper = Sleeper::default();
        assert_eq!(
            c.wait_for_session(limit, &mut sleeper).unwrap_err(),
            Error::WaitLimit
        );
        assert_eq!(sleeper.0, delays);
        assert_eq!(observed.borrow().paths.len(), count);
        assert!(c.into_key().is_none());
    }
}
#[test]
fn login_terminal_statuses_and_malformed_pending_discard_keys() {
    for reply in [
        problem(401),
        problem(409),
        problem(400),
        problem(429),
        response(202, json!({"status":"other","retryAfterSeconds":5})),
        response(202, json!({"status":"pending","retryAfterSeconds":0})),
        response(202, json!({"status":"pending","retryAfterSeconds":"5"})),
        response(
            202,
            json!({"status":"pending","retryAfterSeconds":5,"extra":true}),
        ),
    ] {
        let (mut c, observed) = login_client(vec![response(201, login_started()), reply]);
        c.begin_login(LABEL).unwrap();
        assert!(c.wait_for_session(60, &mut Sleeper::default()).is_err());
        assert_eq!(observed.borrow().paths.len(), 2);
        assert!(c.into_key().is_none());
    }
}
#[test]
fn login_wire_exact_urls_bodies_and_body_key_signatures() {
    let (mut c, observed) = login_client(vec![
        response(201, login_started()),
        response(201, login_created()),
    ]);
    let started = c.begin_login(LABEL).unwrap();
    assert_eq!(started.expires_at, 200);
    assert_eq!(started.confirmation_code, CODE);
    let result = c.wait_for_session(60, &mut Sleeper::default()).unwrap();
    assert!(matches!(
        result,
        LoginSession::Created {
            expires_at: 300,
            ..
        }
    ));
    let observed = observed.borrow();
    assert_eq!(
        observed.paths,
        [
            format!("{ORIGIN}/v1/cli-logins"),
            format!("{ORIGIN}/v1/cli-logins/{ID}/session")
        ]
    );
    let begin: Value = serde_json::from_slice(observed.bodies[0].as_ref().unwrap()).unwrap();
    assert_eq!(
        begin
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["label", "publicKey"]
    );
    assert_eq!(begin["label"], LABEL);
    let poll: Value = serde_json::from_slice(observed.bodies[1].as_ref().unwrap()).unwrap();
    assert_eq!(poll, json!({}));
    assert!(c.into_key().is_some());
}
#[test]
fn login_conflict_destroys_key_and_prevents_reuse() {
    let (mut c, observed) = login_client(vec![problem(409)]);
    assert_eq!(c.begin_login(LABEL).unwrap_err(), Error::Conflict);
    assert_eq!(c.begin_login(LABEL).unwrap_err(), Error::SessionRejected);
    assert_eq!(observed.borrow().paths.len(), 1);
    assert!(c.into_key().is_none());
}
#[test]
fn login_validates_inputs_without_sending() {
    let (mut c, observed) = login_client(vec![]);
    for label in ["", "\n", "\u{7f}", "日本語", &"x".repeat(65)] {
        assert_eq!(c.begin_login(label).unwrap_err(), Error::Invalid);
    }
    assert_eq!(
        c.wait_for_session(60, &mut Sleeper::default()).unwrap_err(),
        Error::Invalid
    );
    assert!(observed.borrow().paths.is_empty());
}
#[test]
fn login_201_strict_shapes_types_ids_and_safe_expiry() {
    for (field, bad) in [
        ("loginId", json!(42)),
        ("loginId", json!("short")),
        ("verificationUrl", json!(42)),
        ("verificationUrl", json!("https://evil.test/")),
        (
            "verificationUrl",
            json!(format!("{ORIGIN}/#cli-login={ID}&extra=1")),
        ),
        (
            "verificationUrl",
            json!(format!("{ORIGIN}/#cli-login={ID}&session-ttl=24h")),
        ),
        (
            "verificationUrl",
            json!(format!("{ORIGIN}/v1/cli-logins/{ID}/start")),
        ),
        ("confirmationCode", json!("ABCI-EF01")),
        ("confirmationCode", json!("abcd-ef01")),
        ("confirmationCode", json!(42)),
        ("pollIntervalSeconds", json!(0)),
        ("pollIntervalSeconds", json!("5")),
        ("expiresAt", json!(100)),
        ("expiresAt", json!("200")),
        ("expiresAt", json!(-1)),
        ("expiresAt", json!(1.5)),
        ("expiresAt", json!(9_007_199_254_740_992u64)),
        ("unknown", json!(true)),
    ] {
        let mut v = login_started();
        v[field] = bad;
        let (mut c, _) = login_client(vec![response(201, v)]);
        assert_eq!(c.begin_login(LABEL).unwrap_err(), Error::InvalidResponse);
    }
    for field in [
        "loginId",
        "verificationUrl",
        "confirmationCode",
        "expiresAt",
        "pollIntervalSeconds",
    ] {
        let mut v = login_started();
        v.as_object_mut().unwrap().remove(field);
        let (mut c, _) = login_client(vec![response(201, v)]);
        assert_eq!(c.begin_login(LABEL).unwrap_err(), Error::InvalidResponse);
    }
    for (field, bad) in [
        ("humanSessionId", json!(42)),
        ("workloadSessionId", json!("short")),
        ("expiresAt", json!(null)),
        ("expiresAt", json!(9_007_199_254_740_992u64)),
        ("unknown", json!(true)),
    ] {
        let mut v = login_created();
        v[field] = bad;
        let (mut c, _) = login_client(vec![response(201, login_started()), response(201, v)]);
        c.begin_login(LABEL).unwrap();
        assert_eq!(
            c.wait_for_session(60, &mut Sleeper::default()).unwrap_err(),
            Error::InvalidResponse
        );
        assert!(c.into_key().is_none());
    }
}
#[test]
fn received_token_with_unusable_expiry_is_kept_only_for_revocation() {
    let key = SessionKey::from_seed([7; 32]);
    let mut missing = delivered();
    missing.as_object_mut().unwrap().remove("expiresAt");
    let mut cases = vec![(missing, None)];
    for (expires_at, usable_until) in [
        (json!(null), None),
        (json!("200"), None),
        (json!(-1), None),
        (json!(200.5), None),
        (json!(9_007_199_254_740_992u64), None),
        (json!(99), None),
        (json!(100), None),
        (json!(101), Some(101)),
    ] {
        let mut value = delivered();
        value["expiresAt"] = expires_at;
        cases.push((value, usable_until));
    }
    for (value, usable_until) in cases {
        let (mut c, o) = client(&key, vec![response(201, value)]);
        let Acquisition::Delivered {
            issuance_id,
            acquired,
        } = c
            .acquire(&id(), &AcquisitionId::parse("acquisition").unwrap())
            .unwrap()
        else {
            panic!("a received token must not be dropped");
        };
        assert_eq!(issuance_id, id());
        assert_eq!(acquired.usable_until(), usable_until);
        assert!(!format!("{acquired:?}").contains("synthetic-token-private"));
        assert_eq!(o.borrow().paths.len(), 1);
    }
}
#[test]
fn token_expiring_while_its_response_arrives_is_only_revocable() {
    let key = SessionKey::from_seed([7; 32]);
    let observed = Rc::new(RefCell::new(Observed::default()));
    let clock = TickClock(Rc::new(std::cell::Cell::new(100)));
    let transport = LateReply {
        fake: Fake {
            replies: vec![response(201, delivered())].into(),
            observed: observed.clone(),
            public: key.public_key().to_vec(),
        },
        clock: clock.clone(),
    };
    let mut c = BrokerClient::new(
        &key,
        transport,
        clock,
        Random(0),
        BrokerConfig {
            origin: BrokerOrigin::parse(ORIGIN).unwrap(),
            signature_lifetime_seconds: 37,
        },
    )
    .unwrap();
    let Acquisition::Delivered { acquired, .. } = c
        .acquire(&id(), &AcquisitionId::parse("acquisition").unwrap())
        .unwrap()
    else {
        panic!("a received token must not be dropped");
    };
    // Still valid when requested, but expired exactly on receipt.
    assert_eq!(observed.borrow().times, [100]);
    assert_eq!(acquired.usable_until(), None);
}
#[test]
fn session_expiry_is_required_and_must_be_a_safe_unsigned_integer() {
    let key = SessionKey::from_seed([7; 32]);
    let valid = json!({"workloadSessionId":"ws","humanSessionId":"cli","humanId":"human",
        "keyThumbprint":key.key_id(),"expiresAt":1100});
    for invalid in [
        json!(null),
        json!("1100"),
        json!(-1),
        json!(1.5),
        json!(9_007_199_254_740_992u64),
    ] {
        let mut body = valid.clone();
        body["expiresAt"] = invalid;
        let (mut c, _) = client(&key, vec![response(200, body)]);
        assert_eq!(c.session().unwrap_err(), Error::InvalidResponse);
    }
    let mut missing = valid.clone();
    missing.as_object_mut().unwrap().remove("expiresAt");
    let mut unknown = valid.clone();
    unknown["unknown"] = json!(true);
    for body in [missing, unknown] {
        let (mut c, _) = client(&key, vec![response(200, body)]);
        assert_eq!(c.session().unwrap_err(), Error::InvalidResponse);
    }
    let mut maximum = valid;
    maximum["expiresAt"] = json!(9_007_199_254_740_991u64);
    let (mut c, _) = client(&key, vec![response(200, maximum)]);
    assert_eq!(c.session().unwrap().expires_at, 9_007_199_254_740_991);
}

#[test]
fn login_lost_poll_reconciles_session_and_rejects_mismatch() {
    for matching in [false, true] {
        let thumbprint = if matching {
            SessionKey::from_seed([42; 32]).key_id()
        } else {
            ID.to_owned()
        };
        let (mut c, observed) = login_client(vec![
            response(201, login_started()),
            Err(TransportError::Lost),
            response(
                200,
                json!({"humanSessionId":ID,"workloadSessionId":ID,"humanId":ID,"keyThumbprint":thumbprint,"expiresAt":1100}),
            ),
        ]);
        c.begin_login(LABEL).unwrap();
        let result = c.wait_for_session(60, &mut Sleeper::default());
        if matching {
            match result.unwrap() {
                LoginSession::Recovered(session) => assert_eq!(session.expires_at, 1100),
                _ => panic!("Expected recovery after response loss"),
            }
        } else {
            assert_eq!(result.unwrap_err(), Error::SessionMismatch);
        }
        assert_eq!(
            observed.borrow().paths.last().unwrap(),
            &format!("{ORIGIN}/v1/session")
        );
        assert_eq!(c.into_key().is_some(), matching);
    }
}
#[test]
fn login_errors_and_debug_never_contain_confirmation_code() {
    let (mut c, _) = login_client(vec![
        response(201, login_started()),
        response(400, json!({"confirmationCode":CODE})),
    ]);
    let begin = c.begin_login(LABEL).unwrap();
    let error = c.wait_for_session(60, &mut Sleeper::default()).unwrap_err();
    let diagnostic = format!("{begin:?} {error:?} {error}");
    assert!(!diagnostic.contains(CODE));
    assert!(c.into_key().is_none());
}
#[test]
fn login_poll_rejection_is_terminal_even_after_reconciliation() {
    for loss in [false, true] {
        let mut replies = vec![response(201, login_started())];
        if loss {
            replies.push(Err(TransportError::Lost));
        }
        replies.push(problem(401));
        if loss {
            replies.push(problem(401));
        }
        let (mut c, observed) = login_client(replies);
        c.begin_login(LABEL).unwrap();
        assert_eq!(
            c.wait_for_session(60, &mut Sleeper::default()).unwrap_err(),
            Error::SessionRejected
        );
        assert_eq!(observed.borrow().paths.len(), if loss { 4 } else { 2 });
        assert!(c.into_key().is_none());
    }
}
#[test]
fn login_transient_poll_failures_preserve_key_and_interval() {
    for unavailable in [false, true] {
        let mut replies = vec![response(201, login_started())];
        if unavailable {
            replies.push(problem(503));
        } else {
            replies.push(Err(TransportError::NotSent));
            replies.push(response(
                202,
                json!({"status":"pending","retryAfterSeconds":2}),
            ));
        }
        replies.push(response(201, login_created()));
        let (mut c, observed) = login_client(replies);
        c.begin_login(LABEL).unwrap();
        let mut sleeper = Sleeper::default();
        assert!(matches!(
            c.wait_for_session(60, &mut sleeper).unwrap(),
            LoginSession::Created { .. }
        ));
        assert_eq!(sleeper.0, if unavailable { vec![5] } else { vec![5, 5] });
        assert!(
            observed
                .borrow()
                .paths
                .iter()
                .all(|p| !p.ends_with("/v1/session"))
        );
        assert!(c.into_key().is_some());
    }
}
#[test]
fn login_lost_poll_without_session_continues_polling() {
    let (mut c, observed) = login_client(vec![
        response(201, login_started()),
        Err(TransportError::Lost),
        problem(401),
        response(202, json!({"status":"pending","retryAfterSeconds":5})),
        response(201, login_created()),
    ]);
    c.begin_login(LABEL).unwrap();
    let mut sleeper = Sleeper::default();
    assert!(matches!(
        c.wait_for_session(60, &mut sleeper).unwrap(),
        LoginSession::Created { .. }
    ));
    assert_eq!(sleeper.0, [5, 5]);
    assert_eq!(
        observed
            .borrow()
            .paths
            .iter()
            .filter(|p| p.ends_with("/v1/session"))
            .count(),
        1
    );
    assert!(c.into_key().is_some());
}
#[test]
fn login_conflict_after_loss_reconciles_again() {
    for recovery_failure in [
        Err(TransportError::NotSent),
        Err(TransportError::Lost),
        problem(503),
        problem(401),
    ] {
        let thumbprint = SessionKey::from_seed([42; 32]).key_id();
        let (mut c, observed) = login_client(vec![
            response(201, login_started()),
            Err(TransportError::Lost),
            recovery_failure,
            problem(409),
            response(
                200,
                json!({"humanSessionId":ID,"workloadSessionId":ID,"humanId":ID,"keyThumbprint":thumbprint,"expiresAt":1100}),
            ),
        ]);
        c.begin_login(LABEL).unwrap();
        let mut sleeper = Sleeper::default();
        assert!(matches!(
            c.wait_for_session(60, &mut sleeper).unwrap(),
            LoginSession::Recovered(_)
        ));
        assert_eq!(sleeper.0, [5]);
        assert_eq!(observed.borrow().paths.len(), 5);
        assert!(c.into_key().is_some());
    }
}
#[test]
fn login_conflict_without_loss_is_terminal() {
    let (mut c, observed) = login_client(vec![response(201, login_started()), problem(409)]);
    c.begin_login(LABEL).unwrap();
    assert_eq!(
        c.wait_for_session(60, &mut Sleeper::default()).unwrap_err(),
        Error::Conflict
    );
    assert_eq!(observed.borrow().paths.len(), 2);
    assert!(c.into_key().is_none());
}
#[test]
fn login_transient_failures_end_at_budget_with_spaced_polls() {
    for (limit, expires, expected_delays) in [(12, 200, vec![5, 5, 2]), (60, 106, vec![5, 1])] {
        for unavailable in [false, true] {
            let key = SessionKey::from_seed([42; 32]);
            let observed = Rc::new(RefCell::new(Observed::default()));
            let clock = TickClock(Rc::new(std::cell::Cell::new(100)));
            let mut sleeper = TickSleep {
                clock: clock.clone(),
                delays: vec![],
            };
            let mut started = login_started();
            started["expiresAt"] = json!(expires);
            let mut replies = vec![response(201, started)];
            replies.extend((0..3).map(|_| {
                if unavailable {
                    problem(503)
                } else {
                    Err(TransportError::NotSent)
                }
            }));
            let fake = Fake {
                replies: replies.into(),
                observed: observed.clone(),
                public: key.public_key().to_vec(),
            };
            let mut c = LoginClient::new(
                key,
                fake,
                clock,
                Random(0),
                BrokerConfig {
                    origin: BrokerOrigin::parse(ORIGIN).unwrap(),
                    signature_lifetime_seconds: 37,
                },
            )
            .unwrap();
            c.begin_login(LABEL).unwrap();
            assert_eq!(
                c.wait_for_session(limit, &mut sleeper).unwrap_err(),
                Error::WaitLimit
            );
            assert_eq!(sleeper.delays, expected_delays);
            let observed = observed.borrow();
            let polls = &observed.times[1..];
            assert!(polls.len() as u64 <= limit / 5 + 1);
            assert!(polls.windows(2).all(|times| times[1] - times[0] >= 5));
            assert!(c.into_key().is_none());
        }
    }
}
#[test]
fn login_wire_rejects_non_json_redirect_and_missing_session_members() {
    for field in ["humanSessionId", "workloadSessionId", "expiresAt"] {
        let mut value = login_created();
        value.as_object_mut().unwrap().remove(field);
        let (mut c, _) = login_client(vec![response(201, login_started()), response(201, value)]);
        c.begin_login(LABEL).unwrap();
        assert_eq!(
            c.wait_for_session(60, &mut Sleeper::default()).unwrap_err(),
            Error::InvalidResponse
        );
    }
    for (status, media, error) in [
        (201, "text/plain", Error::InvalidResponse),
        (302, "application/json", Error::Redirect),
    ] {
        let (mut c, _) = login_client(vec![Ok(HttpResponse {
            status,
            content_type: Some(media.into()),
            retry_after_seconds: None,
            body: Zeroizing::new(login_started().to_string().into_bytes()),
        })]);
        assert_eq!(c.begin_login(LABEL).unwrap_err(), error);
    }
}
