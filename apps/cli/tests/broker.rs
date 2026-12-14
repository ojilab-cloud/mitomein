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
        assert!(params.contains("created=100;expires=137;"));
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
            created: 100,
            expires: 137,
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
        body: Zeroizing::new(value.to_string().into_bytes()),
    })
}
fn problem(status: u16) -> Result<HttpResponse, TransportError> {
    Ok(HttpResponse {
        status,
        content_type: Some("application/problem+json".into()),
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
    let session = json!({"workloadSessionId":"ws","humanSessionId":"cli","humanId":"human","keyThumbprint":key.key_id()});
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
    assert_eq!(c.session().unwrap().workload_session_id, "ws");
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
            json!({"workloadSessionId":ID,"humanSessionId":ID,"humanId":ID,"keyThumbprint":ID}),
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
    json!({"loginId":ID,"authorizationUrl":format!("{ORIGIN}/v1/cli-logins/{ID}/start"),"expiresAt":200})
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
const REDIRECT: &str = "http://127.0.0.1:12345/callback";
const CODE: &str = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";
const VERIFIER: &str = "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV";
#[test]
fn login_wire_exact_urls_bodies_and_body_key_signatures() {
    let (mut c, observed) = login_client(vec![
        response(201, login_started()),
        response(201, login_created()),
    ]);
    let started = c.begin_login(REDIRECT, ID).unwrap();
    assert_eq!(started.expires_at, 200);
    let result = c.redeem_login(&started.login_id, CODE, VERIFIER).unwrap();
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
            format!("{ORIGIN}/v1/sessions")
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
        ["codeChallenge", "publicKey", "redirectUri"]
    );
    assert_eq!(begin["redirectUri"], REDIRECT);
    assert_eq!(begin["codeChallenge"], ID);
    let redeem: Value = serde_json::from_slice(observed.bodies[1].as_ref().unwrap()).unwrap();
    assert_eq!(
        redeem,
        json!({"loginId":ID,"code":CODE,"verifier":VERIFIER})
    );
    assert!(c.into_key().is_some());
}
#[test]
fn login_conflict_destroys_key_and_prevents_reuse() {
    let (mut c, observed) = login_client(vec![problem(409)]);
    assert_eq!(c.begin_login(REDIRECT, ID).unwrap_err(), Error::Conflict);
    assert_eq!(
        c.begin_login(REDIRECT, ID).unwrap_err(),
        Error::SessionRejected
    );
    assert_eq!(observed.borrow().paths.len(), 1);
    assert!(c.into_key().is_none());
}
#[test]
fn login_validates_inputs_without_sending() {
    let (mut c, observed) = login_client(vec![]);
    for redirect in [
        "http://localhost:10/callback",
        "http://127.0.0.1:0/callback",
        "http://127.0.0.1:65536/callback",
        "http://127.0.0.1:080/callback",
        "http://[::1]:0080/callback",
        "http://127.0.0.1:10/other",
        "http://127.0.0.1:10/callback?x=1",
        "http://127.0.0.1:10/callback#x",
        "https://127.0.0.1:10/callback",
    ] {
        assert_eq!(c.begin_login(redirect, ID).unwrap_err(), Error::Invalid);
    }
    assert_eq!(c.begin_login(REDIRECT, "bad").unwrap_err(), Error::Invalid);
    assert_eq!(
        c.redeem_login(&id(), CODE, VERIFIER).unwrap_err(),
        Error::Invalid
    );
    assert!(observed.borrow().paths.is_empty());
}
#[test]
fn login_201_strict_shapes_types_ids_and_safe_expiry() {
    for (field, bad) in [
        ("loginId", json!(42)),
        ("loginId", json!("short")),
        ("authorizationUrl", json!(42)),
        ("authorizationUrl", json!("https://evil.test/")),
        ("expiresAt", json!("200")),
        ("expiresAt", json!(-1)),
        ("expiresAt", json!(1.5)),
        ("expiresAt", json!(9_007_199_254_740_992u64)),
        ("unknown", json!(true)),
    ] {
        let mut v = login_started();
        v[field] = bad;
        let (mut c, _) = login_client(vec![response(201, v)]);
        assert_eq!(
            c.begin_login(REDIRECT, ID).unwrap_err(),
            Error::InvalidResponse
        );
    }
    for field in ["loginId", "authorizationUrl", "expiresAt"] {
        let mut v = login_started();
        v.as_object_mut().unwrap().remove(field);
        let (mut c, _) = login_client(vec![response(201, v)]);
        assert_eq!(
            c.begin_login(REDIRECT, ID).unwrap_err(),
            Error::InvalidResponse
        );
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
        c.begin_login(REDIRECT, ID).unwrap();
        assert_eq!(
            c.redeem_login(&id(), CODE, VERIFIER).unwrap_err(),
            Error::InvalidResponse
        );
        assert!(c.into_key().is_none());
    }
}
#[test]
fn login_lost_redemption_reconciles_session_and_rejects_mismatch() {
    for retry_status in [0, 401, 503, 1] {
        for matching in [false, true] {
            let thumbprint = if matching {
                SessionKey::from_seed([42; 32]).key_id()
            } else {
                ID.to_owned()
            };
            let (mut c, observed) = login_client(vec![
                response(201, login_started()),
                Err(TransportError::Lost),
                match retry_status {
                    0 => Err(TransportError::Lost),
                    1 => Err(TransportError::NotSent),
                    status => problem(status),
                },
                response(
                    200,
                    json!({"humanSessionId":ID,"workloadSessionId":ID,"humanId":ID,"keyThumbprint":thumbprint}),
                ),
            ]);
            c.begin_login(REDIRECT, ID).unwrap();
            let result = c.redeem_login(&id(), CODE, VERIFIER);
            if matching {
                assert!(matches!(result.unwrap(), LoginSession::Recovered(_)));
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
}
#[test]
fn login_errors_and_debug_never_contain_code_or_verifier() {
    let (mut c, _) = login_client(vec![
        response(201, login_started()),
        response(400, json!({"code":CODE,"verifier":VERIFIER})),
    ]);
    let begin = c.begin_login(REDIRECT, ID).unwrap();
    let error = c.redeem_login(&begin.login_id, CODE, VERIFIER).unwrap_err();
    let diagnostic = format!("{begin:?} {error:?} {error}");
    assert!(!diagnostic.contains(CODE));
    assert!(!diagnostic.contains(VERIFIER));
    assert!(c.into_key().is_none());
}
#[test]
fn login_rejection_without_loss_does_not_probe_and_recovery_failure_discards_key() {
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
        c.begin_login(REDIRECT, ID).unwrap();
        assert_eq!(
            c.redeem_login(&id(), CODE, VERIFIER).unwrap_err(),
            Error::SessionRejected
        );
        assert_eq!(observed.borrow().paths.len(), if loss { 4 } else { 2 });
        assert!(c.into_key().is_none());
    }
}
#[test]
fn login_not_sent_is_not_a_lost_response() {
    for rejected in [false, true] {
        let final_attempt = if rejected {
            problem(401)
        } else {
            Err(TransportError::NotSent)
        };
        let (mut c, observed) = login_client(vec![
            response(201, login_started()),
            Err(TransportError::NotSent),
            final_attempt,
        ]);
        c.begin_login(REDIRECT, ID).unwrap();
        assert_eq!(
            c.redeem_login(&id(), CODE, VERIFIER).unwrap_err(),
            if rejected {
                Error::SessionRejected
            } else {
                Error::NotSent
            }
        );
        assert_eq!(
            observed.borrow().paths,
            [
                format!("{ORIGIN}/v1/cli-logins"),
                format!("{ORIGIN}/v1/sessions"),
                format!("{ORIGIN}/v1/sessions"),
            ]
        );
        assert!(c.into_key().is_none());
    }
}
#[test]
fn login_wire_rejects_non_json_redirect_and_missing_session_members() {
    for field in ["humanSessionId", "workloadSessionId", "expiresAt"] {
        let mut value = login_created();
        value.as_object_mut().unwrap().remove(field);
        let (mut c, _) = login_client(vec![response(201, login_started()), response(201, value)]);
        c.begin_login(REDIRECT, ID).unwrap();
        assert_eq!(
            c.redeem_login(&id(), CODE, VERIFIER).unwrap_err(),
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
            body: Zeroizing::new(login_started().to_string().into_bytes()),
        })]);
        assert_eq!(c.begin_login(REDIRECT, ID).unwrap_err(), error);
    }
}
