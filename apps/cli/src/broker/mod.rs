//! Offline Broker protocol client. All Human-selected configuration is required.
pub mod assertion;
pub mod https;
mod login;
pub use login::{LoginClient, LoginPoll, LoginSession, LoginStarted};
pub mod transport;
mod wire;

use crate::exec::{Acquired, Credential, Revocation};
use mitomein_httpsig::{Profile, Request, SessionKey, SigningMode};
use serde_json::{Value, json};
use transport::{Clock, Entropy, HttpRequest, HttpResponse, Method, Transport, TransportError};

pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_ATTEMPTS: usize = 2;
const SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Diagnostics contain only locally chosen categories, never remote text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    WaitLimit,
    NotFound,
    Conflict,
    Unavailable,
    SessionRejected,
    SessionMismatch,
    InvalidResponse,
    Redirect,
    ResponseTooLarge,
    NotSent,
    Lost,
    Entropy,
    Signing,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Broker operation failed: {self:?}")
    }
}
impl std::error::Error for Error {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerOrigin(String);
impl BrokerOrigin {
    pub fn parse(value: &str) -> Result<Self, Error> {
        let authority = value.strip_prefix("https://").ok_or(Error::Invalid)?;
        if authority.is_empty() || authority.contains(['/', '?', '#', '@']) {
            return Err(Error::Invalid);
        }
        let target = format!("{value}/");
        Request {
            method: "GET",
            target_uri: &target,
            body: None,
            created: 1,
            expires: 2,
            nonce: "validation",
        }
        .prepare("validation")
        .map_err(|_| Error::Invalid)?;
        Ok(Self(value.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Id(String);
impl Id {
    pub fn parse(value: &str) -> Result<Self, Error> {
        if value.len() != 43 || !base64url(value) {
            return Err(Error::Invalid);
        }
        Ok(Self(value.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcquisitionId(String);
impl AcquisitionId {
    pub fn parse(value: &str) -> Result<Self, Error> {
        if value.is_empty() || value.len() > 128 || !base64url(value) {
            return Err(Error::Invalid);
        }
        Ok(Self(value.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
fn base64url(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Immutable, validated submission. Lengths match JavaScript UTF-16 string lengths.
pub struct Submission(Value);
impl Submission {
    pub fn parse(value: Value) -> Result<Self, Error> {
        wire::validate_submission(&value)?;
        Ok(Self(value))
    }
}
pub struct BrokerConfig {
    pub origin: BrokerOrigin,
    pub signature_lifetime_seconds: u64,
}

macro_rules! wire_enum {
    ($name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum $name { $($variant),+ }
        impl $name {
            pub(super) fn parse(value: &Value) -> Result<Self, Error> {
                match value.as_str() { $(Some($text) => Ok(Self::$variant),)+ _ => Err(Error::InvalidResponse) }
            }
        }
    };
}
wire_enum!(Decision { Permit => "permit", RequireApproval => "require_approval", Deny => "deny", Failed => "failed" });
wire_enum!(RequestState { Pending => "pending", Approved => "approved", Rejected => "rejected", Expired => "expired", Cancelled => "cancelled" });
wire_enum!(IssuanceState { Claimed => "claimed", Issued => "issued", Unknown => "unknown", Failed => "failed", Delivered => "delivered" });
wire_enum!(RevocationState { NotRequested => "not_requested", Requested => "requested", Confirmed => "confirmed", Failed => "failed", Unknown => "unknown" });
wire_enum!(RevocationActor { Broker => "broker", Recipient => "recipient" });
wire_enum!(WithheldReason { ScopeMismatch => "scope-mismatch", ExpiryOutOfRange => "expiry-out-of-range", BasisChanged => "basis-changed" });
#[derive(Debug)]
pub struct LogoutView {
    pub human_session_id: String,
}
#[derive(Debug)]
pub struct SessionView {
    pub workload_session_id: String,
    pub human_session_id: String,
    pub human_id: String,
    pub key_thumbprint: Id,
    pub expires_at: u64,
}
/// Remote reason text is deliberately not retained in diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestReason {
    Preapproved,
    ApprovalRequired,
    SessionInactive,
    SessionMismatch,
    RequestExpired,
    AuthorityAbsent,
    AuthorityOutOfScope,
    BasisChanged,
    UnresolvedTarget,
    InvalidTarget,
    UnsupportedPermissions,
    Request,
    Session,
    Authority,
    Policies,
    EffectiveCapabilities,
    MandatoryApproval,
    Input,
    Unrecognized,
}
#[derive(Debug)]
pub struct RequestView {
    pub request_id: Id,
    pub content_hash: Id,
    pub decision: Decision,
    pub reason: Option<RequestReason>,
    pub grant_id: Option<Id>,
    pub approval_path: Option<String>,
    pub state: RequestState,
}
#[derive(Debug)]
pub struct RevocationView {
    pub state: RevocationState,
    pub actor: Option<RevocationActor>,
    pub updated_at: Option<u64>,
}
#[derive(Debug)]
pub struct IssuanceView {
    pub issuance_id: Id,
    pub acquisition_id: AcquisitionId,
    pub state: IssuanceState,
    pub claimed_at: u64,
    pub provider_result_at: Option<u64>,
    pub expires_at: Option<u64>,
    pub possibly_valid_until: Option<u64>,
    pub withheld_reason: Option<WithheldReason>,
    pub revocation: RevocationView,
}
#[derive(Debug)]
pub struct GrantStatus {
    pub grant_id: Id,
    pub valid_until: Option<u64>,
    pub claim_count: u64,
    pub max_issuances: u64,
    pub issuances: Vec<IssuanceView>,
}
#[derive(Debug)]
pub enum Acquisition {
    Delivered { issuance_id: Id, acquired: Acquired },
    Issuance(IssuanceView),
}

pub struct BrokerClient<'k, T, C, E> {
    key: &'k SessionKey,
    transport: T,
    clock: C,
    entropy: E,
    config: BrokerConfig,
}
impl<'k, T: Transport, C: Clock, E: Entropy> BrokerClient<'k, T, C, E> {
    pub fn new(
        key: &'k SessionKey,
        transport: T,
        clock: C,
        entropy: E,
        config: BrokerConfig,
    ) -> Result<Self, Error> {
        if config.signature_lifetime_seconds == 0
            || config.signature_lifetime_seconds > SAFE_INTEGER
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            key,
            transport,
            clock,
            entropy,
            config,
        })
    }
    pub fn origin(&self) -> &BrokerOrigin {
        &self.config.origin
    }
    pub fn acquisition_id(&mut self) -> Result<AcquisitionId, Error> {
        AcquisitionId::parse(&self.random_id()?)
    }
    fn random_id(&mut self) -> Result<String, Error> {
        let mut bytes = [0; 16];
        self.entropy.fill(&mut bytes).map_err(|_| Error::Entropy)?;
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let n = (u32::from(chunk[0]) << 16)
                | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
                | u32::from(*chunk.get(2).unwrap_or(&0));
            for i in 0..chunk.len() + 1 {
                out.push(ALPHABET[((n >> (18 - i * 6)) & 63) as usize] as char);
            }
        }
        Ok(out)
    }
    fn send(
        &mut self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<HttpResponse, Error> {
        self.send_with_attempts(method, path, body, MAX_ATTEMPTS)
    }
    fn send_with_attempts(
        &mut self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        attempts: usize,
    ) -> Result<HttpResponse, Error> {
        let lifetime = self.config.signature_lifetime_seconds;
        self.send_as(Profile::Workload, lifetime, method, path, body, attempts)
    }
    fn send_as(
        &mut self,
        profile: Profile,
        lifetime: u64,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        attempts: usize,
    ) -> Result<HttpResponse, Error> {
        let url = format!("{}{path}", self.config.origin.as_str());
        for attempt in 0..attempts {
            let nonce = self.random_id()?;
            let created = self.clock.now();
            let expires = created.checked_add(lifetime).ok_or(Error::Invalid)?;
            let signed = self
                .key
                .sign_request_as(
                    profile,
                    &Request {
                        method: method.as_str(),
                        target_uri: &url,
                        body: body.as_deref(),
                        created,
                        expires,
                        nonce: &nonce,
                    },
                    SigningMode::Hedged,
                )
                .map_err(|_| Error::Signing)?;
            let mut headers = vec![
                ("Signature-Input".into(), signed.signature_input),
                ("Signature".into(), signed.signature),
            ];
            if let Some(digest) = signed.content_digest {
                headers.push(("Content-Digest".into(), digest));
                headers.push(("Content-Type".into(), "application/json".into()));
            }
            let request = HttpRequest {
                method,
                url: url.clone(),
                headers,
                body: body.clone(),
            };
            let result = self.transport.send(&request);
            match result {
                Err(_) if attempt + 1 < attempts => continue,
                Err(TransportError::NotSent) => return Err(Error::NotSent),
                Err(TransportError::Lost) => return Err(Error::Lost),
                Ok(response) => {
                    if response.body.len() > MAX_RESPONSE_BYTES {
                        return Err(Error::ResponseTooLarge);
                    }
                    if (300..400).contains(&response.status) {
                        return Err(Error::Redirect);
                    }
                    if response.status == 503 && attempt + 1 < attempts {
                        continue;
                    }
                    return Ok(response);
                }
            }
        }
        unreachable!()
    }
    pub fn delegation(&mut self) -> Result<crate::delegation::Catalog, Error> {
        let response = self.send_with_attempts(Method::Get, "/v1/delegation", None, 1)?;
        crate::delegation::Catalog::parse(wire::success(&response, 200)?)
    }
    pub fn permissions(&mut self) -> Result<Value, Error> {
        let response = self.send_with_attempts(Method::Get, "/v1/permissions", None, 1)?;
        let value = wire::success(&response, 200)?;
        value
            .get("permissions")
            .filter(|v| v.is_array())
            .cloned()
            .ok_or(Error::InvalidResponse)
    }
    /// Proposes a change for explicit Human acceptance in Console. Never retry:
    /// a lost response must not silently duplicate a proposal.
    pub fn propose_delegation(&mut self, change: &Value) -> Result<String, Error> {
        let body = change.to_string().into_bytes();
        let response = self.send_with_attempts(Method::Post, "/v1/delegation", Some(body), 1)?;
        let value = wire::success(&response, 202)?;
        value
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| crate::delegation::valid_id(id))
            .map(str::to_owned)
            .ok_or(Error::InvalidResponse)
    }
    pub fn session(&mut self) -> Result<SessionView, Error> {
        let response = self.send(Method::Get, "/v1/session", None)?;
        let value = wire::success(&response, 200)?;
        let session = wire::session(&value)?;
        if session.key_thumbprint.as_str() != self.key.key_id() {
            return Err(Error::SessionMismatch);
        }
        Ok(session)
    }
    pub fn logout(&mut self) -> Result<LogoutView, Error> {
        let response = self.send(Method::Post, "/v1/session/logout", Some(b"{}".to_vec()))?;
        wire::logout(&wire::success(&response, 200)?)
    }
    pub fn create_request(&mut self, submission: &Submission) -> Result<RequestView, Error> {
        let response = self.send(
            Method::Post,
            "/v1/requests",
            Some(submission.0.to_string().into_bytes()),
        )?;
        wire::request(&wire::success(&response, 201)?)
    }
    pub fn get_request(&mut self, id: &Id) -> Result<RequestView, Error> {
        let response = self.send(Method::Get, &format!("/v1/requests/{}", id.as_str()), None)?;
        wire::request(&wire::success(&response, 200)?)
    }
    pub fn cancel_request(&mut self, id: &Id) -> Result<RequestView, Error> {
        let response = self.send(
            Method::Post,
            &format!("/v1/requests/{}/cancel", id.as_str()),
            Some(b"{}".to_vec()),
        )?;
        if response.status == 409 {
            return self.get_request(id);
        }
        wire::request(&wire::success(&response, 200)?)
    }
    pub fn grant_status(&mut self, id: &Id) -> Result<GrantStatus, Error> {
        let response = self.send(Method::Get, &format!("/v1/grants/{}", id.as_str()), None)?;
        wire::grant(&wire::success(&response, 200)?)
    }
    pub fn acquire(&mut self, id: &Id, acquisition: &AcquisitionId) -> Result<Acquisition, Error> {
        let response = self.send(
            Method::Post,
            &format!("/v1/grants/{}/credentials", id.as_str()),
            Some(
                json!({"acquisitionId": acquisition.as_str()})
                    .to_string()
                    .into_bytes(),
            ),
        )?;
        if matches!(response.status, 409 | 502) && wire::is_json(&response) {
            let issuance = wire::issuance(&wire::json(&response)?)?;
            if issuance.acquisition_id != *acquisition {
                return Err(Error::InvalidResponse);
            }
            return Ok(Acquisition::Issuance(issuance));
        }
        wire::delivered(wire::success(&response, 201)?, self.clock.now())
    }
    pub fn report_revocation(
        &mut self,
        id: &Id,
        result: Revocation,
    ) -> Result<IssuanceView, Error> {
        let result = match result {
            Revocation::Confirmed => "confirmed",
            Revocation::Failed => "failed",
            Revocation::Unknown => "unknown",
        };
        let response = self.send(
            Method::Post,
            &format!("/v1/issuances/{}/revocation", id.as_str()),
            Some(json!({"result":result}).to_string().into_bytes()),
        )?;
        if response.status == 409 {
            // The caller owns the Grant ID and must reconcile grant_status explicitly.
            return Err(Error::Conflict);
        }
        wire::issuance(&wire::success(&response, 200)?)
    }
}
