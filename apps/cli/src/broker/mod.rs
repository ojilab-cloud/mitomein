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
fn base64url(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub use assertion::Submission;
pub struct BrokerConfig {
    pub origin: BrokerOrigin,
    pub signature_lifetime_seconds: u64,
}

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
}
