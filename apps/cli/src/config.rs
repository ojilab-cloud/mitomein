//! Explicit invocation settings. Parsing performs no I/O and supplies no defaults.
use crate::broker::{BrokerConfig, BrokerOrigin, Submission, transport::Entropy};
use serde_json::{Map, Value};
use std::path::PathBuf;

const SAFE_INTEGER: u64 = 9_007_199_254_740_991;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    Invalid,
    Entropy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderRevocation {
    NotRequested,
    Recipient,
}

/// Parsed settings. The caller reads `trust_anchors_file` into `trust_anchors`
/// and validates it with TrustAnchors before establishing a session.
/// No PEM parser or transport policy is duplicated in this module.
pub struct RunConfig {
    pub provider_revocation: ProviderRevocation,
    pub broker_origin: BrokerOrigin,
    pub trust_anchors_file: PathBuf,
    pub trust_anchors: Vec<u8>,
    pub label: String,
    pub signature_lifetime_seconds: u64,
    pub connect_timeout_seconds: u64,
    pub request_timeout_seconds: u64,
    pub login_wait_seconds: u64,
    pub approval_wait_seconds: u64,
    pub approval_poll_interval_seconds: u64,
}
impl RunConfig {
    pub fn parse(json: &[u8]) -> Result<Self, ConfigError> {
        let value: Value = serde_json::from_slice(json).map_err(|_| ConfigError::Invalid)?;
        let o = value.as_object().ok_or(ConfigError::Invalid)?;
        if o.len() != 10 {
            return Err(ConfigError::Invalid);
        }
        let broker_origin =
            BrokerOrigin::parse(text(o, "brokerOrigin")?).map_err(|_| ConfigError::Invalid)?;
        let trust_anchors_file = PathBuf::from(text(o, "trustAnchorsFile")?);
        if !trust_anchors_file.is_absolute() {
            return Err(ConfigError::Invalid);
        }
        let label = text(o, "label")?;
        if label.is_empty()
            || label.len() > 64
            || !label.bytes().all(|b| (0x20..=0x7e).contains(&b))
        {
            return Err(ConfigError::Invalid);
        }
        let provider_revocation = match text(o, "providerRevocation")? {
            "not-requested" => ProviderRevocation::NotRequested,
            "recipient" => ProviderRevocation::Recipient,
            _ => return Err(ConfigError::Invalid),
        };
        Ok(Self {
            provider_revocation,
            broker_origin,
            trust_anchors_file,
            trust_anchors: Vec::new(),
            label: label.into(),
            signature_lifetime_seconds: number(o, "signatureLifetimeSeconds", 1)?,
            connect_timeout_seconds: number(o, "connectTimeoutSeconds", 1)?,
            request_timeout_seconds: number(o, "requestTimeoutSeconds", 1)?,
            login_wait_seconds: number(o, "loginWaitSeconds", 1)?,
            approval_wait_seconds: number(o, "approvalWaitSeconds", 0)?,
            approval_poll_interval_seconds: number(o, "approvalPollIntervalSeconds", 1)?,
        })
    }
    pub fn broker_config(&self) -> BrokerConfig {
        BrokerConfig {
            origin: self.broker_origin.clone(),
            signature_lifetime_seconds: self.signature_lifetime_seconds,
        }
    }
}
pub(crate) fn text<'a>(o: &'a Map<String, Value>, key: &str) -> Result<&'a str, ConfigError> {
    o.get(key)
        .and_then(Value::as_str)
        .ok_or(ConfigError::Invalid)
}
pub(crate) fn number(o: &Map<String, Value>, key: &str, min: u64) -> Result<u64, ConfigError> {
    o.get(key)
        .and_then(Value::as_u64)
        .filter(|n| (min..=SAFE_INTEGER).contains(n))
        .ok_or(ConfigError::Invalid)
}

pub fn request_body(json: &[u8], entropy: &mut impl Entropy) -> Result<Submission, ConfigError> {
    let mut value: Value = serde_json::from_slice(json).map_err(|_| ConfigError::Invalid)?;
    let o = value.as_object_mut().ok_or(ConfigError::Invalid)?;
    if o.len() != 4
        || !["intent", "environment", "github", "grantDurationSeconds"]
            .iter()
            .all(|k| o.contains_key(*k))
    {
        return Err(ConfigError::Invalid);
    }
    // Validate the supplied request before consuming entropy.
    o.insert("idempotencyKey".into(), Value::String("validation".into()));
    Submission::parse(value.clone()).map_err(|_| ConfigError::Invalid)?;
    let mut bytes = [0u8; 16];
    entropy.fill(&mut bytes).map_err(|_| ConfigError::Entropy)?;
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut key = String::with_capacity(22);
    for chunk in bytes.chunks(3) {
        let n = ((chunk[0] as u32) << 16)
            | ((chunk.get(1).copied().unwrap_or(0) as u32) << 8)
            | chunk.get(2).copied().unwrap_or(0) as u32;
        for shift in [18, 12, 6, 0].into_iter().take(chunk.len() + 1) {
            key.push(ALPHABET[((n >> shift) & 63) as usize] as char);
        }
    }
    value["idempotencyKey"] = Value::String(key);
    Submission::parse(value).map_err(|_| ConfigError::Invalid)
}
