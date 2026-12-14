//! Versioned records over an opaque byte store. No filesystem or transport access.
use crate::broker::{BrokerOrigin, Id};
use mitomein_httpsig::SessionKey;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const MAX_RECORD_BYTES: usize = 4096;
const MAX_EXPIRY: u64 = 9_007_199_254_740_991;

/// No paths, input bytes, or remote text are retained in diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidRecord;
impl std::fmt::Display for InvalidRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid stored session")
    }
}
impl std::error::Error for InvalidRecord {}

#[derive(Clone, PartialEq, Eq)]
pub struct Binding {
    origin: BrokerOrigin,
    trust_anchors_sha256: [u8; 32],
}
impl Binding {
    /// Hash the exact PEM bytes used to construct the transport, not its path.
    pub fn new(origin: BrokerOrigin, trust_anchors: &[u8]) -> Result<Self, InvalidRecord> {
        if !(1..=2048).contains(&origin.as_str().len()) {
            return Err(InvalidRecord);
        }
        Ok(Self {
            origin,
            trust_anchors_sha256: Sha256::digest(trust_anchors).into(),
        })
    }
    pub fn origin(&self) -> &BrokerOrigin {
        &self.origin
    }
    pub fn matches(&self, other: &Self) -> bool {
        self == other
    }
}

/// Intentionally has no Debug or Clone implementation. Seed buffers are zeroized.
pub struct SessionRecord {
    seed: Zeroizing<[u8; 32]>,
    binding: Binding,
    expires_at: u64,
    key_thumbprint: Id,
    workload_session_id: String,
    human_session_id: String,
}
/// Restored signing material and validated metadata, with no Debug implementation.
pub struct StoredSession {
    pub key: SessionKey,
    pub binding: Binding,
    pub expires_at: u64,
    pub key_thumbprint: Id,
    pub workload_session_id: String,
    pub human_session_id: String,
}
fn valid_id(value: &str) -> bool {
    (1..=128).contains(&value.len()) && value.bytes().all(|b| (0x20..=0x7e).contains(&b))
}
impl SessionRecord {
    /// The login lifecycle must generate a fresh seed and retain it in a zeroizing
    /// buffer while pairing. SessionKey deliberately has no seed-export API.
    pub fn new(
        seed: Zeroizing<[u8; 32]>,
        binding: Binding,
        expires_at: u64,
        key_thumbprint: Id,
        workload_session_id: String,
        human_session_id: String,
    ) -> Result<Self, InvalidRecord> {
        if !(1..=MAX_EXPIRY).contains(&expires_at)
            || !valid_id(&workload_session_id)
            || !valid_id(&human_session_id)
            || SessionKey::from_seed(*seed).key_id() != key_thumbprint.as_str()
        {
            return Err(InvalidRecord);
        }
        Ok(Self {
            seed,
            binding,
            expires_at,
            key_thumbprint,
            workload_session_id,
            human_session_id,
        })
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    pub fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }
    pub fn binding(&self) -> &Binding {
        &self.binding
    }
    pub fn workload_session_id(&self) -> &str {
        &self.workload_session_id
    }
    pub fn human_session_id(&self) -> &str {
        &self.human_session_id
    }
    pub fn key_thumbprint(&self) -> &Id {
        &self.key_thumbprint
    }
    pub fn restore(self) -> StoredSession {
        StoredSession {
            key: SessionKey::from_seed(*self.seed),
            binding: self.binding,
            expires_at: self.expires_at,
            key_thumbprint: self.key_thumbprint,
            workload_session_id: self.workload_session_id,
            human_session_id: self.human_session_id,
        }
    }
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        // Reserve the maximum once so reallocations never leave seed copies behind.
        let mut out = Zeroizing::new(Vec::with_capacity(MAX_RECORD_BYTES));
        out.extend_from_slice(b"MTMS\x01");
        out.extend_from_slice(self.seed.as_ref());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out.extend_from_slice(self.key_thumbprint.as_str().as_bytes());
        for id in [&self.workload_session_id, &self.human_session_id] {
            out.push(id.len() as u8);
            out.extend_from_slice(id.as_bytes());
        }
        let origin = self.binding.origin.as_str().as_bytes();
        out.extend_from_slice(&(origin.len() as u16).to_be_bytes());
        out.extend_from_slice(origin);
        out.extend_from_slice(&self.binding.trust_anchors_sha256);
        out
    }
    /// Callers must also zeroize their input buffer after decoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, InvalidRecord> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(InvalidRecord);
        }
        let mut input = Input(bytes);
        if input.take(5)? != b"MTMS\x01" {
            return Err(InvalidRecord);
        }
        let mut seed = Zeroizing::new([0; 32]);
        seed.copy_from_slice(input.take(32)?);
        let expires_at = u64::from_be_bytes(input.take(8)?.try_into().map_err(|_| InvalidRecord)?);
        let thumbprint = Id::parse(input.text(43)?).map_err(|_| InvalidRecord)?;
        let workload_len = input.take(1)?[0] as usize;
        let workload = input.text(workload_len)?.to_owned();
        let human_len = input.take(1)?[0] as usize;
        let human = input.text(human_len)?.to_owned();
        let origin_len =
            u16::from_be_bytes(input.take(2)?.try_into().map_err(|_| InvalidRecord)?) as usize;
        if !(1..=2048).contains(&origin_len) {
            return Err(InvalidRecord);
        }
        let origin = BrokerOrigin::parse(input.text(origin_len)?).map_err(|_| InvalidRecord)?;
        let digest = input.take(32)?.try_into().map_err(|_| InvalidRecord)?;
        if !input.0.is_empty() {
            return Err(InvalidRecord);
        }
        Self::new(
            seed,
            Binding {
                origin,
                trust_anchors_sha256: digest,
            },
            expires_at,
            thumbprint,
            workload,
            human,
        )
    }
}
struct Input<'a>(&'a [u8]);
impl<'a> Input<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], InvalidRecord> {
        if self.0.len() < len {
            return Err(InvalidRecord);
        }
        let (value, rest) = self.0.split_at(len);
        self.0 = rest;
        Ok(value)
    }
    fn text(&mut self, len: usize) -> Result<&'a str, InvalidRecord> {
        std::str::from_utf8(self.take(len)?).map_err(|_| InvalidRecord)
    }
}
