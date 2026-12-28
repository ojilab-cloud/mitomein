//! Explicit Linux user guest identity. No login, transport, or registration.
use crate::runtime_store::RuntimeStore;
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use mitomein_httpsig::SessionKey;
use std::path::Path;
use zeroize::Zeroizing;

const MAGIC: &[u8; 5] = b"MTGK\x01";
const RECORD_LEN: usize = 5 + 4 + 32 + 43;
const NAME: &str = "identity";

/// Diagnostics never retain paths or secret input.
#[derive(Debug)]
pub struct Error;
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "Guest key unavailable, unsafe, invalid, or already initialized; no key was replaced.",
        )
    }
}
impl std::error::Error for Error {}

// Deliberately distinct from SessionRecord: no session IDs, Broker, or expiry.
struct GuestKeyRecord {
    uid: u32,
    seed: Zeroizing<[u8; 32]>,
}
impl GuestKeyRecord {
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(RECORD_LEN));
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&self.uid.to_be_bytes());
        bytes.extend_from_slice(self.seed.as_ref());
        bytes.extend_from_slice(SessionKey::from_seed(*self.seed).key_id().as_bytes());
        bytes
    }
    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != RECORD_LEN || &bytes[..5] != MAGIC {
            return Err(Error);
        }
        let uid = u32::from_be_bytes(bytes[5..9].try_into().map_err(|_| Error)?);
        if uid != rustix::process::geteuid().as_raw() {
            return Err(Error);
        }
        let mut seed = Zeroizing::new([0; 32]);
        seed.copy_from_slice(&bytes[9..41]);
        if SessionKey::from_seed(*seed).key_id().as_bytes() != &bytes[41..] {
            return Err(Error);
        }
        Ok(Self { uid, seed })
    }
    fn public_information(&self) -> serde_json::Value {
        let key = SessionKey::from_seed(*self.seed);
        serde_json::json!({
            "uid": self.uid,
            "publicJwk": serde_json::from_str::<serde_json::Value>(&key.public_jwk())
                .expect("SessionKey public JWK"),
            "thumbprint": key.key_id(),
        })
    }
}

/// Initialize only when absent. A failed durable write may have committed;
/// use show to inspect it, never infer absence or automatically generate again.
pub fn initialize(path: &Path) -> Result<serde_json::Value, Error> {
    let store = RuntimeStore::open_guest(path).map_err(|_| Error)?;
    let lock = store.try_lock(NAME).map_err(|_| Error)?;
    if lock.read().map_err(|_| Error)?.is_some() {
        return Err(Error);
    }
    let mut seed = Zeroizing::new([0; 32]);
    getrandom::fill(seed.as_mut()).map_err(|_| Error)?;
    let record = GuestKeyRecord {
        uid: rustix::process::geteuid().as_raw(),
        seed,
    };
    lock.create(&record.encode()).map_err(|_| Error)?;
    // Report the persisted identity rather than merely the generated candidate.
    show(path)
}

/// Sign only a bounded, registration-specific challenge using an existing key.
/// Success proves key possession, not Human approval or a host-observed VM/UID.
pub fn registration_pop(path: &Path, input: &[u8], now: u64) -> Result<serde_json::Value, Error> {
    use crate::broker::BrokerOrigin;
    use mitomein_httpsig::SigningMode;
    use serde_json::{Value, json};
    if input.len() > 4096 || rustix::process::getuid() != rustix::process::geteuid() {
        return Err(Error);
    }
    let value: Value = serde_json::from_slice(input).map_err(|_| Error)?;
    let object = value.as_object().ok_or(Error)?;
    let fields = [
        "brokerOrigin",
        "challenge",
        "issuedAt",
        "expiresAt",
        "host",
        "vm",
        "workload",
    ];
    if object.len() != fields.len() || !fields.iter().all(|field| object.contains_key(*field)) {
        return Err(Error);
    }
    let text = |field: &str| object[field].as_str().ok_or(Error);
    let origin = BrokerOrigin::parse(text("brokerOrigin")?).map_err(|_| Error)?;
    let challenge = text("challenge")?;
    let decoded = BASE64_URL_SAFE_NO_PAD
        .decode(challenge)
        .map_err(|_| Error)?;
    if decoded.len() != 32 || BASE64_URL_SAFE_NO_PAD.encode(decoded) != challenge {
        return Err(Error);
    }
    let issued = object["issuedAt"].as_u64().ok_or(Error)?;
    let expires = object["expiresAt"].as_u64().ok_or(Error)?;
    if issued > now
        || expires <= now
        || expires <= issued
        || expires - issued > 300
        || expires > 9_007_199_254_740_991
    {
        return Err(Error);
    }
    let host = text("host")?;
    let vm = text("vm")?;
    let workload = text("workload")?;
    for id in [host, vm, workload] {
        if id.is_empty() || id.len() > 256 || !id.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(Error);
        }
    }
    let store = RuntimeStore::open_guest(path).map_err(|_| Error)?;
    let snapshot = store.read(NAME).map_err(|_| Error)?.ok_or(Error)?;
    let record = GuestKeyRecord::decode(snapshot.as_bytes())?;
    let key = SessionKey::from_seed(*record.seed);
    // Fixed-position scalars avoid object-key interpretation differences across runtimes.
    let payload = serde_json::to_vec(&json!([
        "mitomein-hyperv-guest-registration-v1",
        origin.as_str(),
        challenge,
        issued,
        expires,
        host,
        vm,
        record.uid,
        workload,
        BASE64_URL_SAFE_NO_PAD.encode(key.public_key())
    ]))
    .map_err(|_| Error)?;
    let signature = key.sign(&payload, SigningMode::Hedged).map_err(|_| Error)?;
    Ok(json!({
        "payload": BASE64_URL_SAFE_NO_PAD.encode(payload),
        "signature": BASE64_URL_SAFE_NO_PAD.encode(signature),
        "uid": record.uid,
        "thumbprint": key.key_id()
    }))
}

/// Crate-private so that only purpose-specific builders, never callers with
/// arbitrary bytes, can sign with the guest identity.
pub(crate) fn signing_key(path: &Path) -> Result<SessionKey, Error> {
    if rustix::process::getuid() != rustix::process::geteuid() {
        return Err(Error);
    }
    let store = RuntimeStore::open_guest(path).map_err(|_| Error)?;
    let snapshot = store.read(NAME).map_err(|_| Error)?.ok_or(Error)?;
    let record = GuestKeyRecord::decode(snapshot.as_bytes())?;
    Ok(SessionKey::from_seed(*record.seed))
}

/// Read only existing identity material; never create or repair a key.
pub fn show(path: &Path) -> Result<serde_json::Value, Error> {
    let store = RuntimeStore::open_guest(path).map_err(|_| Error)?;
    let snapshot = store.read(NAME).map_err(|_| Error)?.ok_or(Error)?;
    Ok(GuestKeyRecord::decode(snapshot.as_bytes())?.public_information())
}
