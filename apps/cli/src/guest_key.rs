//! Explicit Linux user guest identity. No login, transport, or registration.
use crate::runtime_store::RuntimeStore;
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

/// Read only existing identity material; never create or repair a key.
pub fn show(path: &Path) -> Result<serde_json::Value, Error> {
    let store = RuntimeStore::open_guest(path).map_err(|_| Error)?;
    let snapshot = store.read(NAME).map_err(|_| Error)?.ok_or(Error)?;
    Ok(GuestKeyRecord::decode(snapshot.as_bytes())?.public_information())
}
