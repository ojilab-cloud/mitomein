//! RFC 9421 request signing for the Mitomein ML-DSA-65 profile.
//!
//! This crate does not establish trust, persist keys, select lifetimes, or prevent replay.
//! The caller supplies timestamps and a fresh nonce; the Broker enforces their policy.
use base64::{
    Engine,
    prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD},
};
use fips204::{
    ml_dsa_65,
    traits::{KeyGen, SerDes, Signer, Verifier},
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Errors never include request contents, seeds, or authentication headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Entropy,
    InvalidRequest,
    Signing,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Entropy => "system entropy unavailable",
            Self::InvalidRequest => "invalid signing request",
            Self::Signing => "signing failed",
        })
    }
}
impl std::error::Error for Error {}

/// Session secret. No Debug, serialization, implicit cloning, or file persistence.
pub struct SessionKey {
    seed: Zeroizing<[u8; 32]>,
}

impl SessionKey {
    /// Obtain a fresh 32-byte seed from the OS; entropy errors have no fallback.
    pub fn generate() -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0; 32]);
        getrandom::fill(seed.as_mut()).map_err(|_| Error::Entropy)?;
        Ok(Self { seed })
    }

    /// Import a seed. The caller remains responsible for clearing its own copies.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            seed: Zeroizing::new(seed),
        }
    }

    pub fn public_key(&self) -> [u8; ml_dsa_65::PK_LEN] {
        ml_dsa_65::KG::keygen_from_seed(&self.seed).0.into_bytes()
    }

    /// The `pub` member of the public JWK.
    pub fn public_key_base64url(&self) -> String {
        BASE64_URL_SAFE_NO_PAD.encode(self.public_key())
    }

    /// RFC 9964 AKP, in RFC 7638 lexicographic member order.
    pub fn public_jwk(&self) -> String {
        format!(
            r#"{{"alg":"ML-DSA-65","kty":"AKP","pub":"{}"}}"#,
            self.public_key_base64url()
        )
    }

    pub fn key_id(&self) -> String {
        BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(self.public_jwk().as_bytes()))
    }

    /// Pure ML-DSA with the empty context mandated by C2SP httpsig-pq.
    /// Hedged signing uses OS randomness; deterministic signing is explicit.
    pub fn sign(&self, message: &[u8], mode: SigningMode) -> Result<Vec<u8>, Error> {
        let mut randomness = Zeroizing::new([0; 32]);
        if mode == SigningMode::Hedged {
            getrandom::fill(randomness.as_mut()).map_err(|_| Error::Entropy)?;
        }
        let (_, secret) = ml_dsa_65::KG::keygen_from_seed(&self.seed);
        secret
            .try_sign_with_seed(&randomness, message, &[])
            .map(|signature| signature.to_vec())
            .map_err(|_| Error::Signing)
    }

    pub fn sign_request(
        &self,
        request: &Request<'_>,
        mode: SigningMode,
    ) -> Result<SignedRequest, Error> {
        self.sign_request_as(Profile::Workload, request, mode)
    }

    pub fn sign_request_as(
        &self,
        profile: Profile,
        request: &Request<'_>,
        mode: SigningMode,
    ) -> Result<SignedRequest, Error> {
        let key_id = self.key_id();
        let prepared = request.prepare_as(profile, &key_id)?;
        let signature = self.sign(prepared.signature_base.as_bytes(), mode)?;
        Ok(SignedRequest {
            content_digest: prepared.content_digest,
            signature_input: format!("sig1={}", prepared.parameters),
            signature_base: prepared.signature_base,
            signature: format!("sig1=:{}:", BASE64_STANDARD.encode(signature)),
        })
    }
}

/// What a signature is for. The signed tag keeps one purpose from being accepted as another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// A request authenticated by a Workload Session.
    Workload,
    /// Proof of possession for presenting Delegation Assertions.
    DelegationPresentation,
}

impl Profile {
    fn tag(self) -> &'static str {
        match self {
            Self::Workload => "mitomein-v1",
            Self::DelegationPresentation => "mitomein-delegation-presentation-v1",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SigningMode {
    Hedged,
    Deterministic,
}

/// Only the supplied bytes are hashed. `Some(&[])` is an explicitly empty body.
pub fn content_digest(body: &[u8]) -> String {
    format!("sha-256=:{}:", BASE64_STANDARD.encode(Sha256::digest(body)))
}

/// General primitive for tests and interoperability, not a session authorization check.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(pk) = public_key.try_into() else {
        return false;
    };
    let Ok(sig) = signature.try_into() else {
        return false;
    };
    let Ok(key) = ml_dsa_65::PublicKey::try_from_bytes(pk) else {
        return false;
    };
    key.verify(message, sig, &[])
}

/// Values must describe the request actually sent, without subsequent URL rewriting.
/// No clock, lifetime, nonce, or destination is selected implicitly.
pub struct Request<'a> {
    pub method: &'a str,
    pub target_uri: &'a str,
    pub body: Option<&'a [u8]>,
    pub created: u64,
    pub expires: u64,
    pub nonce: &'a str,
}

pub struct PreparedRequest {
    pub content_digest: Option<String>,
    /// Inner list and parameters, without the dictionary label.
    pub parameters: String,
    pub signature_base: String,
}

pub struct SignedRequest {
    pub content_digest: Option<String>,
    pub signature_input: String,
    pub signature_base: String,
    pub signature: String,
}

impl Request<'_> {
    /// Construct the narrow profile, not a general RFC 9421 component interpreter.
    pub fn prepare(&self, key_id: &str) -> Result<PreparedRequest, Error> {
        self.prepare_as(Profile::Workload, key_id)
    }

    pub fn prepare_as(&self, profile: Profile, key_id: &str) -> Result<PreparedRequest, Error> {
        let url = url::Url::parse(self.target_uri).map_err(|_| Error::InvalidRequest)?;
        if self.method.is_empty()
            || !self
                .method
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b"!#$%&'*+-.^_`|~0123456789".contains(&b))
            || url.scheme() != "https"
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url.as_str() != self.target_uri
            || self.target_uri.bytes().any(|b| !b.is_ascii_graphic())
            || !valid_percent_encoding(self.target_uri)
            || self.created >= self.expires
            || self.expires > 999_999_999_999_999
            || self.nonce.is_empty()
            || key_id.is_empty()
            || (self.method == "POST" && self.body.is_none())
        {
            return Err(Error::InvalidRequest);
        }
        let nonce = sf_string(self.nonce)?;
        let key_id = sf_string(key_id)?;
        let digest = self.body.map(content_digest);
        let components = if digest.is_some() {
            "\"@method\" \"@target-uri\" \"content-digest\""
        } else {
            "\"@method\" \"@target-uri\""
        };
        let parameters = format!(
            "({components});created={};expires={};nonce={nonce};keyid={key_id};alg=\"ml-dsa-65\";tag=\"{}\"",
            self.created,
            self.expires,
            profile.tag()
        );
        let mut base = format!(
            "\"@method\": {}\n\"@target-uri\": {}\n",
            self.method, self.target_uri
        );
        if let Some(digest) = &digest {
            base.push_str(&format!("\"content-digest\": {digest}\n"));
        }
        base.push_str(&format!("\"@signature-params\": {parameters}"));
        Ok(PreparedRequest {
            content_digest: digest,
            parameters,
            signature_base: base,
        })
    }
}

fn valid_percent_encoding(uri: &str) -> bool {
    let bytes = uri.as_bytes();
    bytes.iter().enumerate().all(|(i, byte)| {
        *byte != b'%'
            || bytes
                .get(i + 1..i + 3)
                .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
    })
}

fn sf_string(value: &str) -> Result<String, Error> {
    if !value.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err(Error::InvalidRequest);
    }
    Ok(format!(
        "\"{}\"",
        value.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}
