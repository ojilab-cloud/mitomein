//! RSA signing through ring; no private-key diagnostics escape this boundary.
use ring::{
    rand::SystemRandom,
    signature::{RSA_PKCS1_SHA256, RsaKeyPair},
};
use rustls::pki_types::{PrivateKeyDer, pem::PemObject};
use zeroize::Zeroizing;

use super::ApiError;

pub struct AppKey {
    key: RsaKeyPair,
    pkcs8: Zeroizing<Vec<u8>>,
}
impl AppKey {
    pub fn from_pem(pem: &[u8]) -> Result<Self, ApiError> {
        if pem.len() > super::MAX_RESPONSE_BYTES {
            return Err(ApiError::Invalid);
        }
        let parsed = PrivateKeyDer::from_pem_slice(pem).map_err(|_| ApiError::Invalid)?;
        let pkcs8 = match parsed {
            PrivateKeyDer::Pkcs1(der) => wrap_pkcs1(der.secret_pkcs1_der()),
            PrivateKeyDer::Pkcs8(der) => Zeroizing::new(der.secret_pkcs8_der().to_vec()),
            _ => return Err(ApiError::Invalid),
        };
        let key = RsaKeyPair::from_pkcs8(&pkcs8).map_err(|_| ApiError::Invalid)?;
        Ok(Self { key, pkcs8 })
    }
    pub fn pkcs8_pem(&self) -> Zeroizing<String> {
        let encoded = Zeroizing::new(base64(&self.pkcs8, false));
        let mut pem = Zeroizing::new(String::from("-----BEGIN PRIVATE KEY-----\n"));
        for line in encoded.as_bytes().chunks(64) {
            // Base64 is ASCII.
            pem.push_str(std::str::from_utf8(line).expect("base64 ASCII"));
            pem.push('\n');
        }
        pem.push_str("-----END PRIVATE KEY-----\n");
        pem
    }
    pub fn jwt(&self, client_id: &str, now: u64) -> Result<Zeroizing<String>, ApiError> {
        if client_id.is_empty() || client_id.chars().any(char::is_control) {
            return Err(ApiError::Invalid);
        }
        let iat = now.checked_sub(60).ok_or(ApiError::Invalid)?;
        let exp = now.checked_add(540).ok_or(ApiError::Invalid)?;
        let payload = serde_json::json!({"iat":iat,"exp":exp,"iss":client_id});
        let mut jwt = Zeroizing::new(format!(
            "{}.{}",
            base64(b"{\"alg\":\"RS256\",\"typ\":\"JWT\"}", true),
            base64(payload.to_string().as_bytes(), true)
        ));
        let mut signature = Zeroizing::new(vec![0; self.key.public().modulus_len()]);
        self.key
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                jwt.as_bytes(),
                &mut signature,
            )
            .map_err(|_| ApiError::Invalid)?;
        jwt.push('.');
        jwt.push_str(&base64(&signature, true));
        Ok(jwt)
    }
}

fn der(tag: u8, bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(vec![tag]);
    if bytes.len() < 128 {
        out.push(bytes.len() as u8);
    } else {
        let length = bytes.len().to_be_bytes();
        let first = length
            .iter()
            .position(|b| *b != 0)
            .unwrap_or(length.len() - 1);
        out.push(0x80 | (length.len() - first) as u8);
        out.extend_from_slice(&length[first..]);
    }
    out.extend_from_slice(bytes);
    out
}
fn wrap_pkcs1(pkcs1: &[u8]) -> Zeroizing<Vec<u8>> {
    // PrivateKeyInfo version 0 and rsaEncryption with explicit NULL parameters.
    let mut fields = Zeroizing::new(vec![
        0x02, 0x01, 0x00, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
        0x01, 0x05, 0x00,
    ]);
    fields.extend_from_slice(&der(0x04, pkcs1));
    der(0x30, &fields)
}
fn base64(bytes: &[u8], url: bool) -> String {
    let alphabet = if url {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut result = String::new();
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i < chunk.len() + 1 {
                result.push(alphabet[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else if !url {
                result.push('=');
            }
        }
    }
    result
}
