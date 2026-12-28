//! Unconnected #98 trial: builds the signed request for a first private git fetch.
//! No command, transport, retry, or fallback uses it, and it needs no CLI Session.
use crate::broker::{
    BrokerOrigin,
    transport::{HttpRequest, Method},
};
use crate::guest_key::{self, Error};
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use mitomein_httpsig::{Request, SigningMode};
use serde_json::json;
use std::path::Path;

// Both values are owned by the Broker trial verifier; no deployed route accepts them.
const PATH: &str = "/__trial/hyperv/request";
const PURPOSE: &str = "mitomein-hyperv-request-trial-v1";
const MAX_SIGNATURE_SECONDS: u64 = 60;
const MAX_TTL_SECONDS: u64 = 3600;
const SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Everything a caller may choose. Scope beyond one repository's contents:read,
/// other recipients, proxy use, and redelegation have no representation here.
/// These are claims to be checked by the Broker, not evidence of registration.
pub struct FetchTarget<'a> {
    pub origin: &'a BrokerOrigin,
    pub human: &'a str,
    pub host: &'a str,
    pub guest: &'a str,
    /// The registered Workload is both delegatee and recipient.
    pub workload: &'a str,
    pub repository_id: u64,
    pub ttl_seconds: u64,
    pub challenge: &'a str,
    pub challenge_expires_at: u64,
}

fn random_id() -> Result<String, Error> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| Error)?;
    Ok(BASE64_URL_SAFE_NO_PAD.encode(bytes))
}

/// Sign one direct read request with the existing guest key, never creating one.
/// The result authorizes nothing by itself and must not be logged or persisted.
pub fn signed_request(
    store_dir: &Path,
    target: &FetchTarget<'_>,
    now: u64,
) -> Result<HttpRequest, Error> {
    let challenge = BASE64_URL_SAFE_NO_PAD
        .decode(target.challenge)
        .map_err(|_| Error)?;
    if challenge.len() != 32
        || ![target.human, target.host, target.guest, target.workload]
            .iter()
            .all(|id| (1..=256).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_graphic()))
        || !(1..=SAFE_INTEGER).contains(&target.repository_id)
        || !(1..=MAX_TTL_SECONDS).contains(&target.ttl_seconds)
        || target.challenge_expires_at <= now
    {
        return Err(Error);
    }
    let expires = now
        .checked_add(MAX_SIGNATURE_SECONDS)
        .ok_or(Error)?
        .min(target.challenge_expires_at);
    let resource = format!("github:repository:{}", target.repository_id);
    // The Broker accepts only canonical JSON. serde_json's sorted maps, ASCII
    // strings, and safe integers produce the same bytes.
    let body = serde_json::to_vec(&json!({
        "purpose": PURPOSE,
        "host": target.host,
        "guest": target.guest,
        "challenge": target.challenge,
        "operation": {
            "context": {
                "request": random_id()?,
                "delegator": { "kind": "human", "id": target.human },
                "delegatee": target.workload,
                "recipient": target.workload,
                "useMode": "direct",
            },
            // GitHub always adds metadata:read, so it must be requested explicitly.
            "permissions": [
                { "resource": resource, "operation": "github:contents:read" },
                { "resource": resource, "operation": "github:metadata:read" },
            ],
            "ttl": target.ttl_seconds,
            "redelegates": false,
            "parentId": null,
            "approvalId": null,
        },
    }))
    .map_err(|_| Error)?;
    let url = format!("{}{PATH}", target.origin.as_str());
    let nonce = random_id()?;
    let signed = guest_key::signing_key(store_dir)?
        .sign_request(
            &Request {
                method: Method::Post.as_str(),
                target_uri: &url,
                body: Some(&body),
                created: now,
                expires,
                nonce: &nonce,
            },
            SigningMode::Hedged,
        )
        .map_err(|_| Error)?;
    Ok(HttpRequest {
        method: Method::Post,
        url,
        headers: vec![
            ("Signature-Input".into(), signed.signature_input),
            ("Signature".into(), signed.signature),
            ("Content-Digest".into(), signed.content_digest.ok_or(Error)?),
            ("Content-Type".into(), "application/json".into()),
        ],
        body: Some(body),
    })
}
