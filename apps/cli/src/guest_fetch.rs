//! The three requests a registered guest signs to read one private repository: a
//! challenge, one use, and the result of its own revocation. Nothing is sent here,
//! and no CLI Session is involved.
use crate::broker::{
    BrokerOrigin, Id,
    transport::{HttpRequest, Method},
};
use crate::exec::Revocation;
use crate::guest_key::{self, Error};
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use mitomein_httpsig::{Request, SigningMode};
use serde_json::{Value, json};
use std::path::Path;

// Distinct from the Broker trial paths and purposes, so that neither side accepts a
// signature made for the other.
const CHALLENGE_PATH: &str = "/v1/hyperv/challenges";
const CHALLENGE_PURPOSE: &str = "mitomein-hyperv-challenge-v1";
const PATH: &str = "/v1/hyperv/credentials";
const PURPOSE: &str = "mitomein-hyperv-request-v1";
const REVOCATION_PATH: &str = "/v1/hyperv/revocations";
const REVOCATION_PURPOSE: &str = "mitomein-hyperv-revocation-v1";
const MAX_SIGNATURE_SECONDS: u64 = 60;
pub(crate) const MAX_TTL_SECONDS: u64 = 3600;
pub(crate) const SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Request parameters. Scope beyond one repository's contents:read,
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

/// A signed use, before the host evidence for its exact body is attached.
pub struct SignedUse {
    pub request: HttpRequest,
    /// End of the signature, and so the latest useful end of the host evidence.
    pub expires: u64,
}

/// What this guest reports about the credential it received. The Broker records it as
/// the statement of this guest, not as its own confirmation.
pub struct RevocationTarget<'a> {
    pub origin: &'a BrokerOrigin,
    pub human: &'a str,
    pub host: &'a str,
    pub guest: &'a str,
    pub issuance: &'a Id,
    pub result: &'a Revocation,
}

/// Which permission and registrations a challenge is requested for. These select
/// Broker records; they are not evidence that any of them exists.
pub struct ChallengeTarget<'a> {
    pub origin: &'a BrokerOrigin,
    pub permit: &'a str,
    pub human: &'a str,
    pub host: &'a str,
    pub guest: &'a str,
}

/// Sign one challenge request with the existing guest key, never creating one.
/// The Broker accepts each signed request at most once: after a lost response,
/// sign a new one. Never log or persist the signed request.
pub fn signed_challenge_request(
    store_dir: &Path,
    target: &ChallengeTarget<'_>,
    now: u64,
) -> Result<HttpRequest, Error> {
    if ![target.permit, target.human, target.host, target.guest]
        .into_iter()
        .all(guest_key::is_identifier)
    {
        return Err(Error);
    }
    let body = json!({
        "purpose": CHALLENGE_PURPOSE,
        "permitId": target.permit,
        "humanId": target.human,
        "host": target.host,
        "guest": target.guest,
    });
    let expires = now.checked_add(MAX_SIGNATURE_SECONDS).ok_or(Error)?;
    signed_post(
        store_dir,
        target.origin,
        CHALLENGE_PATH,
        &body,
        now,
        expires,
    )
}

fn random_id() -> Result<String, Error> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| Error)?;
    Ok(BASE64_URL_SAFE_NO_PAD.encode(bytes))
}

/// Sign one direct read request with the existing guest key, never creating one.
/// The caller supplies the guest store and clock. The Broker independently checks
/// the signed interval and challenge. Never log or persist the signed request.
pub fn signed_request(
    store_dir: &Path,
    target: &FetchTarget<'_>,
    now: u64,
) -> Result<SignedUse, Error> {
    if !guest_key::is_challenge(target.challenge)
        || ![target.human, target.host, target.guest, target.workload]
            .into_iter()
            .all(guest_key::is_identifier)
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
    let body = json!({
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
    });
    signed_post(store_dir, target.origin, PATH, &body, now, expires)
        .map(|request| SignedUse { request, expires })
}

/// Sign one report with the existing guest key. The caller must already have the
/// result of its own request to the provider.
pub fn signed_revocation_report(
    store_dir: &Path,
    target: &RevocationTarget<'_>,
    now: u64,
) -> Result<HttpRequest, Error> {
    if ![target.human, target.host, target.guest]
        .into_iter()
        .all(guest_key::is_identifier)
    {
        return Err(Error);
    }
    let body = json!({
        "purpose": REVOCATION_PURPOSE,
        "humanId": target.human,
        "host": target.host,
        "guest": target.guest,
        "issuanceId": target.issuance.as_str(),
        "result": revocation_name(target.result),
    });
    let expires = now.checked_add(MAX_SIGNATURE_SECONDS).ok_or(Error)?;
    signed_post(
        store_dir,
        target.origin,
        REVOCATION_PATH,
        &body,
        now,
        expires,
    )
}

pub(crate) fn revocation_name(result: &Revocation) -> &'static str {
    match result {
        Revocation::Confirmed => "confirmed",
        Revocation::Failed => "failed",
        Revocation::Unknown => "unknown",
    }
}

/// Private, so callers cannot have an arbitrary body or path signed.
fn signed_post(
    store_dir: &Path,
    origin: &BrokerOrigin,
    path: &str,
    body: &Value,
    now: u64,
    expires: u64,
) -> Result<HttpRequest, Error> {
    // The Broker accepts only canonical JSON. serde_json's sorted maps, ASCII
    // strings, and safe integers produce the same bytes.
    let body = serde_json::to_vec(body).map_err(|_| Error)?;
    let url = format!("{}{path}", origin.as_str());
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
