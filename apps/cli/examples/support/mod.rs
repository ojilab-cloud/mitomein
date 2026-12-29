//! Shared by the test-only guest drivers. The harness names a synthetic target.
use base64::{Engine, prelude::BASE64_STANDARD};
use mitomein::{
    broker::BrokerOrigin,
    broker::transport::HttpRequest,
    guest_fetch::{FetchTarget, signed_request},
};
use serde_json::{Value, json};
use std::path::PathBuf;

/// The signed request for the harness pipe, or None if the target is refused.
pub fn signed(input: &Value) -> Option<Value> {
    let text = |name: &str| input[name].as_str().expect("harness text");
    let number = |name: &str| input[name].as_u64().expect("harness number");
    let origin = BrokerOrigin::parse(text("origin")).ok()?;
    let signed = signed_request(
        &PathBuf::from(text("storeDir")),
        &FetchTarget {
            origin: &origin,
            human: text("human"),
            host: text("host"),
            guest: text("guest"),
            workload: text("workload"),
            repository_id: number("repositoryId"),
            ttl_seconds: number("ttl"),
            challenge: text("challenge"),
            challenge_expires_at: number("challengeExpiresAt"),
        },
        number("now"),
    )
    .ok()?;
    Some(piped(signed))
}

pub fn piped(signed: HttpRequest) -> Value {
    json!({
        "method": signed.method.as_str(),
        "url": signed.url,
        "headers": signed.headers,
        "body": BASE64_STANDARD.encode(signed.body.expect("POST body")),
    })
}
