//! Shared by the test-only guest drivers. The harness names a synthetic target.
use mitomein::{
    broker::BrokerOrigin,
    broker::transport::HttpRequest,
    guest_fetch::{ChallengeTarget, FetchTarget, signed_challenge_request, signed_request},
};
use serde_json::Value;

fn text<'a>(input: &'a Value, name: &str) -> &'a str {
    input[name].as_str().expect("harness text")
}

fn number(input: &Value, name: &str) -> u64 {
    input[name].as_u64().expect("harness number")
}

/// The signed challenge request, or None if the target is refused.
pub fn challenge_request(input: &Value) -> Option<HttpRequest> {
    signed_challenge_request(
        text(input, "storeDir").as_ref(),
        &ChallengeTarget {
            origin: &BrokerOrigin::parse(text(input, "origin")).ok()?,
            permit: text(input, "permit"),
            human: text(input, "human"),
            host: text(input, "host"),
            guest: text(input, "guest"),
        },
        number(input, "now"),
    )
    .ok()
}

/// The signed fetch request, or None if the target is refused.
pub fn fetch_request(
    input: &Value,
    challenge: &str,
    challenge_expires_at: u64,
) -> Option<HttpRequest> {
    signed_request(
        text(input, "storeDir").as_ref(),
        &FetchTarget {
            origin: &BrokerOrigin::parse(text(input, "origin")).ok()?,
            human: text(input, "human"),
            host: text(input, "host"),
            guest: text(input, "guest"),
            workload: text(input, "workload"),
            repository_id: number(input, "repositoryId"),
            ttl_seconds: number(input, "ttl"),
            challenge,
            challenge_expires_at,
        },
        number(input, "now"),
    )
    .ok()
}
