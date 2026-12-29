//! Test-only pipe adapter for scripts/lib/guest-trial.mjs and its checks: signs a
//! challenge request when a permit is named, otherwise a fetch request. Never use
//! this example with a real guest key; it does not send anything.
#[cfg(target_os = "linux")]
mod support;

#[cfg(target_os = "linux")]
use serde_json::Value;

#[cfg(target_os = "linux")]
fn challenge(input: &Value, permit: &str) -> Option<Value> {
    use mitomein::{
        broker::BrokerOrigin,
        guest_fetch::{ChallengeTarget, signed_challenge_request},
    };
    let text = |name: &str| input[name].as_str().expect("harness text");
    let target = ChallengeTarget {
        origin: &BrokerOrigin::parse(text("origin")).ok()?,
        permit,
        human: text("human"),
        host: text("host"),
        guest: text("guest"),
    };
    let now = input["now"].as_u64().expect("harness number");
    signed_challenge_request(text("storeDir").as_ref(), &target, now)
        .ok()
        .map(support::piped)
}

#[cfg(target_os = "linux")]
fn main() {
    use std::io::IsTerminal;

    assert!(
        !std::io::stdout().is_terminal(),
        "signed output is only for the harness pipe"
    );
    let input: Value = serde_json::from_reader(std::io::stdin()).expect("harness JSON");
    let signed = match input["permit"].as_str() {
        Some(permit) => challenge(&input, permit),
        None => support::signed(&input),
    };
    let Some(signed) = signed else {
        std::process::exit(2);
    };
    println!("{signed}");
}

#[cfg(not(target_os = "linux"))]
fn main() {}
