//! Test-only pipe adapter for scripts/check-guest-fetch-request.mjs. Never use
//! this example with a real guest key; it does not send anything.
#[cfg(target_os = "linux")]
fn main() {
    use base64::{Engine, prelude::BASE64_STANDARD};
    use mitomein::{
        broker::BrokerOrigin,
        guest_fetch::{FetchTarget, signed_request},
    };
    use serde_json::{Value, json};
    use std::{io::IsTerminal, path::PathBuf};

    assert!(
        !std::io::stdout().is_terminal(),
        "signed output is only for the harness pipe"
    );
    let input: Value = serde_json::from_reader(std::io::stdin()).expect("harness JSON");
    let text = |name: &str| input[name].as_str().expect("harness text");
    let number = |name: &str| input[name].as_u64().expect("harness number");
    let signed = BrokerOrigin::parse(text("origin")).ok().and_then(|origin| {
        signed_request(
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
        .ok()
    });
    let Some(signed) = signed else {
        std::process::exit(2);
    };
    println!(
        "{}",
        json!({
            "method": signed.method.as_str(),
            "url": signed.url,
            "headers": signed.headers,
            "body": BASE64_STANDARD.encode(signed.body.expect("POST body")),
        })
    );
}

#[cfg(not(target_os = "linux"))]
fn main() {}
