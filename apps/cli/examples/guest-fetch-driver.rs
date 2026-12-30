//! Test-only pipe adapter for scripts/lib/guest-trial.mjs and its checks: signs a
//! challenge request when a permit is named, otherwise a fetch request. Never use
//! this example with a real guest key; it does not send anything.
#[cfg(target_os = "linux")]
mod support;

#[cfg(target_os = "linux")]
fn main() {
    use base64::{Engine, prelude::BASE64_STANDARD};
    use serde_json::{Value, json};
    use std::io::IsTerminal;

    assert!(
        !std::io::stdout().is_terminal(),
        "signed output is only for the harness pipe"
    );
    let input: Value = serde_json::from_reader(std::io::stdin()).expect("harness JSON");
    let signed = if input["permit"].is_string() {
        support::challenge_request(&input)
    } else {
        support::fetch_request(
            &input,
            input["challenge"].as_str().expect("harness text"),
            input["challengeExpiresAt"]
                .as_u64()
                .expect("harness number"),
        )
    };
    let Some(signed) = signed else {
        std::process::exit(2);
    };
    let piped = json!({
        "method": signed.method.as_str(),
        "url": signed.url,
        "headers": signed.headers,
        "body": BASE64_STANDARD.encode(signed.body.expect("POST body")),
    });
    println!("{piped}");
}

#[cfg(not(target_os = "linux"))]
fn main() {}
