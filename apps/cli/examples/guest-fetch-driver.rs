//! Test-only pipe adapter for scripts/check-guest-fetch-request.mjs. Never use
//! this example with a real guest key; it does not send anything.
#[cfg(target_os = "linux")]
mod support;

#[cfg(target_os = "linux")]
fn main() {
    use std::io::IsTerminal;

    assert!(
        !std::io::stdout().is_terminal(),
        "signed output is only for the harness pipe"
    );
    let input = serde_json::from_reader(std::io::stdin()).expect("harness JSON");
    let Some(signed) = support::signed(&input) else {
        std::process::exit(2);
    };
    println!("{signed}");
}

#[cfg(not(target_os = "linux"))]
fn main() {}
