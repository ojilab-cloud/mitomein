//! Test-only JSON-lines adapter. Never use this example with real credentials.
use mitomein::{
    broker::{transport::*, *},
    exec::{Credential, ProcessResult, Revocation},
    flow::{self, FlowConfig, ProviderRevoker},
    report::summarize_flow,
};
use mitomein_httpsig::SessionKey;
use serde_json::{Value, json};
use std::io::{self, Write};
use zeroize::Zeroizing;

const TOKEN: &str = "synthetic-cli-workerd-private-token";
const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
fn encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..chunk.len() + 1 {
            out.push(ALPHABET[((n >> (18 - i * 6)) & 63) as usize] as char);
        }
    }
    out
}
fn decode(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut bits = 0_u32;
    let mut count = 0;
    for byte in text.bytes() {
        bits = (bits << 6) | ALPHABET.iter().position(|b| *b == byte).unwrap() as u32;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    assert_eq!(encode(&out), text);
    out
}
fn emit(value: Value) {
    println!("{value}");
    io::stdout().flush().unwrap();
}
fn receive() -> Value {
    let mut line = String::new();
    assert!(io::stdin().read_line(&mut line).unwrap() > 0);
    serde_json::from_str(&line).expect("invalid harness JSON")
}
struct Time(u64);
impl Clock for Time {
    fn now(&self) -> u64 {
        self.0
    }
}
struct Stdio;
impl Transport for Stdio {
    fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        emit(
            json!({"type":"http", "method":request.method.as_str(), "url":request.url,
            "headers":request.headers, "body":request.body.as_deref().map(encode)}),
        );
        let response = receive();
        if response["lost"] == true {
            return Err(TransportError::Lost);
        }
        let body = decode(response["body"].as_str().unwrap());
        assert!(body.len() <= MAX_RESPONSE_BYTES);
        Ok(HttpResponse {
            status: response["status"].as_u64().unwrap().try_into().unwrap(),
            content_type: response["contentType"].as_str().map(str::to_owned),
            body: Zeroizing::new(body),
        })
    }
}
struct NoSleep;
impl Sleep for NoSleep {
    fn sleep(&mut self, _: u64) {}
}
struct SyntheticRevoker(usize);
impl ProviderRevoker for SyntheticRevoker {
    fn revoke(&mut self, credential: &Credential) -> Revocation {
        assert_eq!(credential.expose(), TOKEN);
        self.0 += 1;
        // Synthetic confirmation only. No claim of a real GitHub revocation.
        Revocation::Confirmed
    }
}
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--child") {
        assert_eq!(std::env::var("GH_TOKEN").unwrap(), TOKEN);
        std::fs::write(&args[2], b"executed").unwrap();
        return;
    }
    // Published synthetic seed only. This is not a login or a seed storage mechanism.
    let key = SessionKey::from_seed([73; 32]);
    emit(
        json!({"type":"ready", "publicJwk":serde_json::from_str::<Value>(&key.public_jwk()).unwrap(), "keyId":key.key_id()}),
    );
    let config = receive();
    let mut client = BrokerClient::new(
        &key,
        Stdio,
        Time(config["now"].as_u64().unwrap()),
        SystemEntropy,
        BrokerConfig {
            origin: BrokerOrigin::parse(config["origin"].as_str().unwrap()).unwrap(),
            signature_lifetime_seconds: config["signatureLifetime"].as_u64().unwrap(),
        },
    )
    .unwrap();
    loop {
        let command = receive();
        let id = || Id::parse(command["id"].as_str().unwrap()).unwrap();
        let result = match command["op"].as_str().unwrap() {
            "exit" => break,
            "session" => format!("{:?}", client.session()),
            "create" => format!(
                "{:?}",
                client.create_request(&Submission::parse(command["submission"].clone()).unwrap())
            ),
            "get" => format!("{:?}", client.get_request(&id())),
            "cancel" => format!("{:?}", client.cancel_request(&id())),
            "grant" => format!("{:?}", client.grant_status(&id())),
            "acquire" => format!(
                "{:?}",
                client.acquire(
                    &id(),
                    &AcquisitionId::parse(command["acquisitionId"].as_str().unwrap()).unwrap()
                )
            ),
            "flow" => {
                let mut revoker = SyntheticRevoker(0);
                let parent_token = std::env::var_os("GH_TOKEN");
                let outcome = flow::run(
                    &mut client,
                    &Submission::parse(command["submission"].clone()).unwrap(),
                    std::env::current_exe().unwrap(),
                    ["--child", command["marker"].as_str().unwrap()],
                    &mut revoker,
                    &mut NoSleep,
                    FlowConfig {
                        approval_wait_seconds: 30,
                        poll_interval_seconds: 1,
                    },
                );
                assert_eq!(std::env::var_os("GH_TOKEN"), parent_token);
                if let Some(execution) = &outcome.execution {
                    assert!(
                        matches!(&execution.process, ProcessResult::Exited(status) if status.success())
                    );
                }
                emit(
                    json!({"type":"result", "started":outcome.execution.is_some(), "revokes":revoker.0,
                    "summary":summarize_flow(&outcome), "debug":format!("{outcome:?}")}),
                );
                continue;
            }
            _ => panic!("unknown harness operation"),
        };
        emit(json!({"type":"result", "debug":result}));
    }
}
