//! Test-only JSON-lines adapter. Never use this example with real credentials.
use mitomein::broker::{transport::*, *};
use mitomein_httpsig::{Request, SessionKey, SigningMode};
use serde_json::{Value, json};
use std::io::{self, Write};
use std::{cell::Cell, rc::Rc};
use zeroize::Zeroizing;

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
struct Time(Rc<Cell<u64>>);
impl Clock for Time {
    fn now(&self) -> u64 {
        self.0.get()
    }
}
struct PairSleep(Rc<Cell<u64>>);
impl Sleep for PairSleep {
    fn sleep(&mut self, seconds: u64) {
        emit(json!({"type":"sleep", "seconds":seconds}));
        self.0.set(receive()["now"].as_u64().unwrap());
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
            retry_after_seconds: response["retryAfterSeconds"].as_u64(),
            body: Zeroizing::new(body),
        })
    }
}
// Test-only malformed exchanges still use real Rust signatures and transport.
fn exchange(key: &SessionKey, config: &Value, body: &Value) {
    let body = body.to_string().into_bytes();
    let url = format!(
        "{}{}",
        config["origin"].as_str().unwrap(),
        config["path"].as_str().unwrap()
    );
    let now = config["now"].as_u64().unwrap();
    let signed = key
        .sign_request(
            &Request {
                method: "POST",
                target_uri: &url,
                body: Some(&body),
                created: now,
                expires: now + 60,
                nonce: "synthetic-login-negative",
            },
            SigningMode::Hedged,
        )
        .unwrap();
    let request = HttpRequest {
        method: Method::Post,
        url,
        headers: vec![
            ("Content-Type".into(), "application/json".into()),
            ("Content-Digest".into(), signed.content_digest.unwrap()),
            ("Signature-Input".into(), signed.signature_input),
            ("Signature".into(), signed.signature),
        ],
        body: Some(body),
    };
    let response = Stdio.send(&request).unwrap();
    assert_eq!(response.status, config["expected"].as_u64().unwrap() as u16);
}
fn main() {
    // Fresh OS entropy; the duplicate key is confined to this negative-test driver.
    let mut seed = Zeroizing::new([0; 32]);
    getrandom::fill(seed.as_mut()).unwrap();
    let key = SessionKey::from_seed(*seed);
    emit(
        json!({"type":"ready", "publicJwk":serde_json::from_str::<Value>(&key.public_jwk()).unwrap(), "keyId":key.key_id()}),
    );
    let config = receive();
    let clock = Rc::new(Cell::new(config["now"].as_u64().unwrap()));
    let mut login = LoginClient::new(
        SessionKey::from_seed(*seed),
        Stdio,
        Time(clock.clone()),
        SystemEntropy,
        BrokerConfig {
            origin: BrokerOrigin::parse(config["origin"].as_str().unwrap()).unwrap(),
            signature_lifetime_seconds: config["signatureLifetime"].as_u64().unwrap(),
        },
    )
    .unwrap();
    let started = login.begin_login("synthetic SSH terminal").unwrap();
    assert_eq!(started.expires_at, config["now"].as_u64().unwrap() + 120);
    emit(json!({"type":"pairing", "url":started.verification_url,
        "loginId":started.login_id.as_str(), "confirmationCode":started.confirmation_code}));
    loop {
        let command = receive();
        if command["op"] == "redeem" {
            break;
        }
        assert_eq!(command["op"], "invalid");
        let mut exchange_config = config.clone();
        exchange_config["path"] = command["path"].clone();
        exchange_config["expected"] = command["expected"].clone();
        exchange_config["now"] = json!(clock.get());
        if command["wrongKey"] == true {
            exchange(
                &SessionKey::generate().unwrap(),
                &exchange_config,
                &command["body"],
            );
        } else {
            exchange(&key, &exchange_config, &command["body"]);
        }
        emit(json!({"type":"invalid-result"}));
    }
    let session = login
        .wait_for_session(60, &mut PairSleep(clock.clone()))
        .unwrap();
    assert!(matches!(session, LoginSession::Created { .. }));
    let key = login.into_key().unwrap();
    emit(json!({"type":"login-result", "debug":format!("{session:?}")}));
    let mut client = BrokerClient::new(
        &key,
        Stdio,
        Time(clock.clone()),
        SystemEntropy,
        BrokerConfig {
            origin: BrokerOrigin::parse(config["origin"].as_str().unwrap()).unwrap(),
            signature_lifetime_seconds: config["signatureLifetime"].as_u64().unwrap(),
        },
    )
    .unwrap();
    loop {
        let command = receive();
        let result = match command["op"].as_str().unwrap() {
            "exit" => break,
            "clock" => {
                assert!(command["now"].as_u64().unwrap() >= clock.get());
                clock.set(command["now"].as_u64().unwrap());
                "Ok(ClockAdvanced)".to_owned()
            }
            "session" => format!("{:?}", client.session()),
            "invalid" => {
                let mut exchange_config = config.clone();
                exchange_config["path"] = command["path"].clone();
                exchange_config["expected"] = command["expected"].clone();
                exchange_config["now"] = json!(clock.get());
                exchange(&key, &exchange_config, &command["body"]);
                "Ok(Rejected)".to_owned()
            }
            _ => panic!("unknown harness operation"),
        };
        emit(json!({"type":"result", "debug":result}));
    }
}
