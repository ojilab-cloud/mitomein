#![cfg(target_os = "linux")]
//! What is accepted from the host stream and from the Broker's single response.
//! No Broker, provider, or Hyper-V host is involved or imitated beyond these bytes.
use mitomein::{
    broker::transport::{HttpResponse, TransportError},
    guest_credentials::{Acquisition, issued},
    host_evidence::{Unavailable, exchange},
};
use socket2::Socket;
use std::{
    io::{Read, Write},
    net::Shutdown,
    os::{fd::OwnedFd, unix::net::UnixStream},
    thread,
    time::{Duration, Instant},
};

const NOW: u64 = 1_800_000_000;
const ID: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

const ACCEPTED: [u8; 32] = [0xa1; 32];
const SIGNED: [u8; 32] = [0x5e; 32];

fn request() -> Vec<u8> {
    let mut request = b"mitomein-hyperv-guest-use-request-v2\n".to_vec();
    request.extend_from_slice(&ACCEPTED);
    request.extend_from_slice(b"\0\0\0\0\0\0\x01\x02\0\x02{}");
    request
}

/// A host that sends the second nonce only after the whole request.
fn answer(response: Vec<u8>) -> Result<(String, String), Unavailable> {
    let (guest, mut host) = UnixStream::pair().unwrap();
    let peer = thread::spawn(move || {
        host.write_all(&ACCEPTED).unwrap();
        let mut received = vec![0; request().len()];
        host.read_exact(&mut received).unwrap();
        assert_eq!(received, request());
        host.write_all(&SIGNED).unwrap();
        let mut rest = Vec::new();
        host.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, SIGNED);
        host.write_all(&response).unwrap();
    });
    let socket = Socket::from(OwnedFd::from(guest));
    let result = exchange(&socket, b"{}", 0x0102, Duration::from_secs(5));
    drop(socket);
    peer.join().unwrap();
    result.map(|e| e.header())
}

fn frame(length: u16, rest: usize) -> Vec<u8> {
    let mut frame = b"mitomein-hyperv-guest-use-response-v2\n".to_vec();
    frame.extend_from_slice(&length.to_be_bytes());
    frame.resize(frame.len() + rest, 0);
    frame
}

#[test]
fn only_a_complete_host_response_becomes_evidence() {
    let (name, value) = answer(frame(3, 3 + 64)).unwrap();
    assert_eq!(name, "Mitomein-Host-Evidence");
    assert_eq!(value, format!("AAAA.{}", "A".repeat(86)));
    assert!(answer(frame(2048, 2048 + 64)).is_ok());

    let mut other_version = frame(3, 3 + 64);
    other_version[36] = b'1';
    for refused in [
        Vec::new(),
        frame(3, 3 + 63),
        frame(3, 3 + 65),
        frame(0, 64),
        frame(2049, 2049 + 64),
        other_version,
    ] {
        assert_eq!(answer(refused), Err(Unavailable));
    }
}

#[test]
fn an_incomplete_nonce_is_not_answered() {
    for (sent, answered) in [
        (ACCEPTED[..31].to_vec(), Vec::new()),
        ([&ACCEPTED[..], &SIGNED[..31]].concat(), request()),
    ] {
        let (guest, mut host) = UnixStream::pair().unwrap();
        host.write_all(&sent).unwrap();
        host.shutdown(Shutdown::Write).unwrap();
        let socket = Socket::from(OwnedFd::from(guest));
        let result = exchange(&socket, b"{}", 0x0102, Duration::from_secs(5));
        assert_eq!(result, Err(Unavailable));
        drop(socket);
        let mut received = Vec::new();
        host.read_to_end(&mut received).unwrap();
        assert_eq!(received, answered);
    }
}

#[test]
fn a_host_that_trickles_cannot_extend_the_limit() {
    // Within the first nonce, and within the response.
    for prefix in [Vec::new(), [ACCEPTED, SIGNED].concat()] {
        let (guest, mut host) = UnixStream::pair().unwrap();
        thread::spawn(move || {
            host.write_all(&prefix).unwrap();
            while host.write_all(b"m").is_ok() {
                thread::sleep(Duration::from_millis(20));
            }
        });
        let started = Instant::now();
        let socket = Socket::from(OwnedFd::from(guest));
        let result = exchange(&socket, b"{}", NOW, Duration::from_millis(200));
        assert!(result.is_err());
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}

fn response(status: u16, content_type: &str, body: &str) -> Result<HttpResponse, TransportError> {
    Ok(HttpResponse {
        status,
        content_type: Some(content_type.into()),
        retry_after_seconds: None,
        body: body.as_bytes().to_vec().into(),
    })
}

#[test]
fn only_the_brokers_own_statement_rules_out_an_issuance() {
    let refusal = r#"{"issuance":"not-requested"}"#;
    let json = "application/json";
    let result = |response| issued(response, NOW).unwrap_err();
    assert_eq!(
        result(response(400, json, refusal)),
        Acquisition::NotRequested
    );
    let confirmation = r#"{"issuance":"confirmation-required"}"#;
    assert_eq!(
        result(response(403, json, confirmation)),
        Acquisition::ConfirmationRequired
    );
    assert_eq!(result(Err(TransportError::NotSent)), Acquisition::NotSent);
    for unknown in [
        Err(TransportError::Lost),
        response(400, "text/html", refusal),
        response(401, json, refusal),
        response(409, json, refusal),
        response(
            403,
            "application/problem+json",
            r#"{"status":403,"title":"Forbidden"}"#,
        ),
        response(400, json, r#"{"issuance":"withheld"}"#),
        response(400, json, confirmation),
        response(403, json, refusal),
        response(403, "text/html", confirmation),
        response(503, json, refusal),
        response(200, json, refusal),
        response(201, json, refusal),
        response(201, json, "{"),
    ] {
        assert_eq!(result(unknown), Acquisition::Unknown);
    }
}

#[test]
fn a_readable_token_is_kept_for_revocation_but_used_only_as_specified() {
    let end = NOW + 3600;
    let body = |id: &str, target: &str, end: &str, extra: &str| {
        format!(
            r#"{{"issuanceId":"{id}","token":"synthetic","expiresAt":{end},"revocation":{{"target":"{target}"}}{extra}}}"#
        )
    };
    let target = "github-installation-access-token";
    let end_text = end.to_string();
    let valid = issued(
        response(201, "application/json", &body(ID, target, &end_text, "")),
        NOW,
    )
    .unwrap();
    assert_eq!(valid.acquired.usable_until(), Some(end));
    assert_eq!(valid.issuance.unwrap().as_str(), ID);

    for (content_type, body, reportable) in [
        ("application/json", body(ID, target, "null", ""), true),
        (
            "application/json",
            body(ID, target, &NOW.to_string(), ""),
            true,
        ),
        (
            "application/json",
            body(ID, "https://attacker.example", &end_text, ""),
            true,
        ),
        (
            "application/json",
            body(ID, target, &end_text, r#","extra":1"#),
            true,
        ),
        ("text/plain", body(ID, target, &end_text, ""), true),
        (
            "application/json",
            body("short", target, &end_text, ""),
            false,
        ),
    ] {
        let kept = issued(response(201, content_type, &body), NOW).unwrap();
        assert_eq!(kept.acquired.usable_until(), None);
        assert_eq!(kept.issuance.is_some(), reportable);
    }
}
