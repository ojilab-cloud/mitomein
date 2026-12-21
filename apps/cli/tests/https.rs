//! Loopback TLS only. All keys in fixtures/tls are public synthetic test keys.
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use mitomein::broker::https::{HttpsConfig, HttpsConfigError, HttpsTransport, TrustAnchors};
use mitomein::broker::transport::{HttpRequest, Method, Transport, TransportError};
use mitomein::broker::{BrokerOrigin, MAX_RESPONSE_BYTES};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

const CA: &[u8] = include_bytes!("../../../fixtures/tls/ca.pem");
const OTHER_CA: &[u8] = include_bytes!("../../../fixtures/tls/unrelated-ca.pem");
const CERT: &[u8] = include_bytes!("../../../fixtures/tls/server.pem");
const EXPIRED: &[u8] = include_bytes!("../../../fixtures/tls/expired-server.pem");
const KEY: &[u8] = include_bytes!("../../../fixtures/tls/server-key.pem");

#[allow(deprecated)] // Single explicit ring provider, matching the production transport.
fn server(
    cert: &[u8],
    host: &str,
    response: Vec<u8>,
    pause: bool,
) -> (String, mpsc::Receiver<Vec<u8>>, thread::JoinHandle<()>) {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            CertificateDer::pem_slice_iter(cert)
                .collect::<Result<_, _>>()
                .unwrap(),
            PrivateKeyDer::from_pem_slice(KEY).unwrap(),
        )
        .unwrap();
    let listener = TcpListener::bind((host, 0)).unwrap();
    let origin = format!("https://{}", listener.local_addr().unwrap());
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut tls = rustls::StreamOwned::new(
            rustls::ServerConnection::new(Arc::new(config)).unwrap(),
            socket,
        );
        let mut request = Vec::new();
        let mut byte = [0];
        while tls.read_exact(&mut byte).is_ok() {
            request.push(byte[0]);
            if request.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        if !request.is_empty() {
            let text = String::from_utf8_lossy(&request);
            let length = text
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .map(str::to_owned)
                })
                .unwrap_or_default()
                .parse::<usize>()
                .unwrap_or(0);
            let offset = request.len();
            request.resize(offset + length, 0);
            tls.read_exact(&mut request[offset..]).unwrap();
        }
        tx.send(request).unwrap();
        if pause {
            thread::sleep(Duration::from_millis(1500));
        }
        let _ = tls.write_all(&response);
        let _ = tls.flush();
        // A deliberately incomplete large response must not need EOF to return.
        if response.len() > MAX_RESPONSE_BYTES {
            thread::sleep(Duration::from_millis(1500));
        }
    });
    (origin, rx, handle)
}
fn config(origin: &str, ca: &[u8]) -> HttpsConfig {
    HttpsConfig {
        origin: BrokerOrigin::parse(origin).unwrap(),
        trust_anchors: TrustAnchors::from_pem(ca).unwrap(),
        connect_timeout_seconds: 1,
        request_timeout_seconds: 1,
    }
}
fn request(origin: &str, method: Method) -> HttpRequest {
    HttpRequest {
        method,
        url: format!("{origin}/a%2Fb?literal=%2f&secret=query-secret"),
        headers: vec![("X-Signed".into(), "header-secret".into())],
        body: (method == Method::Post).then(|| b"body-secret\0\xff".to_vec()),
    }
}
fn response(extra: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/json\r\n{extra}\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    bytes
}
#[test]
fn exact_requests_and_responses() {
    for (method, body) in [
        (Method::Get, None),
        (Method::Delete, None),
        (Method::Post, Some(b"body-secret\0\xff".to_vec())),
        (Method::Post, Some(Vec::new())),
    ] {
        let (origin, rx, handle) = server(
            CERT,
            "127.0.0.1",
            response("Retry-After: 7\r\n", b"{\"ok\":true}"),
            false,
        );
        let origin = if method == Method::Get {
            origin.replacen("127.0.0.1", "localhost", 1)
        } else {
            origin
        };
        let mut transport = HttpsTransport::new(config(&origin, CA)).unwrap();
        let mut req = request(&origin, method);
        req.body = body;
        let result = transport.send(&req).unwrap();
        assert_eq!(result.status, 200);
        assert_eq!(result.content_type.as_deref(), Some("application/json"));
        assert_eq!(result.retry_after_seconds, Some(7));
        if method == Method::Delete {
            assert!(result.body.is_empty());
        } else {
            assert_eq!(&*result.body, b"{\"ok\":true}");
        }
        let raw = rx.recv().unwrap();
        let split = raw.windows(4).position(|v| v == b"\r\n\r\n").unwrap();
        assert_eq!(&raw[split + 4..], req.body.as_deref().unwrap_or_default());
        let head = String::from_utf8(raw[..split].to_vec()).unwrap();
        let lines: Vec<_> = head.lines().map(str::to_ascii_lowercase).collect();
        assert_eq!(
            lines[0],
            format!(
                "{} /a%2fb?literal=%2f&secret=query-secret http/1.1",
                method.as_str().to_ascii_lowercase()
            )
        );
        // Verify the case-sensitive request target separately: no URL normalization.
        assert_eq!(
            head.lines().next().unwrap(),
            format!(
                "{} /a%2Fb?literal=%2f&secret=query-secret HTTP/1.1",
                method.as_str()
            )
        );
        assert_eq!(
            lines.len(),
            if req.body.is_some() { 6 } else { 5 },
            "only supplied and explicitly allowed headers: {head}"
        );
        for expected in [
            format!("host: {}", origin.strip_prefix("https://").unwrap()),
            "x-signed: header-secret".into(),
            "accept-encoding: identity".into(),
            format!("user-agent: mitomein/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(lines.contains(&expected), "missing {expected}");
        }
        assert!(
            !lines
                .iter()
                .any(|line| line.starts_with("transfer-encoding:"))
        );
        match &req.body {
            Some(body) => assert!(lines.contains(&format!("content-length: {}", body.len()))),
            None => assert!(!lines.iter().any(|line| line.starts_with("content-length:"))),
        }
        handle.join().unwrap();
    }
}
#[test]
fn untrusted_expired_and_wrong_name_send_no_http_bytes() {
    for (cert, ca, host) in [
        (CERT, OTHER_CA, "127.0.0.1"),
        (EXPIRED, CA, "127.0.0.1"),
        (CERT, CA, "127.0.0.2"),
    ] {
        let (origin, rx, handle) = server(cert, host, vec![], false);
        let mut transport = HttpsTransport::new(config(&origin, ca)).unwrap();
        assert!(matches!(
            transport.send(&request(&origin, Method::Post)),
            Err(TransportError::NotSent)
        ));
        assert!(rx.recv().unwrap().is_empty());
        handle.join().unwrap();
    }
}
#[test]
fn redirects_are_returned_and_proxy_environment_is_ignored() {
    // Setting the subprocess environment avoids unsafe process-global mutation in
    // a multithreaded test runner, and exercises proxy discovery at Agent creation.
    if std::env::var_os("MITOMEIN_PROXY_TEST_CHILD").is_none() {
        assert!(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "redirects_are_returned_and_proxy_environment_is_ignored"
                ])
                .env("MITOMEIN_PROXY_TEST_CHILD", "1")
                .env("HTTP_PROXY", "http://127.0.0.1:1")
                .env("HTTPS_PROXY", "http://127.0.0.1:1")
                .env("ALL_PROXY", "http://127.0.0.1:1")
                .env("http_proxy", "http://127.0.0.1:1")
                .env("https_proxy", "http://127.0.0.1:1")
                .env("NO_PROXY", "")
                .env("no_proxy", "")
                .status()
                .unwrap()
                .success()
        );
        return;
    }
    for (status, method) in [301, 302, 303, 307, 308]
        .into_iter()
        .flat_map(|status| [Method::Post, Method::Delete].map(|method| (status, method)))
    {
        let raw = format!("HTTP/1.1 {status} Redirect\r\nLocation: https://127.0.0.1:1/never\r\nContent-Length: 0\r\n\r\n").into_bytes();
        let (origin, rx, handle) = server(CERT, "127.0.0.1", raw, false);
        let mut transport = HttpsTransport::new(config(&origin, CA)).unwrap();
        assert_eq!(
            transport.send(&request(&origin, method)).unwrap().status,
            status
        );
        assert!(!rx.recv().unwrap().is_empty());
        handle.join().unwrap();
    }
}
#[test]
fn delete_uses_status_without_reading_a_truncated_provider_body() {
    let raw =
        b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 1000000\r\n\r\nuntrusted-secret".to_vec();
    let (origin, rx, handle) = server(CERT, "127.0.0.1", raw, false);
    let mut transport = HttpsTransport::new(config(&origin, CA)).unwrap();
    let result = transport.send(&request(&origin, Method::Delete)).unwrap();
    assert_eq!(result.status, 401);
    assert!(result.body.is_empty());
    assert!(!rx.recv().unwrap().is_empty());
    handle.join().unwrap();
}
#[test]
fn response_is_bounded_for_length_and_chunked_framing() {
    for chunked in [false, true] {
        let body = vec![b'x'; MAX_RESPONSE_BYTES + 100];
        let mut raw = if chunked {
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
                body.len() + 1000
            )
            .into_bytes()
        } else {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                body.len() + 1000
            )
            .into_bytes()
        };
        raw.extend_from_slice(&body);
        let (origin, rx, handle) = server(CERT, "127.0.0.1", raw, false);
        let mut transport = HttpsTransport::new(config(&origin, CA)).unwrap();
        let start = Instant::now();
        let result = transport.send(&request(&origin, Method::Get)).unwrap();
        assert_eq!(result.body.len(), MAX_RESPONSE_BYTES + 1);
        assert!(start.elapsed() < Duration::from_secs(1));
        rx.recv().unwrap();
        handle.join().unwrap();
    }
}
#[test]
fn retry_after_only_accepts_safe_delta_seconds() {
    for (value, expected) in [
        ("0", Some(0)),
        ("9007199254740991", Some(9_007_199_254_740_991)),
        ("9007199254740992", None),
        ("999999999999999999999999999", None),
        ("Wed, 21 Oct 2015 07:28:00 GMT", None),
        ("-1", None),
        ("+1", None),
        ("1.0", None),
        ("", None),
        ("1 2", None),
    ] {
        let (origin, rx, handle) = server(
            CERT,
            "127.0.0.1",
            response(&format!("Retry-After: {value}\r\n"), b""),
            false,
        );
        let mut transport = HttpsTransport::new(config(&origin, CA)).unwrap();
        assert_eq!(
            transport
                .send(&request(&origin, Method::Get))
                .unwrap()
                .retry_after_seconds,
            expected
        );
        rx.recv().unwrap();
        handle.join().unwrap();
    }
}
#[test]
fn timeout_after_request_is_lost_and_connection_refusal_is_not_sent() {
    let (origin, rx, handle) = server(CERT, "127.0.0.1", vec![], true);
    let mut transport = HttpsTransport::new(config(&origin, CA)).unwrap();
    assert!(matches!(
        transport.send(&request(&origin, Method::Get)),
        Err(TransportError::Lost)
    ));
    assert!(!rx.recv().unwrap().is_empty());
    handle.join().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("https://{}", listener.local_addr().unwrap());
    drop(listener);
    let mut transport = HttpsTransport::new(config(&origin, CA)).unwrap();
    assert!(matches!(
        transport.send(&request(&origin, Method::Get)),
        Err(TransportError::NotSent)
    ));
}
#[test]
fn tls_timeout_is_not_sent_and_truncated_http_body_is_lost() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("https://{}", listener.local_addr().unwrap());
    let peer = thread::spawn(move || {
        let (_socket, _) = listener.accept().unwrap();
        thread::sleep(Duration::from_millis(1500));
    });
    let mut transport = HttpsTransport::new(config(&origin, CA)).unwrap();
    assert!(matches!(
        transport.send(&request(&origin, Method::Post)),
        Err(TransportError::NotSent)
    ));
    peer.join().unwrap();

    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort".to_vec();
    let (origin, rx, handle) = server(CERT, "127.0.0.1", raw, false);
    let mut transport = HttpsTransport::new(config(&origin, CA)).unwrap();
    assert!(matches!(
        transport.send(&request(&origin, Method::Post)),
        Err(TransportError::Lost)
    ));
    assert!(!rx.recv().unwrap().is_empty());
    handle.join().unwrap();
}
#[test]
fn rejects_other_origins_before_connecting() {
    let mut transport = HttpsTransport::new(config("https://127.0.0.1:1", CA)).unwrap();
    for url in [
        "http://127.0.0.1:1/a",
        "https://127.0.0.1:2/a",
        "https://127.0.0.1:1.evil/a",
        "https://127.0.0.1:1@evil/a",
    ] {
        let mut req = request("https://127.0.0.1:1", Method::Get);
        req.url = url.into();
        assert!(matches!(transport.send(&req), Err(TransportError::NotSent)));
    }
}
#[test]
fn malformed_trust_and_invalid_timeouts_are_rejected_locally() {
    assert!(matches!(
        TrustAnchors::from_pem(b""),
        Err(HttpsConfigError::NoCertificate)
    ));
    assert!(matches!(
        TrustAnchors::from_pem(KEY),
        Err(HttpsConfigError::NoCertificate)
    ));
    assert!(matches!(
        TrustAnchors::from_pem(b"-----BEGIN CERTIFICATE-----\n!bad!\n-----END CERTIFICATE-----"),
        Err(HttpsConfigError::InvalidPem)
    ));
    assert!(matches!(
        TrustAnchors::from_pem(b"-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----"),
        Err(HttpsConfigError::Tls)
    ));
    for value in [0, u64::MAX] {
        let mut cfg = config("https://127.0.0.1:1", CA);
        cfg.connect_timeout_seconds = value;
        assert!(matches!(
            HttpsTransport::new(cfg),
            Err(HttpsConfigError::InvalidTimeout)
        ));
        let mut cfg = config("https://127.0.0.1:1", CA);
        cfg.request_timeout_seconds = value;
        assert!(matches!(
            HttpsTransport::new(cfg),
            Err(HttpsConfigError::InvalidTimeout)
        ));
    }
}
#[test]
fn failures_have_only_local_categories_and_never_remote_diagnostics() {
    // Even an embedding caller installing a logger cannot expose ureq headers,
    // request targets, or TLS library diagnostics through the log facade.
    assert_eq!(log::STATIC_MAX_LEVEL, log::LevelFilter::Off);
    let (origin, rx, handle) = server(
        CERT,
        "127.0.0.1",
        b"INVALID TLS-LIBRARY-SECRET\r\n".to_vec(),
        false,
    );
    let mut transport = HttpsTransport::new(config(&origin, CA)).unwrap();
    let error = transport
        .send(&request(&origin, Method::Post))
        .err()
        .unwrap();
    assert_eq!(format!("{error:?}"), "Lost");
    assert_eq!(format!("{:?}", HttpsConfigError::Tls), "Tls");
    rx.recv().unwrap();
    handle.join().unwrap();
}
