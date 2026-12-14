use mitomein::loopback::LoopbackReceiver;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

const ID: &str = "iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii";
const CODE: &str = "ccccccccccccccccccccccccccccccccccccccccccc";

fn request(addr: SocketAddr, method: &str, target: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    write!(stream, "{method} {target} HTTP/1.1\r\nHost: {addr}\r\n\r\n").unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

#[test]
fn rejects_invalid_callbacks_then_returns_only_the_first_match() {
    let receiver = LoopbackReceiver::bind(Duration::from_secs(5)).unwrap();
    let addr = receiver.local_addr().unwrap();
    assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_ne!(addr.port(), 0);
    assert_eq!(
        receiver.redirect_uri().unwrap(),
        format!("http://127.0.0.1:{}/callback", addr.port())
    );
    let worker = thread::spawn(move || receiver.wait(ID).unwrap());
    let valid = format!("/callback?code={CODE}&login_id={ID}");
    let invalid = [
        valid.replace("/callback", "/other"),
        valid.replace("/callback", "/callback/"),
        format!("{valid}&code={CODE}"),
        format!("{valid}&login_id={ID}"),
        format!("/callback?code={CODE}"),
        format!("/callback?login_id={ID}"),
        format!("/callback?code=&login_id={ID}"),
        valid.replace(CODE, "short"),
        valid.replace(ID, "short"),
        valid.replace(CODE, &"!".repeat(43)),
        valid.replace(ID, &"!".repeat(43)),
        valid.replace(CODE, &"c".repeat(44)),
        valid.replace(ID, &"x".repeat(43)),
        format!("{valid}&other=value"),
        format!("{valid}#fragment"),
        valid.replace("code=", "%63ode="),
        valid.replace(CODE, &format!("%63{}", "c".repeat(42))),
        "/callback".to_owned(),
    ];
    for target in invalid {
        let response = request(addr, "GET", &target);
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "{target}: {response}"
        );
        assert!(response.contains("Cache-Control: no-store\r\n"));
        assert!(response.contains("Referrer-Policy: no-referrer\r\n"));
        assert!(!response.contains(CODE));
        assert!(!response.contains(ID));
    }
    assert!(request(addr, "POST", &valid).starts_with("HTTP/1.1 400"));
    let response = request(addr, "GET", &valid);
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(response.contains("Cache-Control: no-store\r\n"));
    assert!(response.contains("Referrer-Policy: no-referrer\r\n"));
    assert!(response.contains("Connection: close\r\n"));
    assert!(!response.contains(CODE));
    assert!(!response.contains(ID));
    let callback = worker.join().unwrap();
    assert_eq!(callback.code, CODE);
    assert_eq!(callback.login_id, ID);
    assert!(!format!("{callback:?}").contains(CODE));
    assert!(!format!("{callback:?}").contains(ID));
    assert!(TcpStream::connect(addr).is_err());
}

#[test]
fn accepts_query_parameters_in_either_order() {
    let receiver = LoopbackReceiver::bind(Duration::from_secs(2)).unwrap();
    let addr = receiver.local_addr().unwrap();
    let worker = thread::spawn(move || receiver.wait(ID).unwrap());
    assert!(
        request(addr, "GET", &format!("/callback?login_id={ID}&code={CODE}"))
            .starts_with("HTTP/1.1 200")
    );
    assert_eq!(worker.join().unwrap().code, CODE);
}

#[test]
fn wait_limit_closes_listener_without_a_callback() {
    let receiver = LoopbackReceiver::bind(Duration::from_millis(50)).unwrap();
    let addr = receiver.local_addr().unwrap();
    let start = Instant::now();
    assert_eq!(
        receiver.wait(ID).unwrap_err().kind(),
        std::io::ErrorKind::TimedOut
    );
    assert!(start.elapsed() < Duration::from_secs(1));
    assert!(TcpStream::connect(addr).is_err());
}

#[test]
fn incomplete_client_cannot_extend_wait_limit() {
    let receiver = LoopbackReceiver::bind(Duration::from_millis(50)).unwrap();
    let addr = receiver.local_addr().unwrap();
    let mut client = TcpStream::connect(addr).unwrap();
    write!(
        client,
        "GET /callback?code={CODE}&login_id={ID} HTTP/1.1\r\n"
    )
    .unwrap();
    let start = Instant::now();
    assert_eq!(
        receiver.wait(ID).unwrap_err().kind(),
        std::io::ErrorKind::TimedOut
    );
    assert!(start.elapsed() < Duration::from_secs(1));
    assert!(TcpStream::connect(addr).is_err());
}

#[test]
fn only_the_first_matching_request_is_returned_even_when_pipelined() {
    let receiver = LoopbackReceiver::bind(Duration::from_secs(2)).unwrap();
    let addr = receiver.local_addr().unwrap();
    let mut client = TcpStream::connect(addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let second_code = "s".repeat(43);
    write!(client, "GET /callback?code={CODE}&login_id={ID} HTTP/1.1\r\nHost: {addr}\r\n\r\nGET /callback?code={second_code}&login_id={ID} HTTP/1.1\r\nHost: {addr}\r\n\r\n").unwrap();
    let callback = receiver.wait(ID).unwrap();
    assert_eq!(callback.code, CODE);
    let mut response = String::new();
    // Closing after one callback may reset a connection with unread pipelined data.
    if let Err(error) = client.read_to_string(&mut response) {
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    }
    assert_eq!(response.matches("HTTP/1.1 200 OK").count(), 1);
    assert!(TcpStream::connect(addr).is_err());
}

fn assert_stalled_connection_does_not_consume_login(prefix: &[u8]) {
    let receiver = LoopbackReceiver::bind(Duration::from_secs(6)).unwrap();
    let addr = receiver.local_addr().unwrap();
    // Queue the stalled connection first, before the receiver accepts anything.
    let mut stalled = TcpStream::connect(addr).unwrap();
    stalled.write_all(prefix).unwrap();
    let mut valid = TcpStream::connect(addr).unwrap();
    valid
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        valid,
        "GET /callback?code={CODE}&login_id={ID} HTTP/1.1\r\nHost: {addr}\r\n\r\n"
    )
    .unwrap();
    let start = Instant::now();
    let worker = thread::spawn(move || receiver.wait(ID).unwrap());
    let mut response = String::new();
    valid.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
    let callback = worker.join().unwrap();
    assert_eq!(callback.code, CODE);
    assert_eq!(callback.login_id, ID);
    assert!(start.elapsed() < Duration::from_secs(5));
    assert!(TcpStream::connect(addr).is_err());
}

#[test]
fn idle_connection_is_closed_and_a_queued_valid_callback_succeeds() {
    assert_stalled_connection_does_not_consume_login(b"");
}

#[test]
fn bare_lf_request_is_closed_and_a_queued_valid_callback_succeeds() {
    let request = format!("GET /callback?code={CODE}&login_id={ID} HTTP/1.1\n\n");
    assert_stalled_connection_does_not_consume_login(request.as_bytes());
}

#[test]
fn wait_limit_includes_time_before_wait_is_called() {
    let receiver = LoopbackReceiver::bind(Duration::from_millis(10)).unwrap();
    thread::sleep(Duration::from_millis(20));
    assert_eq!(
        receiver.wait(ID).unwrap_err().kind(),
        std::io::ErrorKind::TimedOut
    );
}

#[test]
fn zero_wait_and_invalid_id_fail_closed() {
    let receiver = LoopbackReceiver::bind(Duration::ZERO).unwrap();
    assert_eq!(
        receiver.wait(ID).unwrap_err().kind(),
        std::io::ErrorKind::TimedOut
    );
    let receiver = LoopbackReceiver::bind(Duration::from_secs(1)).unwrap();
    let addr = receiver.local_addr().unwrap();
    let error = receiver.wait("invalid").unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(error.to_string(), "invalid login ID");
    assert!(TcpStream::connect(addr).is_err());
}
