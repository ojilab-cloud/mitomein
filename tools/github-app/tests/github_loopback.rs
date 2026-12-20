use mitomein::broker::transport::{Entropy, EntropyError};
use mitomein_github_app::github_app::{Loopback, Manifest, OrgLogin, WaitError};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

fn manifest() -> Manifest {
    Manifest::parse(br#"{"name":"test <script>&\"'","url":"https://example.test","hook_attributes":{"url":"https://example.test/hook","active":false},"default_permissions":{"contents":"read"}}"#).unwrap()
}

fn serve(
    loopback: Arc<Loopback>,
    duration: Duration,
    paste: Option<mpsc::Receiver<String>>,
) -> thread::JoinHandle<Result<zeroize::Zeroizing<String>, WaitError>> {
    thread::spawn(move || {
        loopback.wait_for_code(
            &OrgLogin::parse("Test-org").unwrap(),
            &manifest(),
            Instant::now() + duration,
            paste,
        )
    })
}

fn request(port: u16, path: &str, host: &str) -> String {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write!(stream, "GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n").unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

fn start_path(loopback: &Loopback) -> String {
    loopback
        .start_url()
        .strip_prefix(&format!("http://127.0.0.1:{}", loopback.local_port()))
        .unwrap()
        .into()
}

fn state(page: &str) -> &str {
    page.split_once("?state=")
        .unwrap()
        .1
        .split_once('"')
        .unwrap()
        .0
}

fn decode_html(input: &str) -> String {
    // Decode entities in a single pass, as an HTML attribute parser would.
    let mut output = String::new();
    let mut rest = input;
    while !rest.is_empty() {
        let mut matched = false;
        for (entity, character) in [
            ("&quot;", '"'),
            ("&#39;", '\''),
            ("&lt;", '<'),
            ("&gt;", '>'),
            ("&amp;", '&'),
        ] {
            if let Some(tail) = rest.strip_prefix(entity) {
                output.push(character);
                rest = tail;
                matched = true;
                break;
            }
        }
        if !matched {
            let character = rest.chars().next().unwrap();
            output.push(character);
            rest = &rest[character.len_utf8()..];
        }
    }
    output
}

#[test]
fn start_page_and_callback_enforce_host_token_state_and_close_listener() {
    let loopback = Arc::new(Loopback::bind(0).unwrap());
    let port = loopback.local_port();
    let host = format!("127.0.0.1:{port}");
    let worker = serve(loopback.clone(), Duration::from_secs(5), None);
    let path = start_path(&loopback);
    for bad_host in ["evil.test", "127.0.0.1", "localhost:1"] {
        assert!(request(port, &path, bad_host).starts_with("HTTP/1.1 421 "));
    }
    assert!(request(port, "/wrong", &host).starts_with("HTTP/1.1 404 "));
    let page = request(port, &path, &format!("localhost:{port}"));
    assert!(page.starts_with("HTTP/1.1 200 "));
    assert!(page.contains("Content-Security-Policy: default-src 'none'; form-action https://github.com; frame-ancestors 'none'\r\n"));
    assert!(page.contains("Cache-Control: no-store\r\n"));
    assert!(page.contains("Referrer-Policy: no-referrer\r\n"));
    assert!(!page.contains("<script"));
    let state = state(&page);
    assert_eq!(state.len(), 43);
    assert!(
        state
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    );
    let action = page
        .split_once("action=\"")
        .unwrap()
        .1
        .split_once('"')
        .unwrap()
        .0;
    assert_eq!(
        action,
        format!("https://github.com/organizations/Test-org/settings/apps/new?state={state}")
    );
    assert!(page.contains("<form method=\"post\""));
    let hidden = page
        .split_once("name=\"manifest\" value=\"")
        .unwrap()
        .1
        .split_once('"')
        .unwrap()
        .0;
    assert_eq!(
        decode_html(hidden),
        manifest().form_value(&loopback.redirect_url())
    );
    for query in [
        "code=synthetic&state=wrong".into(),
        "code=synthetic".into(),
        format!("state={state}"),
        format!("code=synthetic&state={state}&state={state}"),
        format!("code=synthetic&code=other&state={state}"),
        format!("code=bad%2Fcode&state={state}"),
        format!("code={}&state={state}", "a".repeat(129)),
        format!("code=synthetic&state={state}#fragment"),
        format!("code=&state={state}"),
        format!("code=%zz&state={state}"),
    ] {
        assert!(
            request(port, &format!("{path}/callback?{query}"), &host).starts_with("HTTP/1.1 400 ")
        );
    }
    let accepted = request(
        port,
        &format!("{path}/callback?code=synthetic_CODE-1&state={state}"),
        &host,
    );
    assert!(accepted.ends_with("OK"));
    assert_eq!(worker.join().unwrap().unwrap().as_str(), "synthetic_CODE-1");
    assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err());
    assert!(matches!(
        loopback.wait_for_code(
            &OrgLogin::parse("org").unwrap(),
            &manifest(),
            Instant::now() + Duration::from_millis(20),
            None
        ),
        Err(WaitError::Io)
    ));
}

#[test]
fn deadline_closes_idle_listener_and_incomplete_connections() {
    for connect in [false, true] {
        let loopback = Arc::new(Loopback::bind(0).unwrap());
        let start = Instant::now();
        let worker = serve(loopback.clone(), Duration::from_millis(150), None);
        let _stream = connect
            .then(|| TcpStream::connect((Ipv4Addr::LOCALHOST, loopback.local_port())).unwrap());
        assert!(matches!(worker.join().unwrap(), Err(WaitError::Timeout)));
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, loopback.local_port())).is_err());
    }
}

#[test]
fn pasted_urls_share_validation_and_work_during_an_incomplete_connection() {
    let loopback = Arc::new(Loopback::bind(0).unwrap());
    let port = loopback.local_port();
    let (sender, receiver) = mpsc::channel();
    let worker = serve(loopback.clone(), Duration::from_secs(5), Some(receiver));
    let page = request(port, &start_path(&loopback), &format!("127.0.0.1:{port}"));
    let state = state(&page);
    let _stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    for bad in [
        format!("{}?code=bad&state=wrong", loopback.redirect_url()),
        format!(
            "http://evil.test:{port}{}/callback?code=bad&state={state}",
            start_path(&loopback)
        ),
        format!(
            "http://127.0.0.1:{port}.evil.test{}/callback?code=bad&state={state}",
            start_path(&loopback)
        ),
    ] {
        sender.send(bad).unwrap();
    }
    sender
        .send(format!(
            "  {}?code=pasted&state={state}\n",
            loopback.redirect_url()
        ))
        .unwrap();
    assert_eq!(worker.join().unwrap().unwrap().as_str(), "pasted");
    assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err());
}

#[test]
fn incorrect_paste_does_not_finish_the_wait() {
    let loopback = Arc::new(Loopback::bind(0).unwrap());
    let (sender, receiver) = mpsc::channel();
    sender
        .send(format!("{}?code=bad&state=wrong", loopback.redirect_url()))
        .unwrap();
    let worker = serve(loopback, Duration::from_millis(100), Some(receiver));
    assert!(matches!(worker.join().unwrap(), Err(WaitError::Timeout)));
}

struct FixedEntropy;
impl Entropy for FixedEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> {
        bytes.fill(0xff);
        Ok(())
    }
}
struct FailedEntropy;
impl Entropy for FailedEntropy {
    fn fill(&mut self, _: &mut [u8]) -> Result<(), EntropyError> {
        Err(EntropyError)
    }
}

#[test]
fn entropy_is_injected_and_failure_has_no_fallback() {
    let loopback = Arc::new(Loopback::bind_with_entropy(0, &mut FixedEntropy).unwrap());
    assert_eq!(start_path(&loopback), format!("/{}8", "_".repeat(42)));
    let worker = serve(loopback.clone(), Duration::from_secs(3), None);
    let page = request(
        loopback.local_port(),
        &start_path(&loopback),
        &format!("127.0.0.1:{}", loopback.local_port()),
    );
    assert_eq!(state(&page), format!("{}8", "_".repeat(42)));
    request(
        loopback.local_port(),
        &format!(
            "{}/callback?code=ok&state={}",
            start_path(&loopback),
            state(&page)
        ),
        &format!("localhost:{}", loopback.local_port()),
    );
    assert!(worker.join().unwrap().is_ok());
    assert!(matches!(
        Loopback::bind_with_entropy(0, &mut FailedEntropy),
        Err(WaitError::Io)
    ));
}

#[test]
fn oversized_headers_are_bounded_and_do_not_stop_the_listener() {
    let loopback = Arc::new(Loopback::bind(0).unwrap());
    let worker = serve(loopback.clone(), Duration::from_secs(3), None);
    let port = loopback.local_port();
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let _ = stream.write_all(
        format!(
            "GET / HTTP/1.1\r\nHost: localhost:{port}\r\nX-Large: {}\r\n\r\n",
            "x".repeat(8192)
        )
        .as_bytes(),
    );
    let mut discarded = Vec::new();
    let _ = stream.read_to_end(&mut discarded);
    let page = request(port, &start_path(&loopback), &format!("localhost:{port}"));
    let callback = format!(
        "{}/callback?code=ok&state={}",
        start_path(&loopback),
        state(&page)
    );
    request(port, &callback, &format!("localhost:{port}"));
    assert_eq!(worker.join().unwrap().unwrap().as_str(), "ok");
}
