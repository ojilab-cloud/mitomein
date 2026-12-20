use super::{Manifest, OrgLogin};
use mitomein::broker::transport::{Entropy, SystemEntropy};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::{Mutex, mpsc::Receiver};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const MAX_HEADER_BYTES: usize = 8 * 1024;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);
const TICK: Duration = Duration::from_millis(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitError {
    Timeout,
    Io,
}

/// One-shot loopback receiver. Tokens, state, and requests are never logged.
/// Taking the listener inside wait_for_code closes it on every return path,
/// even when the caller retains this object for its URLs.
pub struct Loopback {
    listener: Mutex<Option<TcpListener>>,
    port: u16,
    path_token: Zeroizing<String>,
    state: Zeroizing<String>,
}

impl Loopback {
    pub fn bind(port: u16) -> Result<Self, WaitError> {
        Self::bind_with_entropy(port, &mut SystemEntropy)
    }

    pub fn bind_with_entropy(port: u16, entropy: &mut impl Entropy) -> Result<Self, WaitError> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).map_err(|_| WaitError::Io)?;
        listener.set_nonblocking(true).map_err(|_| WaitError::Io)?;
        let port = listener.local_addr().map_err(|_| WaitError::Io)?.port();
        let path_token = random_token(entropy)?;
        let state = random_token(entropy)?;
        Ok(Self {
            listener: Mutex::new(Some(listener)),
            port,
            path_token,
            state,
        })
    }

    pub fn local_port(&self) -> u16 {
        self.port
    }

    pub fn start_url(&self) -> String {
        format!("http://127.0.0.1:{}/{}", self.port, *self.path_token)
    }

    pub fn redirect_url(&self) -> String {
        format!("{}/callback", self.start_url())
    }

    /// The caller supplies a monotonic deadline and, only for a terminal stdin,
    /// a channel of pasted callback URLs. This method never reads stdin itself.
    pub fn wait_for_code(
        &self,
        org: &OrgLogin,
        manifest: &Manifest,
        deadline: Instant,
        paste: Option<Receiver<String>>,
    ) -> Result<Zeroizing<String>, WaitError> {
        let listener = self
            .listener
            .lock()
            .map_err(|_| WaitError::Io)?
            .take()
            .ok_or(WaitError::Io)?;
        let mut active: Option<Connection> = None;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(WaitError::Timeout);
            }
            if let Some(paste) = &paste {
                // Bound work per tick so a producer cannot prevent expiry.
                if let Ok(url) = paste.try_recv() {
                    let url = Zeroizing::new(url);
                    if let Some(code) = self.pasted_code(url.trim()) {
                        return Ok(code);
                    }
                }
            }
            if active.is_none() {
                match listener.accept() {
                    Ok((stream, _)) => {
                        stream.set_nonblocking(true).map_err(|_| WaitError::Io)?;
                        active = Some(Connection {
                            stream,
                            header: Zeroizing::new(Vec::new()),
                            expires: (now + CONNECTION_TIMEOUT).min(deadline),
                        });
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return Err(WaitError::Io),
                }
            }
            if let Some(connection) = active.as_mut() {
                let state = if Instant::now() >= connection.expires {
                    ReadState::Closed
                } else {
                    connection.poll()
                };
                match state {
                    ReadState::Pending => {}
                    ReadState::Ready => {
                        let (status, body, code) = self.handle(&connection.header, org, manifest);
                        // An abandoned browser must not invalidate an otherwise valid callback.
                        connection.respond(status, &body, deadline);
                        active = None;
                        if let Some(code) = code {
                            return Ok(code);
                        }
                    }
                    _ => active = None,
                }
            }
            std::thread::sleep(TICK.min(deadline.saturating_duration_since(Instant::now())));
        }
    }

    fn handle(
        &self,
        header: &[u8],
        org: &OrgLogin,
        manifest: &Manifest,
    ) -> (u16, String, Option<Zeroizing<String>>) {
        let Ok(header) = std::str::from_utf8(header) else {
            return response(400);
        };
        let mut lines = header.split("\r\n");
        let Some(request) = lines.next() else {
            return response(400);
        };
        let mut hosts = Vec::new();
        for line in lines.take_while(|line| !line.is_empty()) {
            let Some((name, value)) = line.split_once(':') else {
                return response(400);
            };
            if name.eq_ignore_ascii_case("host") {
                hosts.push(value.trim());
            }
        }
        let ip_host = format!("127.0.0.1:{}", self.port);
        let localhost = format!("localhost:{}", self.port);
        if hosts.len() != 1 || (hosts[0] != ip_host && hosts[0] != localhost) {
            return response(421);
        }
        let parts: Vec<_> = request.split(' ').collect();
        if parts.len() != 3 || !matches!(parts[2], "HTTP/1.1" | "HTTP/1.0") {
            return response(400);
        }
        if parts[0] != "GET" {
            return response(404);
        }
        let start_path = format!("/{}", *self.path_token);
        if parts[1] == start_path {
            let form = html_escape(&manifest.form_value(&self.redirect_url()));
            let body = format!(
                "<!doctype html><html><head><meta charset=\"utf-8\"><title>GitHub App</title></head><body><form method=\"post\" action=\"https://github.com/organizations/{}/settings/apps/new?state={}\"><input type=\"hidden\" name=\"manifest\" value=\"{}\"><button type=\"submit\">Create GitHub App</button></form></body></html>",
                org.as_str(),
                *self.state,
                form
            );
            return (200, body, None);
        }
        let callback = format!("{start_path}/callback");
        if parts[1].split('?').next() == Some(callback.as_str()) {
            if let Some(code) = self.callback_code(parts[1]) {
                return (200, "OK".into(), Some(code));
            }
            return response(400);
        }
        response(404)
    }

    fn pasted_code(&self, url: &str) -> Option<Zeroizing<String>> {
        if url.len() > MAX_HEADER_BYTES {
            return None;
        }
        let ip = format!("http://127.0.0.1:{}", self.port);
        let localhost = format!("http://localhost:{}", self.port);
        let target = url
            .strip_prefix(&ip)
            .or_else(|| url.strip_prefix(&localhost))?;
        self.callback_code(target)
    }

    fn callback_code(&self, target: &str) -> Option<Zeroizing<String>> {
        let (path, query) = target.split_once('?')?;
        if path != format!("/{}/callback", *self.path_token) || query.contains('#') {
            return None;
        }
        let mut code = None;
        let mut state = None;
        for pair in query.split('&') {
            let (key, value) = pair.split_once('=')?;
            let key = percent_decode(key)?;
            let value = percent_decode(value)?;
            match key.as_str() {
                "code" if code.is_none() => code = Some(value),
                "state" if state.is_none() => state = Some(value),
                "code" | "state" => return None,
                _ => {}
            }
        }
        let state = state?;
        if !state_matches(state.as_bytes(), self.state.as_bytes()) {
            return None;
        }
        let code = code?;
        if code.is_empty()
            || code.len() > 128
            || !code
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return None;
        }
        Some(code)
    }
}

struct Connection {
    stream: TcpStream,
    header: Zeroizing<Vec<u8>>,
    expires: Instant,
}

enum ReadState {
    Pending,
    Ready,
    Closed,
}

impl Connection {
    fn poll(&mut self) -> ReadState {
        let mut buffer = Zeroizing::new([0; 1024]);
        let limit = buffer.len().min(MAX_HEADER_BYTES - self.header.len());
        match self.stream.read(&mut buffer[..limit]) {
            Ok(0) => ReadState::Closed,
            Ok(count) => {
                self.header.extend_from_slice(&buffer[..count]);
                if let Some(end) = self.header.windows(4).position(|w| w == b"\r\n\r\n") {
                    if end + 4 > MAX_HEADER_BYTES {
                        return ReadState::Closed;
                    }
                    self.header.truncate(end + 4);
                    ReadState::Ready
                } else if self.header.len() >= MAX_HEADER_BYTES {
                    ReadState::Closed
                } else {
                    ReadState::Pending
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) =>
            {
                ReadState::Pending
            }
            Err(_) => ReadState::Closed,
        }
    }

    fn respond(&mut self, status: u16, body: &str, deadline: Instant) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero()
            || self.stream.set_nonblocking(false).is_err()
            || self
                .stream
                .set_write_timeout(Some(remaining.min(CONNECTION_TIMEOUT)))
                .is_err()
        {
            return;
        }
        let reason = match status {
            200 => "OK",
            400 => "Bad Request",
            421 => "Misdirected Request",
            _ => "Not Found",
        };
        let response = Zeroizing::new(format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nContent-Security-Policy: default-src 'none'; form-action https://github.com; frame-ancestors 'none'\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n\r\n{body}",
            body.len()
        ));
        let _ = self.stream.write_all(response.as_bytes());
    }
}

fn response(status: u16) -> (u16, String, Option<Zeroizing<String>>) {
    (status, String::new(), None)
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn percent_decode(input: &str) -> Option<Zeroizing<String>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(input.len()));
    let mut source = input.bytes();
    while let Some(byte) = source.next() {
        bytes.push(match byte {
            b'%' => {
                let hi = (source.next()? as char).to_digit(16)?;
                let lo = (source.next()? as char).to_digit(16)?;
                (hi * 16 + lo) as u8
            }
            b'+' => b' ',
            other => other,
        });
    }
    Some(Zeroizing::new(std::str::from_utf8(&bytes).ok()?.to_owned()))
}

fn state_matches(actual: &[u8], expected: &[u8]) -> bool {
    if actual.len() != expected.len() {
        return false;
    }
    // Fixed-length state comparison: inspect every byte, and prevent the
    // optimizer from replacing this with a short-circuiting memcmp.
    let mut difference = 0u8;
    for (&actual, &expected) in actual.iter().zip(expected) {
        difference |= std::hint::black_box(actual) ^ std::hint::black_box(expected);
    }
    std::hint::black_box(difference) == 0
}

fn random_token(entropy: &mut impl Entropy) -> Result<Zeroizing<String>, WaitError> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    entropy.fill(&mut *bytes).map_err(|_| WaitError::Io)?;
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut token = Zeroizing::new(String::with_capacity(43));
    let mut accumulator = 0u32;
    let mut bits = 0;
    for byte in bytes.iter() {
        accumulator = (accumulator << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            token.push(ALPHABET[((accumulator >> bits) & 63) as usize] as char);
        }
    }
    if bits > 0 {
        token.push(ALPHABET[((accumulator << (6 - bits)) & 63) as usize] as char);
    }
    Ok(token)
}
