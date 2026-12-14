//! Experimental login callback receiver. This does not enable a public login command.
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

const MAX_HEADERS: usize = 8192;
const POLL_INTERVAL: Duration = Duration::from_millis(50);
const CONNECTION_READ_BUDGET: Duration = Duration::from_secs(2);

/// A single-use listener bound only to the IPv4 loopback interface.
/// The caller must supply the smaller of its wait limit and the login's remaining lifetime.
pub struct LoopbackReceiver {
    listener: TcpListener,
    deadline: Instant,
}

/// Callback secrets are deliberately omitted from diagnostics.
pub struct LoginCallback {
    pub code: String,
    pub login_id: String,
}

impl fmt::Debug for LoginCallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LoginCallback { [REDACTED] }")
    }
}

impl LoopbackReceiver {
    /// Starts the mandatory wait limit immediately, including time before `wait`.
    pub fn bind(max_wait: Duration) -> io::Result<Self> {
        let deadline = Instant::now()
            .checked_add(max_wait)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid wait limit"))?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        Ok(Self { listener, deadline })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn redirect_uri(&self) -> io::Result<String> {
        Ok(format!("http://{}/callback", self.local_addr()?))
    }

    /// Invalid requests receive 400 and do not consume the receiver. Idle or
    /// incomplete connections are closed after a short read budget, allowing
    /// later callbacks to proceed within the mandatory overall wait limit.
    /// Consuming `self` closes the listener after the first match or any error.
    pub fn wait(self, login_id: &str) -> io::Result<LoginCallback> {
        if !is_token(login_id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid login ID",
            ));
        }
        loop {
            check_deadline(self.deadline)?;
            let (mut stream, _) = match self.listener.accept() {
                Ok(connection) => connection,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    pause(self.deadline)?;
                    continue;
                }
                Err(error) => return Err(error),
            };
            stream.set_nonblocking(true)?;
            let read_deadline = self.deadline.min(Instant::now() + CONNECTION_READ_BUDGET);
            let request = match read_headers(&mut stream, read_deadline) {
                Ok(request) => request,
                Err(_) => {
                    // A connection's budget expiring must not consume the login.
                    // Only the overall deadline may time out the receiver.
                    check_deadline(self.deadline)?;
                    continue;
                }
            };
            let callback = parse_callback(&request, login_id);
            let (status, body) = if callback.is_some() {
                (
                    "200 OK",
                    "Login callback received. You may close this window.\n",
                )
            } else {
                ("400 Bad Request", "Invalid login callback.\n")
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            // A disconnected browser must not lose an already received callback.
            let _ = write_response(&mut stream, response.as_bytes(), self.deadline);
            if let Some(callback) = callback {
                return Ok(callback);
            }
        }
    }
}

fn is_token(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn parse_callback(request: &[u8], expected_id: &str) -> Option<LoginCallback> {
    let request = std::str::from_utf8(request).ok()?;
    if !request.ends_with("\r\n\r\n") {
        return None;
    }
    let line = request.split("\r\n").next()?;
    let mut parts = line.split(' ');
    if parts.next()? != "GET" {
        return None;
    }
    let target = parts.next()?;
    if !matches!(parts.next()?, "HTTP/1.1" | "HTTP/1.0") || parts.next().is_some() {
        return None;
    }
    let query = target.strip_prefix("/callback?")?;
    let mut code = None;
    let mut login_id = None;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=')?;
        if !is_token(value) {
            return None;
        }
        match key {
            "code" if code.is_none() => code = Some(value),
            "login_id" if login_id.is_none() => login_id = Some(value),
            _ => return None,
        }
    }
    let code = code?;
    let login_id = login_id?;
    if login_id != expected_id {
        return None;
    }
    Some(LoginCallback {
        code: code.to_owned(),
        login_id: login_id.to_owned(),
    })
}

fn read_headers(stream: &mut TcpStream, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut request = Vec::new();
    let mut buffer = [0; 1024];
    loop {
        check_deadline(deadline)?;
        match stream.read(&mut buffer) {
            Ok(0) => return Ok(request),
            Ok(size) => {
                request.extend_from_slice(&buffer[..size]);
                if let Some(end) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                    if end + 4 > MAX_HEADERS {
                        return Ok(Vec::new());
                    }
                    request.truncate(end + 4);
                    return Ok(request);
                }
                if request.len() >= MAX_HEADERS {
                    return Ok(Vec::new());
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => pause(deadline)?,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

fn write_response(stream: &mut TcpStream, mut bytes: &[u8], deadline: Instant) -> io::Result<()> {
    while !bytes.is_empty() {
        check_deadline(deadline)?;
        match stream.write(bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(size) => bytes = &bytes[size..],
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => pause(deadline)?,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn check_deadline(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "login callback wait expired",
        ))
    } else {
        Ok(())
    }
}

fn pause(deadline: Instant) -> io::Result<()> {
    check_deadline(deadline)?;
    thread::sleep(POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())));
    Ok(())
}
