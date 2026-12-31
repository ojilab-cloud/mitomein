//! One request to the parent Hyper-V host for its signature over one use request.
//! Only the unsigned body and a deadline leave the guest: no key, signature header,
//! or credential has a place in the frame.
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use socket2::{Domain, SockAddr, Socket, Type};
use std::{
    io::{Read, Write},
    net::Shutdown,
    time::{Duration, Instant},
};

const HOST_CID: u32 = 2;
const PORT: u32 = 50116;
const REQUEST: &[u8] = b"mitomein-hyperv-guest-use-request-v1\n";
const RESPONSE: &[u8] = b"mitomein-hyperv-guest-use-response-v1\n";
const MAX_BODY: usize = 16384;
const MAX_PAYLOAD: usize = 2048;
/// P-256 ECDSA in P1363 form. A property of response v1 only; another signature
/// format needs another version line, not another length here.
const V1_SIGNATURE: usize = 64;

/// The host refused, the connection failed, or the response was malformed. The host
/// gives no reason, and it may have processed the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unavailable;

/// Not verified here: a guest has no trusted host key. The Broker decides.
#[derive(Debug, PartialEq, Eq)]
pub struct HostEvidence {
    payload: Vec<u8>,
    signature: [u8; V1_SIGNATURE],
}
impl HostEvidence {
    pub fn header(&self) -> (String, String) {
        let value = format!(
            "{}.{}",
            BASE64_URL_SAFE_NO_PAD.encode(&self.payload),
            BASE64_URL_SAFE_NO_PAD.encode(self.signature)
        );
        ("Mitomein-Host-Evidence".into(), value)
    }
}

/// Connect once to the parent host. `limit` covers everything including connecting.
pub fn request(body: &[u8], expires: u64, limit: Duration) -> Result<HostEvidence, Unavailable> {
    let started = Instant::now();
    let socket = Socket::new(Domain::VSOCK, Type::STREAM, None).map_err(|_| Unavailable)?;
    socket
        .connect_timeout(&SockAddr::vsock(HOST_CID, PORT), limit)
        .map_err(|_| Unavailable)?;
    exchange(&socket, body, expires, left(started, limit)?)
}

/// The frame on a connected stream, used once. Nothing is resent.
pub fn exchange(
    mut socket: &Socket,
    body: &[u8],
    expires: u64,
    limit: Duration,
) -> Result<HostEvidence, Unavailable> {
    let started = Instant::now();
    if body.is_empty() || body.len() > MAX_BODY {
        return Err(Unavailable);
    }
    let mut frame = Vec::with_capacity(REQUEST.len() + 10 + body.len());
    frame.extend_from_slice(REQUEST);
    frame.extend_from_slice(&expires.to_be_bytes());
    frame.extend_from_slice(&(body.len() as u16).to_be_bytes());
    frame.extend_from_slice(body);
    let mut unsent = frame.as_slice();
    while !unsent.is_empty() {
        socket
            .set_write_timeout(Some(left(started, limit)?))
            .map_err(|_| Unavailable)?;
        match socket.write(unsent) {
            Ok(0) | Err(_) => return Err(Unavailable),
            Ok(sent) => unsent = &unsent[sent..],
        }
    }
    socket.shutdown(Shutdown::Write).map_err(|_| Unavailable)?;

    // Only a response ended by the host is complete, so read up to its end.
    let mut response = Vec::new();
    let mut chunk = [0; 1024];
    loop {
        socket
            .set_read_timeout(Some(left(started, limit)?))
            .map_err(|_| Unavailable)?;
        match socket.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => response.extend_from_slice(&chunk[..read]),
            Err(_) => return Err(Unavailable),
        }
        if response.len() > RESPONSE.len() + 2 + MAX_PAYLOAD + V1_SIGNATURE {
            return Err(Unavailable);
        }
    }
    parse(&response).ok_or(Unavailable)
}

fn parse(response: &[u8]) -> Option<HostEvidence> {
    let (length, rest) = response.strip_prefix(RESPONSE)?.split_first_chunk::<2>()?;
    let length = usize::from(u16::from_be_bytes(*length));
    if !(1..=MAX_PAYLOAD).contains(&length) || rest.len() != length + V1_SIGNATURE {
        return None;
    }
    let (payload, signature) = rest.split_at(length);
    Some(HostEvidence {
        payload: payload.to_vec(),
        signature: signature.try_into().ok()?,
    })
}

/// A socket timeout of zero would mean no limit, so it is an error instead.
fn left(started: Instant, limit: Duration) -> Result<Duration, Unavailable> {
    limit
        .checked_sub(started.elapsed())
        .filter(|left| *left >= Duration::from_millis(1))
        .ok_or(Unavailable)
}
