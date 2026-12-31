//! One request to the parent Hyper-V host for its signature over one use request.
//! Only the unsigned body, a deadline and the host's own nonces leave the guest: no key,
//! signature header, or credential has a place in the frame.
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use socket2::{Domain, SockAddr, Socket, Type};
use std::{
    io::{Read, Write},
    net::Shutdown,
    time::{Duration, Instant},
};

const HOST_CID: u32 = 2;
const PORT: u32 = 50116;
const REQUEST: &[u8] = b"mitomein-hyperv-guest-use-request-v2\n";
const RESPONSE: &[u8] = b"mitomein-hyperv-guest-use-response-v2\n";
const NONCE: usize = 32;
const MAX_BODY: usize = 16384;
const MAX_PAYLOAD: usize = 2048;
/// P-256 ECDSA in P1363 form. A property of response v2 only; another signature
/// format needs another version line, not another length here.
const SIGNATURE: usize = 64;

/// The host refused, the connection failed, or the response was malformed. The host
/// gives no reason, and it may have processed the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unavailable;

/// Not verified here: a guest has no trusted host key. The Broker decides.
#[derive(Debug, PartialEq, Eq)]
pub struct HostEvidence {
    payload: Vec<u8>,
    signature: [u8; SIGNATURE],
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
///
/// The host sends a nonce when it accepts and another one after signing, and expects each
/// back on this connection. They show the host only that this end is still running, so
/// they have nothing for a guest to check.
pub fn exchange(
    socket: &Socket,
    body: &[u8],
    expires: u64,
    limit: Duration,
) -> Result<HostEvidence, Unavailable> {
    let stream = Stream {
        socket,
        started: Instant::now(),
        limit,
    };
    if body.is_empty() || body.len() > MAX_BODY {
        return Err(Unavailable);
    }
    let accepted = stream.nonce()?;
    let mut frame = Vec::with_capacity(REQUEST.len() + NONCE + 10 + body.len());
    frame.extend_from_slice(REQUEST);
    frame.extend_from_slice(&accepted);
    frame.extend_from_slice(&expires.to_be_bytes());
    frame.extend_from_slice(&(body.len() as u16).to_be_bytes());
    frame.extend_from_slice(body);
    stream.send(&frame)?;

    let signed = stream.nonce()?;
    stream.send(&signed)?;
    // The host responds only once it has seen this end.
    socket.shutdown(Shutdown::Write).map_err(|_| Unavailable)?;

    // Only a response ended by the host is complete, so read up to its end.
    let mut response = Vec::new();
    let mut chunk = [0; 1024];
    loop {
        match stream.receive(&mut chunk)? {
            0 => break,
            read => response.extend_from_slice(&chunk[..read]),
        }
        if response.len() > RESPONSE.len() + 2 + MAX_PAYLOAD + SIGNATURE {
            return Err(Unavailable);
        }
    }
    parse(&response).ok_or(Unavailable)
}

/// One time limit over all transfers. Progress never extends it.
struct Stream<'a> {
    socket: &'a Socket,
    started: Instant,
    limit: Duration,
}
impl Stream<'_> {
    fn nonce(&self) -> Result<[u8; NONCE], Unavailable> {
        let mut nonce = [0; NONCE];
        let mut filled = 0;
        while filled < NONCE {
            match self.receive(&mut nonce[filled..])? {
                0 => return Err(Unavailable),
                read => filled += read,
            }
        }
        Ok(nonce)
    }
    fn receive(&self, buffer: &mut [u8]) -> Result<usize, Unavailable> {
        let mut socket = self.socket;
        socket
            .set_read_timeout(Some(left(self.started, self.limit)?))
            .map_err(|_| Unavailable)?;
        socket.read(buffer).map_err(|_| Unavailable)
    }
    fn send(&self, mut unsent: &[u8]) -> Result<(), Unavailable> {
        let mut socket = self.socket;
        while !unsent.is_empty() {
            socket
                .set_write_timeout(Some(left(self.started, self.limit)?))
                .map_err(|_| Unavailable)?;
            match socket.write(unsent) {
                Ok(0) | Err(_) => return Err(Unavailable),
                Ok(sent) => unsent = &unsent[sent..],
            }
        }
        Ok(())
    }
}

fn parse(response: &[u8]) -> Option<HostEvidence> {
    let (length, rest) = response.strip_prefix(RESPONSE)?.split_first_chunk::<2>()?;
    let length = usize::from(u16::from_be_bytes(*length));
    if !(1..=MAX_PAYLOAD).contains(&length) || rest.len() != length + SIGNATURE {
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
