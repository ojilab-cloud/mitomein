//! Injectable boundaries. No networking, redirect following, or logging is provided.
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Delete,
}
impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Delete => "DELETE",
        }
    }
}
/// Transport must send these exact bytes and URL, without normalization or redirects.
/// Authentication headers and bodies must not be logged.
pub struct HttpRequest {
    pub method: Method,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}
/// Production adapters must enforce MAX_RESPONSE_BYTES while reading, not after buffering.
/// No Debug implementation: a response may contain a credential.
pub struct HttpResponse {
    pub status: u16,
    pub content_type: Option<String>,
    /// Parsed Retry-After delta-seconds. Adapters must reject malformed values
    /// (or leave None); pairing fails closed on a 429 without this value.
    pub retry_after_seconds: Option<u64>,
    pub body: Zeroizing<Vec<u8>>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportError {
    NotSent,
    Lost,
}
pub trait Transport {
    fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError>;
}
pub trait Clock {
    fn now(&self) -> u64;
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntropyError;
pub trait Entropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError>;
}
pub struct SystemEntropy;
impl Entropy for SystemEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        getrandom::fill(out).map_err(|_| EntropyError)
    }
}
pub trait Sleep {
    fn sleep(&mut self, seconds: u64);
}
