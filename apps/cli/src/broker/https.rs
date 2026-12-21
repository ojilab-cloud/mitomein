//! Synchronous HTTPS with caller-selected trust, no ambient proxy or root store.
use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::pki_types::{CertificateDer, pem::PemObject};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{ConnectionDetails, Connector, DefaultConnector, NextTimeout};
use zeroize::Zeroizing;

use super::transport::{Clock, HttpRequest, HttpResponse, Sleep, Transport, TransportError};
use super::{BrokerOrigin, MAX_RESPONSE_BYTES, SAFE_INTEGER};

/// Parsed, nonempty caller-supplied certificates. No implicit trust anchors.
pub struct TrustAnchors(Vec<ureq::tls::Certificate<'static>>);
impl TrustAnchors {
    pub fn from_pem(pem: &[u8]) -> Result<Self, HttpsConfigError> {
        let mut certificates = Vec::new();
        let mut store = rustls::RootCertStore::empty();
        for certificate in CertificateDer::pem_slice_iter(pem) {
            let certificate = certificate.map_err(|_| HttpsConfigError::InvalidPem)?;
            store
                .add(certificate.clone())
                .map_err(|_| HttpsConfigError::Tls)?;
            certificates.push(ureq::tls::Certificate::from_der(certificate.as_ref()).to_owned());
        }
        if certificates.is_empty() {
            return Err(HttpsConfigError::NoCertificate);
        }
        Ok(Self(certificates))
    }
}
pub struct HttpsConfig {
    pub origin: BrokerOrigin,
    pub trust_anchors: TrustAnchors,
    pub connect_timeout_seconds: u64,
    pub request_timeout_seconds: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpsConfigError {
    NoCertificate,
    InvalidPem,
    InvalidTimeout,
    Tls,
}
/// Deliberately no Debug implementation: configuration and remote diagnostics stay private.
pub struct HttpsTransport {
    origin_prefix: String,
    agent: ureq::Agent,
}
impl HttpsTransport {
    // Keep exactly one crypto provider; TLS ring support is deprecated for its
    // lack of post-quantum key exchange, not certificate verification.
    #[allow(deprecated)]
    pub fn new(config: HttpsConfig) -> Result<Self, HttpsConfigError> {
        // Reject durations that cannot be represented as an Instant deadline, rather
        // than letting a library overflow while processing an untrusted config.
        for seconds in [
            config.connect_timeout_seconds,
            config.request_timeout_seconds,
        ] {
            if seconds == 0
                || std::time::Instant::now()
                    .checked_add(Duration::from_secs(seconds))
                    .is_none()
            {
                return Err(HttpsConfigError::InvalidTimeout);
            }
        }
        let tls = ureq::tls::TlsConfig::builder()
            .root_certs(ureq::tls::RootCerts::Specific(
                config.trust_anchors.0.into(),
            ))
            .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .build();
        let agent_config = ureq::Agent::config_builder()
            .tls_config(tls)
            .https_only(true)
            .proxy(None)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .http_status_as_error(false)
            .accept(ureq::config::AutoHeaderValue::None)
            .user_agent(concat!("mitomein/", env!("CARGO_PKG_VERSION")))
            // A fresh connection per call also rules out stale-connection retries.
            .max_idle_connections(0)
            .timeout_connect(Some(Duration::from_secs(config.connect_timeout_seconds)))
            .timeout_resolve(Some(Duration::from_secs(config.connect_timeout_seconds)))
            .timeout_global(Some(Duration::from_secs(config.request_timeout_seconds)))
            .build();
        Ok(Self {
            origin_prefix: format!("{}/", config.origin.as_str()),
            agent: ureq::Agent::with_parts(
                agent_config,
                BeforeRequest::default(),
                BeforeRequestResolver::default(),
            ),
        })
    }
}

// ureq completes TCP and TLS (including certificate verification) in connect().
// Erase its detailed errors here, before any HTTP request bytes can be written.
// An arbitrary Io error outside this boundary must instead remain Lost.
#[derive(Debug, Default)]
struct BeforeRequest(DefaultConnector);
impl Connector for BeforeRequest {
    type Out = <DefaultConnector as Connector>::Out;
    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<()>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        self.0
            .connect(details, chained)
            .map_err(|_| ureq::Error::ConnectionFailed)
    }
}

#[derive(Debug, Default)]
struct BeforeRequestResolver(DefaultResolver);
impl Resolver for BeforeRequestResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        // A global deadline can expire during DNS too; it is still pre-request.
        self.0
            .resolve(uri, config, timeout)
            .map_err(|_| ureq::Error::HostNotFound)
    }
}

impl Transport for HttpsTransport {
    fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        if !request.url.starts_with(&self.origin_prefix) {
            return Err(TransportError::NotSent);
        }
        let mut builder = ureq::http::Request::builder()
            .method(request.method.as_str())
            .version(ureq::http::Version::HTTP_11)
            .uri(&request.url);
        for (name, value) in &request.headers {
            builder = builder.header(name, value);
        }
        builder = builder.header("Accept-Encoding", "identity");
        let response = match request.body.as_deref() {
            Some(body) => {
                // Explicit length prevents chunking and preserves signed body bytes,
                // including an explicitly present empty body.
                let request = builder
                    .header("Content-Length", body.len())
                    .body(body)
                    .map_err(|_| TransportError::NotSent)?;
                self.agent.run(request)
            }
            None => {
                // An empty byte slice makes ureq send Content-Length: 0, which
                // workerd distinguishes from an absent body in the signed profile.
                let request = builder.body(()).map_err(|_| TransportError::NotSent)?;
                self.agent.run(request)
            }
        };
        let mut response = response.map_err(|error| match error {
            ureq::Error::ConnectionFailed
            | ureq::Error::HostNotFound
            | ureq::Error::Timeout(ureq::Timeout::Resolve) => TransportError::NotSent,
            _ => TransportError::Lost,
        })?;
        let status = response.status().as_u16();
        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let retry_after_seconds = response
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(delta_seconds);
        let mut body = Zeroizing::new(Vec::new());
        // Revocation needs only the status; never read an untrusted Provider body.
        if request.method != super::transport::Method::Delete {
            response
                .body_mut()
                .as_reader()
                .take((MAX_RESPONSE_BYTES + 1) as u64)
                .read_to_end(&mut body)
                .map_err(|_| TransportError::Lost)?;
        }
        Ok(HttpResponse {
            status,
            content_type,
            retry_after_seconds,
            body,
        })
    }
}
fn delta_seconds(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<u64>().ok().filter(|v| *v <= SAFE_INTEGER)
}
pub struct SystemClock;
impl Clock for SystemClock {
    fn now(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
}
pub struct ThreadSleep;
impl Sleep for ThreadSleep {
    fn sleep(&mut self, seconds: u64) {
        std::thread::sleep(Duration::from_secs(seconds));
    }
}
