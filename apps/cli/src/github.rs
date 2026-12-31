//! Recipient-side GitHub installation token revocation. No retries or diagnostics.
use crate::{
    broker::{
        BrokerOrigin,
        https::{HttpsConfig, HttpsConfigError, HttpsTransport, TrustAnchors},
        transport::{HttpRequest, Method, Transport, TransportError},
    },
    config::RunConfig,
    exec::{Credential, Revocation},
    flow::ProviderRevoker,
};
use zeroize::Zeroize;

const ORIGIN: &str = "https://api.github.com";
const TARGET: &str = "https://api.github.com/installation/token";

pub struct GithubRevoker<T: Transport>(T);
impl<T: Transport> GithubRevoker<T> {
    pub fn new(transport: T) -> Self {
        Self(transport)
    }
}
impl GithubRevoker<HttpsTransport> {
    /// Fixed Provider origin; only trust and deadlines are shared with the Broker.
    pub fn production(config: &RunConfig) -> Result<Self, HttpsConfigError> {
        Self::with_trust(
            TrustAnchors::from_pem(&config.trust_anchors)?,
            config.connect_timeout_seconds,
            config.request_timeout_seconds,
        )
    }
    /// The same fixed origin, without any CLI login configuration.
    pub fn with_trust(
        trust_anchors: TrustAnchors,
        connect_timeout_seconds: u64,
        request_timeout_seconds: u64,
    ) -> Result<Self, HttpsConfigError> {
        HttpsTransport::new(HttpsConfig {
            origin: BrokerOrigin::parse(ORIGIN).map_err(|_| HttpsConfigError::Tls)?,
            trust_anchors,
            connect_timeout_seconds,
            request_timeout_seconds,
        })
        .map(Self::new)
    }
}
impl<T: Transport> ProviderRevoker for GithubRevoker<T> {
    fn revoke(&mut self, credential: &Credential) -> Revocation {
        let Some(token) = credential.expose().to_str() else {
            return Revocation::Failed;
        };
        // Reject control characters, whitespace and non-ASCII before constructing
        // the Authorization field. GitHub installation tokens are visible ASCII.
        if !token.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Revocation::Failed;
        }
        let mut request = HttpRequest {
            method: Method::Delete,
            url: TARGET.into(),
            headers: vec![
                ("Authorization".into(), format!("Bearer {token}")),
                ("Accept".into(), "application/vnd.github+json".into()),
                ("X-GitHub-Api-Version".into(), "2022-11-28".into()),
            ],
            body: None,
        };
        let result = self.0.send(&request);
        request.headers[0].1.zeroize();
        match result {
            Ok(response) => match response.status {
                204 => Revocation::Confirmed,
                400..=499 => Revocation::Failed,
                _ => Revocation::Unknown,
            },
            Err(TransportError::NotSent) => Revocation::Failed,
            Err(TransportError::Lost) => Revocation::Unknown,
        }
    }
}
