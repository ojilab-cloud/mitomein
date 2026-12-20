//! GitHub App API client with injectable networking and bounded retry policies.
mod key;
mod wire;
pub use key::AppKey;

use mitomein::broker::{
    BrokerOrigin, MAX_RESPONSE_BYTES,
    transport::{HttpRequest, HttpResponse, Method, Sleep, Transport, TransportError},
};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiError {
    Invalid,
    CodeRejected,
    MaybeIssued,
    Unauthorized,
    Unavailable,
    InvalidResponse,
    NotSent,
    Lost,
}
impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "GitHub operation failed: {self:?}")
    }
}
impl std::error::Error for ApiError {}

/// Only credentials are secret. Deliberately no Debug implementation.
pub struct CreatedApp {
    pub app: App,
    pub name: String,
    pub node_id: String,
    pub html_url: String,
    pub permissions: Value,
    pub events: Vec<String>,
    pub created_at: String,
    pub client_secret: Zeroizing<String>,
    pub webhook_secret: Option<Zeroizing<String>>,
    pub private_key_pem: Zeroizing<String>,
}
#[derive(Debug, Clone, PartialEq)]
pub struct App {
    pub id: u64,
    pub slug: String,
    pub client_id: String,
    pub owner_id: u64,
    pub owner_login: String,
}
#[derive(Debug, Clone, PartialEq)]
pub struct Installation {
    pub id: u64,
    pub account_id: u64,
    pub account_login: String,
    pub repository_selection: String,
    pub permissions: Value,
    pub events: Vec<String>,
    pub suspended_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}
impl Installation {
    pub fn matches_org(&self, org: &str) -> bool {
        self.account_login.eq_ignore_ascii_case(org)
    }
}

/// The readable registration fields used by administration, separate from create/status.
pub struct Definition {
    pub app: App,
    pub owner_is_org: bool,
    pub permissions: Value,
    pub events: Vec<String>,
}
pub struct ApprovedInstallation {
    pub installation: Installation,
    pub html_url: String,
}

pub struct GithubApi<T: Transport, S: Sleep> {
    transport: T,
    sleep: S,
    api_origin: BrokerOrigin,
}
impl<T: Transport, S: Sleep> GithubApi<T, S> {
    pub fn new(api_origin: BrokerOrigin, transport: T, sleep: S) -> Self {
        Self {
            transport,
            sleep,
            api_origin,
        }
    }
    pub fn convert_manifest(&mut self, code: &str) -> Result<CreatedApp, ApiError> {
        if code.is_empty()
            || code.len() > 128
            || !code
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(ApiError::Invalid);
        }
        let path = Zeroizing::new(format!("/app-manifests/{code}/conversions"));
        let response = self.request(Method::Post, &path, None, 5)?;
        if response.status != 201 {
            return Err(ApiError::InvalidResponse);
        }
        wire::created(&response.body)
    }
    pub fn get_app(&mut self, jwt: &str) -> Result<App, ApiError> {
        let response = self.request(Method::Get, "/app", Some(jwt), 3)?;
        if response.status != 200 {
            return Err(ApiError::InvalidResponse);
        }
        wire::app(&wire::json(&response.body)?)
    }
    pub fn get_definition(&mut self, jwt: &str) -> Result<Definition, ApiError> {
        let response = self.request(Method::Get, "/app", Some(jwt), 3)?;
        if response.status != 200 {
            return Err(ApiError::InvalidResponse);
        }
        wire::definition(&wire::json(&response.body)?)
    }
    pub fn get_installation(
        &mut self,
        jwt: &str,
        id: u64,
    ) -> Result<ApprovedInstallation, ApiError> {
        if id == 0 {
            return Err(ApiError::Invalid);
        }
        let response = self.request(
            Method::Get,
            &format!("/app/installations/{id}"),
            Some(jwt),
            3,
        )?;
        if response.status != 200 {
            return Err(ApiError::InvalidResponse);
        }
        let value = wire::json(&response.body)?;
        let result = wire::approved_installation(&value)?;
        if result.installation.id != id {
            return Err(ApiError::InvalidResponse);
        }
        Ok(result)
    }
    pub fn list_installations(&mut self, jwt: &str) -> Result<Vec<Installation>, ApiError> {
        let mut installations = Vec::new();
        for page in 1..=10 {
            let response = self.request(
                Method::Get,
                &format!("/app/installations?per_page=100&page={page}"),
                Some(jwt),
                3,
            )?;
            if response.status != 200 {
                return Err(ApiError::InvalidResponse);
            }
            let value = wire::json(&response.body)?;
            let items = value.as_array().ok_or(ApiError::InvalidResponse)?;
            if items.len() > 100 {
                return Err(ApiError::InvalidResponse);
            }
            for item in items {
                installations.push(wire::installation(item)?);
            }
            if items.len() < 100 {
                return Ok(installations);
            }
        }
        // Never silently report an incomplete list as complete.
        Err(ApiError::Unavailable)
    }
    fn request(
        &mut self,
        method: Method,
        path: &str,
        jwt: Option<&str>,
        attempts: usize,
    ) -> Result<HttpResponse, ApiError> {
        if jwt.is_some_and(|v| {
            v.is_empty()
                || !v
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
        }) {
            return Err(ApiError::Invalid);
        }
        let mut request = HttpRequest {
            method,
            url: format!("{}{path}", self.api_origin.as_str()),
            headers: vec![
                ("Accept".into(), "application/vnd.github+json".into()),
                ("X-GitHub-Api-Version".into(), "2022-11-28".into()),
            ],
            body: if method == Method::Post {
                Some(Vec::new())
            } else {
                None
            },
        };
        if let Some(jwt) = jwt {
            request
                .headers
                .push(("Authorization".into(), format!("Bearer {jwt}")));
        }
        let result = self.send_with_retries(&request, attempts);
        request.url.zeroize();
        for (_, value) in &mut request.headers {
            value.zeroize();
        }
        result
    }
    fn send_with_retries(
        &mut self,
        request: &HttpRequest,
        attempts: usize,
    ) -> Result<HttpResponse, ApiError> {
        let mut lost = false;
        for attempt in 0..attempts {
            let error = match self.transport.send(request) {
                Err(TransportError::NotSent) => ApiError::NotSent,
                Err(TransportError::Lost) => {
                    lost = true;
                    ApiError::Lost
                }
                Ok(response) => {
                    if response.body.len() > MAX_RESPONSE_BYTES {
                        return Err(ApiError::InvalidResponse);
                    }
                    match response.status {
                        200..=299 => return Ok(response),
                        401 => return Err(ApiError::Unauthorized),
                        404 | 422 if request.method == Method::Post => {
                            return Err(if lost {
                                ApiError::MaybeIssued
                            } else {
                                ApiError::CodeRejected
                            });
                        }
                        500..=599 => ApiError::Unavailable,
                        403 | 429 if response.retry_after_seconds.is_some() => {
                            ApiError::Unavailable
                        }
                        _ => return Err(ApiError::Unavailable),
                    }
                }
            };
            if attempt + 1 == attempts {
                return Err(error);
            }
            self.sleep.sleep(1 << attempt);
        }
        Err(ApiError::Unavailable)
    }
}
