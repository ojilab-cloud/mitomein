use super::{ApiError, App, CreatedApp, Installation, MAX_RESPONSE_BYTES};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

pub(super) fn json(bytes: &[u8]) -> Result<Value, ApiError> {
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(ApiError::InvalidResponse);
    }
    serde_json::from_slice(bytes).map_err(|_| ApiError::InvalidResponse)
}
fn string(value: &Value, key: &str) -> Result<String, ApiError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
        .map(str::to_owned)
        .ok_or(ApiError::InvalidResponse)
}
fn id(value: &Value, key: &str) -> Result<u64, ApiError> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .filter(|id| *id > 0 && *id <= 9_007_199_254_740_991)
        .ok_or(ApiError::InvalidResponse)
}
fn slug(value: &Value) -> Result<String, ApiError> {
    let slug = string(value, "slug")?;
    if slug.len() > 100
        || !slug.as_bytes()[0].is_ascii_lowercase() && !slug.as_bytes()[0].is_ascii_digit()
        || !slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(ApiError::InvalidResponse);
    }
    Ok(slug)
}
fn strings(value: &Value, key: &str) -> Result<Vec<String>, ApiError> {
    value
        .get(key)
        .and_then(Value::as_array)
        .ok_or(ApiError::InvalidResponse)?
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or(ApiError::InvalidResponse)
        })
        .collect()
}
fn permissions(value: &Value) -> Result<Value, ApiError> {
    let value = value
        .get("permissions")
        .filter(|v| v.is_object())
        .ok_or(ApiError::InvalidResponse)?;
    if !value
        .as_object()
        .expect("object")
        .values()
        .all(Value::is_string)
    {
        return Err(ApiError::InvalidResponse);
    }
    Ok(value.clone())
}
pub(super) fn app(value: &Value) -> Result<App, ApiError> {
    let owner = value.get("owner").ok_or(ApiError::InvalidResponse)?;
    Ok(App {
        id: id(value, "id")?,
        slug: slug(value)?,
        client_id: string(value, "client_id")?,
        owner_id: id(owner, "id")?,
        owner_login: string(owner, "login")?,
    })
}
pub(super) fn definition(value: &Value) -> Result<super::Definition, ApiError> {
    let app = app(value)?;
    crate::github_app::OrgLogin::parse(&app.owner_login).map_err(|_| ApiError::InvalidResponse)?;
    let owner_is_org = match value.pointer("/owner/type").and_then(Value::as_str) {
        Some("Organization") => true,
        Some("User") => false,
        _ => return Err(ApiError::InvalidResponse),
    };
    Ok(super::Definition {
        app,
        owner_is_org,
        permissions: permissions(value)?,
        events: strings(value, "events")?,
    })
}
pub(super) fn approved_installation(
    value: &Value,
) -> Result<super::ApprovedInstallation, ApiError> {
    let installation = installation(value)?;
    crate::github_app::OrgLogin::parse(&installation.account_login)
        .map_err(|_| ApiError::InvalidResponse)?;
    let html_url = string(value, "html_url")?;
    if html_url
        != format!(
            "https://github.com/organizations/{}/settings/installations/{}",
            installation.account_login, installation.id
        )
    {
        return Err(ApiError::InvalidResponse);
    }
    Ok(super::ApprovedInstallation {
        installation,
        html_url,
    })
}
fn secret(value: &mut Value, key: &str) -> Result<Zeroizing<String>, ApiError> {
    match value.get_mut(key).map(Value::take) {
        Some(Value::String(s)) if !s.is_empty() => Ok(Zeroizing::new(s)),
        _ => Err(ApiError::InvalidResponse),
    }
}
// Erase even secrets not yet extracted when another field fails validation.
struct SecretJson(Value);
impl std::ops::Deref for SecretJson {
    type Target = Value;
    fn deref(&self) -> &Value {
        &self.0
    }
}
impl std::ops::DerefMut for SecretJson {
    fn deref_mut(&mut self) -> &mut Value {
        &mut self.0
    }
}
impl Drop for SecretJson {
    fn drop(&mut self) {
        fn erase(value: &mut Value) {
            match value {
                Value::String(s) => s.zeroize(),
                Value::Array(items) => items.iter_mut().for_each(erase),
                Value::Object(items) => items.values_mut().for_each(erase),
                _ => {}
            }
        }
        erase(&mut self.0);
    }
}
pub(super) fn created(bytes: &[u8]) -> Result<CreatedApp, ApiError> {
    let mut value = SecretJson(json(bytes)?);
    // Move secrets out first so all subsequent validation failures erase them.
    let client_secret = secret(&mut value, "client_secret")?;
    let webhook_secret = if value.get("webhook_secret").is_some_and(Value::is_null) {
        None
    } else {
        Some(secret(&mut value, "webhook_secret")?)
    };
    let private_key_pem = secret(&mut value, "pem")?;
    if !private_key_pem.starts_with("-----BEGIN RSA PRIVATE KEY-----\n")
        && !private_key_pem.starts_with("-----BEGIN RSA PRIVATE KEY-----\r\n")
    {
        return Err(ApiError::InvalidResponse);
    }
    let html_url = string(&value, "html_url")?;
    let app = app(&value)?;
    // This URL can be emitted in recovery diagnostics: constrain it to GitHub,
    // without credentials, query strings, fragments, or terminal control bytes.
    if html_url != format!("https://github.com/apps/{}", app.slug) {
        return Err(ApiError::InvalidResponse);
    }
    Ok(CreatedApp {
        app,
        name: string(&value, "name")?,
        node_id: string(&value, "node_id")?,
        html_url,
        permissions: permissions(&value)?,
        events: strings(&value, "events")?,
        created_at: string(&value, "created_at")?,
        client_secret,
        webhook_secret,
        private_key_pem,
    })
}
fn nullable_string(value: &Value, key: &str) -> Result<Option<String>, ApiError> {
    match value.get(key) {
        Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        _ => Err(ApiError::InvalidResponse),
    }
}
pub(super) fn installation(value: &Value) -> Result<Installation, ApiError> {
    let account = value.get("account").ok_or(ApiError::InvalidResponse)?;
    let repository_selection = string(value, "repository_selection")?;
    if !matches!(repository_selection.as_str(), "all" | "selected") {
        return Err(ApiError::InvalidResponse);
    }
    Ok(Installation {
        id: id(value, "id")?,
        account_id: id(account, "id")?,
        account_login: string(account, "login")?,
        repository_selection,
        permissions: permissions(value)?,
        events: strings(value, "events")?,
        suspended_at: nullable_string(value, "suspended_at")?,
        created_at: string(value, "created_at")?,
        updated_at: string(value, "updated_at")?,
    })
}
