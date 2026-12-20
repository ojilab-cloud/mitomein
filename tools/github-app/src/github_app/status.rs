//! Stdin-only credentials for read-only GitHub App inspection.
use super::{OrgLogin, output};
use crate::github_api::{AppKey, GithubApi};
use mitomein::broker::transport::{Sleep, Transport};
use serde_json::Value;
use std::io::{Read, Write};
use zeroize::{Zeroize, Zeroizing};

pub struct StatusCredentials {
    key: AppKey,
    client_id: String,
}
struct SecretJson(Value);
impl Drop for SecretJson {
    fn drop(&mut self) {
        fn erase(value: &mut Value) {
            match value {
                Value::String(s) => s.zeroize(),
                Value::Array(a) => a.iter_mut().for_each(erase),
                Value::Object(o) => o.values_mut().for_each(erase),
                _ => {}
            }
        }
        erase(&mut self.0);
    }
}
impl StatusCredentials {
    pub fn read(
        input: &mut impl Read,
        terminal: bool,
        client_id: Option<&str>,
    ) -> Result<Self, super::InvalidInput> {
        let invalid = super::InvalidInput;
        if terminal {
            return Err(invalid);
        }
        let mut bytes = Zeroizing::new(Vec::new());
        input
            .take(65537)
            .read_to_end(&mut bytes)
            .map_err(|_| invalid)?;
        if bytes.len() > 65536 {
            return Err(invalid);
        }
        let (key, embedded) = if bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{') {
            let value = SecretJson(serde_json::from_slice(&bytes).map_err(|_| invalid)?);
            let id = value
                .0
                .pointer("/app/clientId")
                .and_then(Value::as_str)
                .ok_or(invalid)?
                .to_owned();
            let pem = value
                .0
                .pointer("/credentials/privateKeyPkcs8Pem")
                .or_else(|| value.0.pointer("/credentials/privateKeyPem"))
                .and_then(Value::as_str)
                .ok_or(invalid)?;
            (
                AppKey::from_pem(pem.as_bytes()).map_err(|_| invalid)?,
                Some(id),
            )
        } else {
            (AppKey::from_pem(&bytes).map_err(|_| invalid)?, None)
        };
        if let (Some(explicit), Some(embedded)) = (client_id, embedded.as_deref())
            && explicit != embedded
        {
            return Err(invalid);
        }
        let client_id = client_id.or(embedded.as_deref()).ok_or(invalid)?;
        if client_id.is_empty() || client_id.chars().any(char::is_control) {
            return Err(invalid);
        }
        Ok(Self {
            key,
            client_id: client_id.into(),
        })
    }
    pub(crate) fn jwt(&self, now: u64) -> Result<Zeroizing<String>, crate::github_api::ApiError> {
        self.key.jwt(&self.client_id, now)
    }
    pub(crate) fn matches_client(&self, app: &crate::github_api::App) -> bool {
        app.client_id == self.client_id
    }
    pub fn run<T: Transport, S: Sleep>(
        self,
        org: &OrgLogin,
        now: u64,
        api: &mut GithubApi<T, S>,
        stdout: &mut impl Write,
        stderr: &mut impl Write,
    ) -> u8 {
        let mut query = || {
            let jwt = self.key.jwt(&self.client_id, now)?;
            let app = api.get_app(&jwt)?;
            if app.client_id != self.client_id {
                return Err(crate::github_api::ApiError::InvalidResponse);
            }
            let installations = api.list_installations(&jwt)?;
            Ok(output::status_value(
                org.as_str(),
                &app,
                installations.iter().find(|i| i.matches_org(org.as_str())),
            ))
        };
        match query() {
            Ok(value) => {
                if output::write_json(stdout, &value).is_ok() {
                    0
                } else {
                    3
                }
            }
            Err(error) => {
                let _ = writeln!(stderr, "{error}");
                3
            }
        }
    }
}
