use serde_json::{Map, Value};

pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;

/// Input errors deliberately contain neither the input nor parser diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidInput;

pub struct OrgLogin(String);

impl OrgLogin {
    pub fn parse(value: &str) -> Result<Self, InvalidInput> {
        if value.is_empty()
            || value.len() > 39
            || !value.as_bytes()[0].is_ascii_alphanumeric()
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(InvalidInput);
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub struct Manifest {
    object: Map<String, Value>,
    permissions: Map<String, Value>,
}

impl Manifest {
    pub fn parse(input: &[u8]) -> Result<Self, InvalidInput> {
        if input.len() > MAX_MANIFEST_BYTES {
            return Err(InvalidInput);
        }
        let Value::Object(object) = serde_json::from_slice(input).map_err(|_| InvalidInput)? else {
            return Err(InvalidInput);
        };
        if !object.get("name").is_some_and(Value::is_string)
            || !object.get("url").is_some_and(Value::is_string)
        {
            return Err(InvalidInput);
        }
        for (key, value) in &object {
            let valid = match key.as_str() {
                "name" | "url" | "setup_url" | "description" => value.is_string(),
                "public" | "request_oauth_on_install" | "setup_on_update" => value.is_boolean(),
                "callback_urls" | "default_events" => value.as_array().is_some_and(|items| {
                    (key != "callback_urls" || items.len() <= 10)
                        && items.iter().all(Value::is_string)
                }),
                "default_permissions" => value.as_object().is_some_and(|permissions| {
                    permissions.values().all(|permission| {
                        matches!(permission.as_str(), Some("read" | "write" | "admin"))
                    })
                }),
                "hook_attributes" => value.as_object().is_some_and(|hook| {
                    hook.get("url").is_some_and(Value::is_string)
                        && hook.iter().all(|(key, value)| match key.as_str() {
                            "url" => value.is_string(),
                            "active" => value.is_boolean(),
                            _ => false,
                        })
                }),
                _ => false,
            };
            if !valid {
                return Err(InvalidInput);
            }
        }
        let permissions = object
            .get("default_permissions")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        Ok(Self {
            object,
            permissions,
        })
    }

    /// JSON for the hidden form value, before HTML attribute escaping.
    pub fn form_value(&self, redirect_url: &str) -> String {
        let mut object = self.object.clone();
        object.insert("redirect_url".into(), Value::String(redirect_url.into()));
        Value::Object(object).to_string()
    }

    pub fn default_events(&self) -> Vec<String> {
        self.object
            .get("default_events")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .map(|item| item.as_str().expect("validated").to_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn default_permissions(&self) -> &Map<String, Value> {
        &self.permissions
    }
}
