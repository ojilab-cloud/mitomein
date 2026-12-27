//! Named Permission Set views and proposals. Only Console can apply changes.
use crate::broker::{
    BrokerClient, Error,
    transport::{Clock, Entropy, Transport},
};
use serde_json::{Value, json};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    List,
    Show {
        name: String,
    },
    Create {
        name: String,
        permissions: Vec<String>,
    },
    Update {
        name: String,
        permissions: Vec<String>,
    },
    Delete {
        name: String,
    },
    Clone {
        source: String,
        name: String,
    },
    Permissions,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resource {
    Repository,
    Organization,
    Unknown,
}
#[derive(Debug)]
pub struct Preset {
    pub name: String,
    pub version: u64,
    pub builtin: bool,
    pub permissions: Vec<String>,
}
impl Preset {
    fn json(&self) -> Value {
        json!({"provider":"github","name":self.name,"version":self.version,"builtin":self.builtin,"permissions":self.permissions})
    }
}
#[derive(Debug)]
pub struct Permission {
    pub name: String,
    pub level: String,
    pub resource: Resource,
    pub levels: Vec<String>,
    pub mandatory: bool,
}
impl Permission {
    fn json(&self) -> Value {
        let resource = match self.resource {
            Resource::Repository => "repository",
            Resource::Organization => "organization",
            Resource::Unknown => "unknown",
        };
        json!({"name":self.name,"level":self.level,"resource":resource,"levels":self.levels,"mandatory":self.mandatory})
    }
}
#[derive(Debug)]
pub struct Change {
    pub name: String,
    pub base_version: u64,
    pub permissions: Vec<String>,
}
impl Change {
    pub(crate) fn json(&self) -> Value {
        json!({"provider":"github","name":self.name,"baseVersion":self.base_version,"permissions":self.permissions})
    }
}
#[derive(Debug)]
pub struct Catalog {
    pub presets: Vec<Preset>,
    pub permissions: Vec<Permission>,
}
pub fn valid_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}
fn text(value: &Value, key: &str) -> Result<String, Error> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or(Error::InvalidResponse)
}
fn strings(value: &Value, key: &str) -> Result<Vec<String>, Error> {
    array(value, key)?
        .iter()
        .map(|v| v.as_str().map(str::to_owned).ok_or(Error::InvalidResponse))
        .collect()
}
fn array<'a>(value: &'a Value, key: &str) -> Result<&'a Vec<Value>, Error> {
    value
        .get(key)
        .and_then(Value::as_array)
        .ok_or(Error::InvalidResponse)
}
fn boolean(value: &Value, key: &str) -> Result<bool, Error> {
    value
        .get(key)
        .and_then(Value::as_bool)
        .ok_or(Error::InvalidResponse)
}
fn version(value: &Value, key: &str) -> Result<u64, Error> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .filter(|v| *v <= 9_007_199_254_740_991)
        .ok_or(Error::InvalidResponse)
}
fn github_name(value: &Value) -> Result<String, Error> {
    let name = text(value, "name")?;
    if text(value, "provider")? != "github" || !valid_name(&name) {
        return Err(Error::InvalidResponse);
    }
    Ok(name)
}
impl Catalog {
    pub(crate) fn parse(value: Value) -> Result<Self, Error> {
        let mut presets = Vec::new();
        let mut names = std::collections::HashSet::new();
        for value in array(&value, "presets")? {
            let preset = Preset {
                name: github_name(value)?,
                version: version(value, "version")?,
                builtin: boolean(value, "builtin")?,
                permissions: strings(value, "permissions")?,
            };
            if preset.version == 0
                || preset.permissions.is_empty()
                || !names.insert(preset.name.clone())
            {
                return Err(Error::InvalidResponse);
            }
            presets.push(preset);
        }
        let mut permissions = Vec::new();
        let mut names = std::collections::HashSet::new();
        for value in array(&value, "permissions")? {
            let resource = match text(value, "resource")?.as_str() {
                "repository" => Resource::Repository,
                "organization" => Resource::Organization,
                "unknown" => Resource::Unknown,
                _ => return Err(Error::InvalidResponse),
            };
            let permission = Permission {
                name: text(value, "name")?,
                level: text(value, "level")?,
                resource,
                levels: strings(value, "levels")?,
                mandatory: boolean(value, "mandatory")?,
            };
            if !names.insert(permission.name.clone()) {
                return Err(Error::InvalidResponse);
            }
            permissions.push(permission);
        }
        for value in array(&value, "proposals")? {
            github_name(value)?;
            version(value, "baseVersion")?;
            strings(value, "permissions")?;
        }
        Ok(Self {
            presets,
            permissions,
        })
    }
    fn find(&self, name: &str) -> Result<&Preset, Error> {
        self.presets
            .iter()
            .find(|preset| preset.name == name)
            .ok_or(Error::NotFound)
    }
    fn validate_permissions(&self, permissions: &[String]) -> Result<(), Error> {
        if permissions.is_empty() {
            return Err(Error::Invalid);
        }
        let mut resource = None;
        let mut exact = std::collections::HashSet::new();
        for permission in permissions {
            let (name, level) = permission.split_once(':').ok_or(Error::Invalid)?;
            let supported = self
                .permissions
                .iter()
                .find(|p| p.name == name)
                .ok_or(Error::Invalid)?;
            if supported.resource == Resource::Unknown
                || !supported.levels.iter().any(|l| l == level)
                || !exact.insert(permission)
                || resource.is_some_and(|r| r != supported.resource)
            {
                return Err(Error::Invalid);
            }
            resource = Some(supported.resource);
        }
        Ok(())
    }
    fn change(&self, action: &Action) -> Result<Change, Error> {
        let (name, base_version, permissions) = match action {
            Action::Create { name, permissions } => {
                if self.presets.iter().any(|p| p.name == *name) {
                    return Err(Error::Conflict);
                }
                (name, 0, permissions.clone())
            }
            Action::Update { name, permissions } => {
                let preset = self.find(name)?;
                if preset.builtin {
                    return Err(Error::Invalid);
                }
                (name, preset.version, permissions.clone())
            }
            Action::Delete { name } => {
                let preset = self.find(name)?;
                if preset.builtin {
                    return Err(Error::Invalid);
                }
                return Ok(Change {
                    name: name.clone(),
                    base_version: preset.version,
                    permissions: vec![],
                });
            }
            Action::Clone { source, name } => {
                if self.presets.iter().any(|p| p.name == *name) {
                    return Err(Error::Conflict);
                }
                (name, 0, self.find(source)?.permissions.clone())
            }
            _ => return Err(Error::Invalid),
        };
        if !valid_name(name) {
            return Err(Error::Invalid);
        }
        self.validate_permissions(&permissions)?;
        Ok(Change {
            name: name.clone(),
            base_version,
            permissions,
        })
    }
}
/// Reads the current catalog and submits at most one proposal. A pending result
/// never means that the Permission Set or a delegation policy was changed.
pub fn execute<T: Transport, C: Clock, E: Entropy>(
    client: &mut BrokerClient<'_, T, C, E>,
    action: &Action,
) -> Result<Value, Error> {
    let catalog = client.presets()?;
    match action {
        Action::List => Ok(Value::Array(
            catalog.presets.iter().map(Preset::json).collect(),
        )),
        Action::Show { name } => Ok(catalog.find(name)?.json()),
        Action::Permissions => Ok(Value::Array(
            catalog.permissions.iter().map(Permission::json).collect(),
        )),
        _ => {
            client.propose_preset(&catalog.change(action)?)?;
            Ok(json!({"pending":true}))
        }
    }
}
