//! Immutable delegation views and proposals. Only Console can apply changes.
use crate::broker::{
    BrokerClient, Error,
    transport::{Clock, Entropy, Transport},
};
use serde_json::{Value, json};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Set,
    Policy,
}
impl Target {
    fn key(self) -> &'static str {
        match self {
            Self::Set => "sets",
            Self::Policy => "policies",
        }
    }
    fn create(self) -> &'static str {
        match self {
            Self::Set => "set_create",
            Self::Policy => "policy_create",
        }
    }
    fn remove(self) -> &'static str {
        match self {
            Self::Set => "set_retire",
            Self::Policy => "policy_revoke",
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    List(Target),
    Show {
        target: Target,
        id: String,
    },
    Create {
        change: Value,
    },
    Remove {
        target: Target,
        id: String,
    },
    Clone {
        target: Target,
        source: String,
        name: String,
    },
    Permissions,
}
pub fn valid_name(value: &str) -> bool {
    !value.trim().is_empty()
        && value == value.trim()
        && value.chars().count() <= 100
        && !value.chars().any(char::is_control)
}
pub fn valid_id(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str, Error> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or(Error::InvalidResponse)
}
fn array<'a>(value: &'a Value, key: &str) -> Result<&'a Vec<Value>, Error> {
    value
        .get(key)
        .and_then(Value::as_array)
        .ok_or(Error::InvalidResponse)
}
fn timestamp(value: &Value) -> bool {
    value.as_u64().is_some_and(|n| n <= 9_007_199_254_740_991)
}
fn nullable_time(value: &Value) -> bool {
    value.is_null() || timestamp(value)
}
fn valid_permissions(value: &Value) -> bool {
    let Some(items) = value.as_array() else {
        return false;
    };
    if !(1..=256).contains(&items.len()) {
        return false;
    }
    let mut seen = HashSet::new();
    items.iter().all(|item| {
        let (Ok(provider), Ok(resource), Ok(operation)) = (
            text(item, "provider"),
            text(item, "resource"),
            text(item, "operation"),
        ) else {
            return false;
        };
        let valid_resource = [
            "github:repository:",
            "github:repositories:",
            "github:organization:",
        ]
        .iter()
        .any(|prefix| {
            resource.strip_prefix(prefix).is_some_and(|id| {
                !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()) && !id.starts_with('0')
            })
        });
        let valid_operation = operation
            .strip_prefix("github:")
            .and_then(|s| s.split_once(':'))
            .is_some_and(|(name, level)| {
                !name.is_empty()
                    && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                    && matches!(level, "read" | "write" | "admin")
            });
        provider == "github"
            && valid_resource
            && valid_operation
            && item.as_object().is_some_and(|o| o.len() == 3)
            && seen.insert((resource, operation))
    })
}
pub struct Catalog(Value);
impl Catalog {
    pub(crate) fn parse(value: Value) -> Result<Self, Error> {
        if !timestamp(&value["now"]) || text(&value, "humanId")?.is_empty() {
            return Err(Error::InvalidResponse);
        }
        for key in ["sets", "policies", "sessions", "proposals"] {
            array(&value, key)?;
        }
        for target in [Target::Set, Target::Policy] {
            let mut ids = HashSet::new();
            for item in array(&value, target.key())? {
                let id = text(item, "id")?;
                if !valid_id(id)
                    || !ids.insert(id)
                    || !valid_name(text(item, "name")?)
                    || !timestamp(&item["createdAt"])
                    || !item.get("description").is_some_and(|v| {
                        v.as_str().is_some_and(|s| {
                            s.chars().count() <= 500 && !s.chars().any(char::is_control)
                        })
                    })
                {
                    return Err(Error::InvalidResponse);
                }
                let valid = match target {
                    Target::Set => {
                        valid_permissions(&item["permissions"])
                            && item.get("retiredAt").is_some_and(nullable_time)
                    }
                    Target::Policy => {
                        valid_id(text(item, "permissionSetId")?)
                            && valid_policy_fields(item)
                            && item.get("revokedAt").is_some_and(nullable_time)
                    }
                };
                if !valid {
                    return Err(Error::InvalidResponse);
                }
            }
        }
        for session in array(&value, "sessions")? {
            if text(session, "id")?.is_empty()
                || text(session, "label")?.chars().any(char::is_control)
                || !timestamp(&session["expiresAt"])
            {
                return Err(Error::InvalidResponse);
            }
        }
        Ok(Self(value))
    }
    fn find(&self, target: Target, id: &str) -> Result<&Value, Error> {
        array(&self.0, target.key())?
            .iter()
            .find(|item| item["id"] == id)
            .ok_or(Error::NotFound)
    }
    fn change(&self, action: &Action, session_id: &str) -> Result<Value, Error> {
        let mut change = match action {
            Action::Create { change } => change.clone(),
            Action::Remove { target, id } => {
                self.find(*target, id)?;
                return Ok(json!({"kind":target.remove(),"id":id}));
            }
            Action::Clone {
                target,
                source,
                name,
            } => {
                let source = self.find(*target, source)?;
                let mut change = source.clone();
                let object = change.as_object_mut().ok_or(Error::InvalidResponse)?;
                for key in ["id", "createdAt", "retiredAt", "revokedAt"] {
                    object.remove(key);
                }
                object.insert("kind".into(), json!(target.create()));
                object.insert("name".into(), json!(name));
                change
            }
            _ => return Err(Error::Invalid),
        };
        validate_change(&change)?;
        if change["kind"] == "policy_create" {
            if change["condition"]["sessionId"] == "self" {
                change["condition"]["sessionId"] = json!(session_id);
            }
            let set = self.find(Target::Set, text(&change, "permissionSetId")?)?;
            if !set["retiredAt"].is_null() {
                return Err(Error::Invalid);
            }
            if change["condition"]["kind"] == "cli-session" {
                let id = text(&change["condition"], "sessionId")?;
                if !array(&self.0, "sessions")?
                    .iter()
                    .any(|s| s["id"] == id && s["expiresAt"].as_u64() > self.0["now"].as_u64())
                {
                    return Err(Error::Invalid);
                }
            }
            if change["expiresAt"]
                .as_u64()
                .is_some_and(|expires| Some(expires) <= self.0["now"].as_u64())
            {
                return Err(Error::Invalid);
            }
        }
        Ok(change)
    }
}
fn valid_policy_fields(value: &Value) -> bool {
    let condition = &value["condition"];
    let valid_condition = match condition["kind"].as_str() {
        Some("cli") => condition.as_object().is_some_and(|o| o.len() == 1),
        Some("cli-session") => {
            condition.as_object().is_some_and(|o| o.len() == 2)
                && text(condition, "sessionId")
                    .is_ok_and(|id| !id.is_empty() && !id.chars().any(char::is_control))
        }
        _ => false,
    };
    valid_condition
        && matches!(value["rule"].as_str(), Some("Permit" | "ApprovalRequest"))
        && value.get("expiresAt").is_some_and(nullable_time)
        && value["maxGrantDuration"]
            .as_u64()
            .is_some_and(|n| (1..=3600).contains(&n))
}
pub fn validate_change(value: &Value) -> Result<(), Error> {
    let valid_common = text(value, "name").is_ok_and(valid_name)
        && text(value, "description")
            .is_ok_and(|s| s.chars().count() <= 500 && !s.chars().any(char::is_control));
    let valid = valid_common
        && match value["kind"].as_str() {
            Some("set_create") => {
                value.as_object().is_some_and(|o| o.len() == 4)
                    && valid_permissions(&value["permissions"])
            }
            Some("policy_create") => {
                value.as_object().is_some_and(|o| o.len() == 8)
                    && text(value, "permissionSetId").is_ok_and(valid_id)
                    && valid_policy_fields(value)
            }
            _ => false,
        };
    if valid { Ok(()) } else { Err(Error::Invalid) }
}
/// A successful mutation result acknowledges a pending proposal, never a change
/// to authority. No Console mutation or acceptance endpoint is available here.
pub fn execute<T: Transport, C: Clock, E: Entropy>(
    client: &mut BrokerClient<'_, T, C, E>,
    action: &Action,
    session_id: &str,
) -> Result<Value, Error> {
    if matches!(action, Action::Permissions) {
        return client.permissions();
    }
    let catalog = client.delegation()?;
    match action {
        Action::List(target) => Ok(catalog.0[target.key()].clone()),
        Action::Show { target, id } => Ok(catalog.find(*target, id)?.clone()),
        _ => {
            let change = catalog.change(action, session_id)?;
            let id = client.propose_delegation(&change)?;
            Ok(json!({"pending":true,"id":id}))
        }
    }
}
