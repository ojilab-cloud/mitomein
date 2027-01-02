//! Argument parsing without Unicode conversion of paths or child arguments.
use std::{ffi::OsString, path::PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionName(String);
impl SessionName {
    pub fn parse(value: &str) -> Result<Self, UsageError> {
        let bytes = value.as_bytes();
        if !(1..=32).contains(&bytes.len())
            || !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit()
            || !bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(UsageError);
        }
        Ok(Self(value.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionTtl(u8);
impl SessionTtl {
    pub fn parse(value: &str) -> Result<Self, UsageError> {
        let hours = value.strip_suffix('h').ok_or(UsageError)?;
        let hours = hours.parse::<u8>().map_err(|_| UsageError)?;
        if !(1..=24).contains(&hours) || value != format!("{hours}h") {
            return Err(UsageError);
        }
        Ok(Self(hours))
    }
    pub fn hours(self) -> u8 {
        self.0
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    Delegation {
        config: PathBuf,
        session: SessionName,
        action: crate::delegation::Action,
    },
    Login {
        config: PathBuf,
        session: SessionName,
        session_ttl: Option<SessionTtl>,
    },
    Logout {
        config: PathBuf,
        session: SessionName,
    },
    Run {
        config: PathBuf,
        request: PathBuf,
        session: Option<SessionName>,
        program: OsString,
        args: Vec<OsString>,
    },
    /// `run --assertion`. It never falls back to `Run`, and only a named session can be used.
    RunAssertion {
        config: PathBuf,
        request: PathBuf,
        session: SessionName,
        program: OsString,
        args: Vec<OsString>,
    },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsageError;

/// `args` excludes argv[0]. No environment or filesystem access occurs here.
pub fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Command, UsageError> {
    let first = args.next().ok_or(UsageError)?;
    if first == "--help" || first == "--version" {
        if args.next().is_some() {
            return Err(UsageError);
        }
        return Ok(if first == "--help" {
            Command::Help
        } else {
            Command::Version
        });
    }
    if first == "permission-set" || first == "policy" || first == "permissions" {
        return parse_delegation(first.to_str().ok_or(UsageError)?, args);
    }
    let run = first == "run";
    if !run && first != "login" && first != "logout" {
        return Err(UsageError);
    }
    let (mut config, mut request, mut session, mut session_ttl) = (None, None, None, None);
    let mut assertion = false;
    loop {
        let Some(option) = args.next() else {
            if run {
                return Err(UsageError);
            }
            break;
        };
        if option == "--" {
            if !run {
                return Err(UsageError);
            }
            break;
        }
        if run && option == "--assertion" {
            if assertion {
                return Err(UsageError);
            }
            assertion = true;
            continue;
        }
        if option != "--config"
            && option != "--session"
            && !(run && option == "--request")
            && !(first == "login" && option == "--session-ttl")
        {
            return Err(UsageError);
        }
        let value = args.next().ok_or(UsageError)?;
        if value.is_empty() || value == "--" || value.to_str().is_some_and(|v| v.starts_with("--"))
        {
            return Err(UsageError);
        }
        if option == "--session-ttl" {
            if session_ttl.is_some() {
                return Err(UsageError);
            }
            session_ttl = Some(SessionTtl::parse(value.to_str().ok_or(UsageError)?)?);
        } else if option == "--session" {
            if session.is_some() {
                return Err(UsageError);
            }
            session = Some(SessionName::parse(value.to_str().ok_or(UsageError)?)?);
        } else {
            let slot = if option == "--config" {
                &mut config
            } else {
                &mut request
            };
            if slot.is_some() {
                return Err(UsageError);
            }
            *slot = Some(PathBuf::from(value));
        }
    }
    let config = config.ok_or(UsageError)?;
    if !run {
        let session = session.ok_or(UsageError)?;
        return Ok(if first == "login" {
            Command::Login {
                config,
                session,
                session_ttl,
            }
        } else {
            Command::Logout { config, session }
        });
    }
    let program = args.next().filter(|p| !p.is_empty()).ok_or(UsageError)?;
    if assertion {
        return Ok(Command::RunAssertion {
            config,
            request: request.ok_or(UsageError)?,
            session: session.ok_or(UsageError)?,
            program,
            args: args.collect(),
        });
    }
    Ok(Command::Run {
        config,
        request: request.ok_or(UsageError)?,
        session,
        program,
        args: args.collect(),
    })
}

fn parse_delegation(
    noun: &str,
    mut args: impl Iterator<Item = OsString>,
) -> Result<Command, UsageError> {
    use crate::delegation::{Action, Target, valid_id, valid_name, validate_change};
    use serde_json::json;
    let verb = args.next().ok_or(UsageError)?;
    let verb = verb.to_str().ok_or(UsageError)?;
    let target = if noun == "policy" {
        Target::Policy
    } else {
        Target::Set
    };
    let (mut config, mut session) = (None, None);
    let mut names = Vec::new();
    let mut permissions = Vec::new();
    let mut options = std::collections::HashMap::new();
    while let Some(option) = args.next() {
        let Some(flag) = option.to_str() else {
            return Err(UsageError);
        };
        let positional_id = names.is_empty()
            && matches!(verb, "show" | "delete" | "revoke" | "clone")
            && valid_id(flag);
        if !flag.starts_with('-') || positional_id {
            names.push(flag.to_owned());
            continue;
        }
        if flag == "--cli" {
            if options.insert(flag.to_owned(), "true".to_owned()).is_some() {
                return Err(UsageError);
            }
            continue;
        }
        let value = args.next().ok_or(UsageError)?;
        let id_value = matches!(flag, "--permission-set" | "--cli-session")
            && value.to_str().is_some_and(valid_id);
        if value.is_empty() || value.to_str().is_some_and(|v| v.starts_with('-')) && !id_value {
            return Err(UsageError);
        }
        match flag {
            "--config" if config.is_none() => config = Some(PathBuf::from(value)),
            "--session" if session.is_none() => {
                session = Some(SessionName::parse(value.to_str().ok_or(UsageError)?)?)
            }
            "--permission" if noun == "permission-set" && verb == "create" => {
                let (resource, operation) = value
                    .to_str()
                    .ok_or(UsageError)?
                    .split_once('=')
                    .ok_or(UsageError)?;
                permissions
                    .push(json!({"provider":"github","resource":resource,"operation":operation}));
            }
            "--description"
            | "--permission-set"
            | "--cli-session"
            | "--rule"
            | "--expires-at"
            | "--max-grant-duration"
                if verb == "create" =>
            {
                if options
                    .insert(
                        flag.to_owned(),
                        value.to_str().ok_or(UsageError)?.to_owned(),
                    )
                    .is_some()
                {
                    return Err(UsageError);
                }
            }
            _ => return Err(UsageError),
        }
    }
    if noun == "permissions" && (verb != "list" || !names.is_empty() || !options.is_empty()) {
        return Err(UsageError);
    }
    if verb != "create" && !options.is_empty() {
        return Err(UsageError);
    }
    let action = match (verb, names.as_slice()) {
        ("list", []) if noun == "permissions" => Action::Permissions,
        ("list", []) => Action::List(target),
        ("show", [id]) if valid_id(id) => Action::Show {
            target,
            id: id.clone(),
        },
        ("delete", [id]) if target == Target::Set && valid_id(id) => Action::Remove {
            target,
            id: id.clone(),
        },
        ("revoke", [id]) if target == Target::Policy && valid_id(id) => Action::Remove {
            target,
            id: id.clone(),
        },
        ("clone", [source, name]) if valid_id(source) && valid_name(name.trim()) => Action::Clone {
            target,
            source: source.clone(),
            name: name.trim().to_owned(),
        },
        ("create", [name]) => {
            let description = options.remove("--description").unwrap_or_default();
            let change = if target == Target::Set {
                json!({"kind":"set_create","name":name.trim(),"description":description,"permissions":permissions})
            } else {
                let permission_set = options.remove("--permission-set").ok_or(UsageError)?;
                let rule = options.remove("--rule").ok_or(UsageError)?;
                let condition = match (options.remove("--cli"), options.remove("--cli-session")) {
                    (Some(_), None) => json!({"kind":"cli"}),
                    (None, Some(id)) => json!({"kind":"cli-session","sessionId":id}),
                    _ => return Err(UsageError),
                };
                let expires = options
                    .remove("--expires-at")
                    .map(|v| v.parse::<u64>().map_err(|_| UsageError))
                    .transpose()?;
                let duration = options
                    .remove("--max-grant-duration")
                    .map(|v| v.parse::<u64>().map_err(|_| UsageError))
                    .transpose()?
                    .unwrap_or(600);
                json!({"kind":"policy_create","name":name.trim(),"description":description,"condition":condition,"permissionSetId":permission_set,"rule":rule,"expiresAt":expires,"maxGrantDuration":duration})
            };
            if !options.is_empty() {
                return Err(UsageError);
            }
            validate_change(&change).map_err(|_| UsageError)?;
            Action::Create { change }
        }
        _ => return Err(UsageError),
    };
    Ok(Command::Delegation {
        config: config.ok_or(UsageError)?,
        session: session.ok_or(UsageError)?,
        action,
    })
}
