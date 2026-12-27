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

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    Presets {
        config: PathBuf,
        session: SessionName,
        action: crate::presets::Action,
    },
    Login {
        config: PathBuf,
        session: SessionName,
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
    if first == "preset" || first == "permissions" {
        return parse_presets(first == "permissions", args);
    }
    let run = first == "run";
    if !run && first != "login" && first != "logout" {
        return Err(UsageError);
    }
    let (mut config, mut request, mut session) = (None, None, None);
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
        if option != "--config" && option != "--session" && !(run && option == "--request") {
            return Err(UsageError);
        }
        let value = args.next().ok_or(UsageError)?;
        if value.is_empty() || value == "--" || value.to_str().is_some_and(|v| v.starts_with("--"))
        {
            return Err(UsageError);
        }
        if option == "--session" {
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
            Command::Login { config, session }
        } else {
            Command::Logout { config, session }
        });
    }
    let program = args.next().filter(|p| !p.is_empty()).ok_or(UsageError)?;
    Ok(Command::Run {
        config,
        request: request.ok_or(UsageError)?,
        session,
        program,
        args: args.collect(),
    })
}

fn parse_presets(
    permissions_command: bool,
    mut args: impl Iterator<Item = OsString>,
) -> Result<Command, UsageError> {
    use crate::presets::{Action, valid_name};
    let verb = args.next().ok_or(UsageError)?;
    let verb = verb.to_str().ok_or(UsageError)?;
    if permissions_command && verb != "list" {
        return Err(UsageError);
    }
    let (mut config, mut session, mut provider) = (None, None, None);
    let mut names = Vec::new();
    let mut permissions = Vec::new();
    while let Some(option) = args.next() {
        if option.to_str().is_some_and(|v| !v.starts_with('-')) {
            let name = option.to_str().ok_or(UsageError)?;
            if !valid_name(name) {
                return Err(UsageError);
            }
            names.push(name.to_owned());
            continue;
        }
        let value = args.next().ok_or(UsageError)?;
        if value.is_empty() || value.to_str().is_some_and(|v| v.starts_with('-')) {
            return Err(UsageError);
        }
        match option.to_str() {
            Some("--config") if config.is_none() => config = Some(PathBuf::from(value)),
            Some("--session") if session.is_none() => {
                session = Some(SessionName::parse(value.to_str().ok_or(UsageError)?)?)
            }
            Some("--provider") if provider.is_none() && value == "github" => provider = Some(()),
            Some("--permission") => permissions.push(value.to_str().ok_or(UsageError)?.to_owned()),
            Some("--permissions") => permissions.extend(
                value
                    .to_str()
                    .ok_or(UsageError)?
                    .split(',')
                    .map(str::to_owned),
            ),
            _ => return Err(UsageError),
        }
    }
    provider.ok_or(UsageError)?;
    let takes_permissions = !permissions_command && matches!(verb, "create" | "update");
    if takes_permissions == permissions.is_empty() {
        return Err(UsageError);
    }
    let action = match (verb, names.as_slice()) {
        ("list", []) if permissions_command => Action::Permissions,
        ("list", []) => Action::List,
        ("show", [name]) => Action::Show { name: name.clone() },
        ("create", [name]) => Action::Create {
            name: name.clone(),
            permissions,
        },
        ("update", [name]) => Action::Update {
            name: name.clone(),
            permissions,
        },
        ("delete", [name]) => Action::Delete { name: name.clone() },
        ("clone", [source, name]) => Action::Clone {
            source: source.clone(),
            name: name.clone(),
        },
        _ => return Err(UsageError),
    };
    Ok(Command::Presets {
        config: config.ok_or(UsageError)?,
        session: session.ok_or(UsageError)?,
        action,
    })
}
