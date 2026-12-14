//! Argument parsing without Unicode conversion of paths or child arguments.
use std::{ffi::OsString, path::PathBuf};

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    Run {
        config: PathBuf,
        request: PathBuf,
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
    if first != "run" {
        return Err(UsageError);
    }
    let (mut config, mut request) = (None, None);
    loop {
        let option = args.next().ok_or(UsageError)?;
        if option == "--" {
            break;
        }
        let slot = if option == "--config" {
            &mut config
        } else if option == "--request" {
            &mut request
        } else {
            return Err(UsageError);
        };
        if slot.is_some() {
            return Err(UsageError);
        }
        let value = args.next().ok_or(UsageError)?;
        if value.is_empty() || value == "--" || value == "--config" || value == "--request" {
            return Err(UsageError);
        }
        *slot = Some(PathBuf::from(value));
    }
    let program = args.next().filter(|p| !p.is_empty()).ok_or(UsageError)?;
    Ok(Command::Run {
        config: config.ok_or(UsageError)?,
        request: request.ok_or(UsageError)?,
        program,
        args: args.collect(),
    })
}
