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
    GithubCreate(CreateOptions),
    GithubInstall {
        app: String,
    },
    GithubStatus(StatusOptions),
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubConnection {
    pub trust_anchors: PathBuf,
    pub api_origin: String,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateOptions {
    pub org: String,
    pub manifest: PathBuf,
    pub port: u16,
    pub wait_seconds: u64,
    pub connection: GithubConnection,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusOptions {
    pub org: String,
    pub client_id: Option<String>,
    pub connection: GithubConnection,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsageError;

fn parse_github(mut args: impl Iterator<Item = OsString>) -> Result<Command, UsageError> {
    if args.next().as_deref() != Some(std::ffi::OsStr::new("app")) {
        return Err(UsageError);
    }
    let action = args.next().ok_or(UsageError)?;
    if action != "create" && action != "install" && action != "status" {
        return Err(UsageError);
    }
    let mut flags = std::collections::BTreeMap::new();
    while let Some(flag) = args.next() {
        let name = flag.to_str().ok_or(UsageError)?;
        let allowed = match name {
            "--org" | "--trust-anchors" | "--github-api-origin" => action != "install",
            "--manifest" | "--port" | "--wait-seconds" => action == "create",
            "--client-id" => action == "status",
            "--app" => action == "install",
            _ => false,
        };
        let value = args.next().ok_or(UsageError)?;
        if !allowed
            || value.is_empty()
            || value.to_str().is_some_and(|v| v.starts_with("--"))
            || flags.insert(name.to_owned(), value).is_some()
        {
            return Err(UsageError);
        }
    }
    let text = |name: &str| -> Result<String, UsageError> {
        flags
            .get(name)
            .and_then(|v| v.to_str())
            .map(str::to_owned)
            .ok_or(UsageError)
    };
    if action == "install" {
        let app = text("--app")?;
        if !crate::github_app::valid_slug(&app) {
            return Err(UsageError);
        }
        return Ok(Command::GithubInstall { app });
    }
    let org = text("--org")?;
    crate::github_app::OrgLogin::parse(&org).map_err(|_| UsageError)?;
    let connection = GithubConnection {
        trust_anchors: flags
            .get("--trust-anchors")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/etc/ssl/certs/ca-certificates.crt")),
        api_origin: if flags.contains_key("--github-api-origin") {
            text("--github-api-origin")?
        } else {
            "https://api.github.com".into()
        },
    };
    crate::broker::BrokerOrigin::parse(&connection.api_origin).map_err(|_| UsageError)?;
    if action == "status" {
        return Ok(Command::GithubStatus(StatusOptions {
            org,
            client_id: if flags.contains_key("--client-id") {
                Some(text("--client-id")?)
            } else {
                None
            },
            connection,
        }));
    }
    let port = if flags.contains_key("--port") {
        text("--port")?.parse::<u16>().map_err(|_| UsageError)?
    } else {
        47823
    };
    let wait_seconds = if flags.contains_key("--wait-seconds") {
        text("--wait-seconds")?
            .parse::<u64>()
            .map_err(|_| UsageError)?
    } else {
        900
    };
    if port == 0
        || wait_seconds == 0
        || std::time::Instant::now()
            .checked_add(std::time::Duration::from_secs(wait_seconds))
            .is_none()
    {
        return Err(UsageError);
    }
    Ok(Command::GithubCreate(CreateOptions {
        org,
        manifest: flags
            .get("--manifest")
            .map(PathBuf::from)
            .ok_or(UsageError)?,
        port,
        wait_seconds,
        connection,
    }))
}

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
    if first == "github" {
        return parse_github(args);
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
