//! GitHub App tool arguments preserve non-Unicode paths.
use std::{ffi::OsString, path::PathBuf};

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    GithubCreate(CreateOptions),
    GithubInstall { app: String },
    GithubStatus(StatusOptions),
    GithubAdmin(AdminOptions),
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
pub enum AdminAction {
    Plan,
    Apply,
    Approval,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminOptions {
    pub action: AdminAction,
    pub status: StatusOptions,
    pub manifest: PathBuf,
    pub wait_seconds: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsageError;

pub fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Command, UsageError> {
    let action = args.next().ok_or(UsageError)?;
    if action == "--help" || action == "--version" {
        if args.next().is_some() {
            return Err(UsageError);
        }
        return Ok(if action == "--help" {
            Command::Help
        } else {
            Command::Version
        });
    }
    let admin = action == "plan" || action == "apply" || action == "approval";
    if action != "create" && action != "install-url" && action != "status" && !admin {
        return Err(UsageError);
    }
    let mut flags = std::collections::BTreeMap::new();
    while let Some(flag) = args.next() {
        let name = flag.to_str().ok_or(UsageError)?;
        let allowed = match name {
            "--org" | "--trust-anchors" | "--github-api-origin" => action != "install-url",
            "--manifest" => action == "create" || admin,
            "--port" => action == "create",
            "--wait-seconds" => action == "create" || action == "apply" || action == "approval",
            "--client-id" => action == "status" || admin,
            "--app" => action == "install-url",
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
    if action == "install-url" {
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
    mitomein::broker::BrokerOrigin::parse(&connection.api_origin).map_err(|_| UsageError)?;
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
    if admin {
        return Ok(Command::GithubAdmin(AdminOptions {
            action: if action == "plan" {
                AdminAction::Plan
            } else if action == "apply" {
                AdminAction::Apply
            } else {
                AdminAction::Approval
            },
            status: StatusOptions {
                org,
                client_id: if flags.contains_key("--client-id") {
                    Some(text("--client-id")?)
                } else {
                    None
                },
                connection,
            },
            manifest: flags
                .get("--manifest")
                .map(PathBuf::from)
                .ok_or(UsageError)?,
            wait_seconds,
        }));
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
