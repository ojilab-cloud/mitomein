//! Opt-in shell integration. The CLI selects a request, never a grant.
use crate::git::{isolated, settings};
use mitomein::{
    broker::transport::SystemEntropy,
    command::SessionName,
    config::{ProviderRevocation, RunConfig, request_body},
};
use serde_json::{Value, json};
use std::{
    env, fs,
    path::PathBuf,
    process::{Command, ExitCode},
};

pub const SHELL: &str = r#"git() {
  case "${1-}" in
    clone|fetch|pull|push|ls-remote) command mitomein github git "$@" ;;
    --version|--help) command git "$@" ;;
    -*) echo 'Use a Git subcommand first in Mitomein mode.' >&2; return 2 ;;
    *) command git "$@" ;;
  esac
}
gh() { command mitomein github gh "$@"; }"#;

struct Plan {
    repository: String,
    command: Command,
    intent: String,
}

fn origin() -> Option<String> {
    let mut cmd = isolated("git");
    cmd.args(["remote", "get-url", "--all"]);
    let result = cmd.arg("origin").output().ok()?;
    let url = String::from_utf8(result.stdout).ok()?;
    (result.status.success() && url.lines().count() == 1).then(|| url.trim_end().to_owned())
}
fn github(url: &str) -> Option<&str> {
    let path = url.strip_prefix("https://github.com/")?;
    Some(path.strip_suffix(".git").unwrap_or(path))
}
fn component(s: &str) -> bool {
    s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}
fn git(args: &[&str]) -> Option<Plan> {
    let (&op, rest) = args.split_first()?;
    let mut cmd = isolated("git");
    let url = match (op, rest) {
        ("ls-remote", ["--heads" | "--tags" | "--refs" | "--symref", url, ..])
            if rest.len() <= 3 && !rest[1..].iter().any(|s| s.starts_with('-')) =>
        {
            url.to_string()
        }
        ("clone" | "ls-remote", [url, ..])
            if rest.len() <= 2 && !rest.iter().any(|s| s.starts_with('-')) =>
        {
            url.to_string()
        }
        ("clone", ["--depth", n, url, ..])
            if n.parse::<u32>().ok()? > 0
                && rest.len() <= 4
                && !rest[2..].iter().any(|s| s.starts_with('-')) =>
        {
            url.to_string()
        }
        ("fetch" | "pull", []) | ("fetch" | "pull", ["origin", ..])
            if rest.iter().all(|arg| !arg.starts_with('-')) =>
        {
            origin()?
        }
        ("pull", ["--ff-only", "origin", ..])
            if rest[2..].iter().all(|arg| !arg.starts_with('-')) =>
        {
            origin()?
        }
        _ => return None,
    };
    let repository = github(&url)?.to_owned();
    let (owner, name) = repository.split_once('/')?;
    if !component(owner) || !component(name) {
        return None;
    }
    // Git broadcasts store/erase to all configured helpers. Reset the list and
    // answer only get for this exact path, without placing the token in argv.
    let helper = format!(
        r#"credential.helper=!f() {{ [ "$1" = get ] || exit 0; while IFS= read -r field; do case "$field" in protocol=https) p=1;; host=github.com) h=1;; path={repository}|path={repository}.git) r=1;; esac; done; if [ "$p$h$r" = 111 ]; then printf 'username=x-access-token\npassword=%s\n' "$GH_TOKEN"; else echo quit=true; fi; }}; f"#
    );
    for setting in settings(&helper) {
        cmd.args(["-c", setting]);
    }
    cmd.args(args);
    if rest.is_empty() {
        cmd.arg("origin");
    }
    Some(Plan {
        repository,
        command: cmd,
        intent: format!("git {op}"),
    })
}

fn gh(args: &[&str]) -> Option<Plan> {
    let ["api", path, opts @ ..] = args else {
        return None;
    };
    let path = path.trim_start_matches('/').strip_prefix("repos/")?;
    let (repository, operation) = path.rsplit_once('/')?;
    if !matches!(operation, "branches" | "commits") || !matches!(opts, [] | ["--jq", _]) {
        return None;
    }
    let mut command = isolated("gh");
    command
        .args(["api", "--method", "GET", "--hostname", "github.com"])
        .args(opts)
        .arg(format!("repos/{path}"));
    Some(Plan {
        repository: repository.to_owned(),
        command,
        intent: "gh api GET".into(),
    })
}

pub fn run() -> Option<ExitCode> {
    let args = env::args_os()
        .skip(2)
        .map(|a| a.into_string().ok())
        .collect::<Option<Vec<_>>>()?;
    let words = args.iter().map(String::as_str).collect::<Vec<_>>();
    let plan = match words.as_slice() {
        ["git", args @ ..] => git(args)?,
        ["gh", args @ ..] => gh(args)?,
        _ => return None,
    };
    let (owner, name) = plan.repository.split_once('/')?;
    if !component(owner) || !component(name) {
        return None;
    }
    let path = PathBuf::from(env::var_os("MITOMEIN_CONFIG")?);
    if !path.is_absolute() {
        return None;
    }
    let registry: Value =
        serde_json::from_slice(&fs::read(path.with_file_name("repositories.json")).ok()?).ok()?;
    if registry["owner"] != owner {
        return None;
    }
    let id = registry["repositories"].get(name)?.as_u64()?;
    let session = SessionName::parse(registry["session"].as_str()?).ok()?;
    let mut config = RunConfig::parse(&fs::read(path).ok()?).ok()?;
    if config.provider_revocation != ProviderRevocation::Recipient {
        return None;
    }
    config.trust_anchors = fs::read(&config.trust_anchors_file).ok()?;
    let request = json!({
        "intent": plan.intent, "environment": "development", "grantDurationSeconds": 120,
        "github": {
            "organizationId": registry["organizationId"], "installationId": registry["installationId"],
            "repositoryIds": [id], "permissions": {"metadata":"read","contents":"read"},
        }
    });
    let submission = request_body(&serde_json::to_vec(&request).ok()?, &mut SystemEntropy).ok()?;
    Some(super::named(&config, &session, &submission, plan.command))
}
