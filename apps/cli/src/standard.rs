//! Opt-in shell integration. The CLI selects a request, never a grant.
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
    permissions: Value,
    command: Command,
    intent: String,
}

fn isolated(program: &str) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        // A read-only directory without user dotfiles, hosts.yml or gh aliases.
        .env("HOME", "/proc/self")
        .env("GH_CONFIG_DIR", "/proc/self")
        .env("GH_HOST", "github.com")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GH_NO_UPDATE_NOTIFIER", "1");
    for key in [
        "PATH",
        "TERM",
        "LANG",
        "LC_ALL",
        "GH_PROMPT_DISABLED",
        "NO_COLOR",
    ] {
        if let Some(value) = env::var_os(key) {
            cmd.env(key, value);
        }
    }
    cmd
}

fn origin(push: bool) -> Option<String> {
    let mut cmd = isolated("git");
    cmd.args(["remote", "get-url", "--all"]);
    if push {
        cmd.arg("--push");
    }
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
        ("fetch" | "pull" | "push", []) | ("fetch" | "pull" | "push", ["origin", ..])
            if rest.iter().all(|arg| !arg.starts_with('-')) =>
        {
            origin(op == "push")?
        }
        ("pull", ["--ff-only", "origin", ..]) | ("push", ["--dry-run", "origin", ..])
            if rest[2..].iter().all(|arg| !arg.starts_with('-')) =>
        {
            origin(op == "push")?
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
    for setting in [
        "credential.helper=",
        &helper,
        "credential.useHttpPath=true",
        "http.extraHeader=",
        "http.followRedirects=false",
        "core.askPass=",
        "submodule.recurse=false",
        "fetch.recurseSubmodules=false",
        "push.recurseSubmodules=no",
        "core.hooksPath=/dev/null",
        "protocol.allow=never",
        "protocol.https.allow=always",
    ] {
        cmd.args(["-c", setting]);
    }
    cmd.args(args);
    if rest.is_empty() {
        cmd.arg("origin");
    }
    let level = if op == "push" { "write" } else { "read" };
    Some(Plan {
        repository,
        command: cmd,
        permissions: json!({"metadata":"read","contents":level}),
        intent: format!("git {op}"),
    })
}

fn gh(args: &[&str]) -> Option<Plan> {
    let mut cmd = isolated("gh");
    let (repo, permissions, intent) = match args {
        ["api", path, opts @ ..] => {
            let path = path.trim_start_matches('/').strip_prefix("repos/")?;
            let mut parts = path.split('/');
            let repo = format!("{}/{}", parts.next()?, parts.next()?);
            let permissions = match parts.collect::<Vec<_>>().as_slice() {
                [] => json!({"metadata":"read"}),
                ["issues"] | ["issues", _] => json!({"metadata":"read","issues":"read"}),
                ["pulls"] | ["pulls", _] => json!({"metadata":"read","pull_requests":"read"}),
                ["branches"] | ["commits"] => json!({"metadata":"read","contents":"read"}),
                _ => return None,
            };
            if !path.split('/').all(component) || !matches!(opts, [] | ["--jq", _]) {
                return None;
            }
            cmd.args(["api", "--method", "GET", "--hostname", "github.com"])
                .args(opts)
                .arg(format!("repos/{path}"));
            (repo, permissions, "gh api GET")
        }
        [group, action, rest @ ..] => {
            cmd.args([group, action]);
            let mut opts = rest.iter().copied();
            let mut repo = None;
            let mut head = false;
            let mut number = false;
            let (permissions, intent) = match (*group, *action) {
                ("issue", "list") => (json!({"metadata":"read","issues":"read"}), "gh issue list"),
                ("pr", "create") => (
                    json!({"metadata":"read","pull_requests":"write"}),
                    "gh pr create",
                ),
                ("pr", "merge") => (
                    json!({"metadata":"read","pull_requests":"read","contents":"write"}),
                    "gh pr merge",
                ),
                _ => return None,
            };
            while let Some(opt) = opts.next() {
                match (*action, opt) {
                    (_, "-R" | "--repo") if repo.is_none() => repo = Some(opts.next()?.to_owned()),
                    ("list", "--limit" | "-L" | "--json" | "--state" | "--jq")
                    | ("create", "--title" | "--body" | "--base" | "-t" | "-b" | "-B") => {
                        cmd.args([opt, opts.next()?]);
                    }
                    ("create", "--head" | "-H") => {
                        let branch = opts.next()?;
                        if branch.is_empty() || branch.contains(':') {
                            return None;
                        }
                        head = true;
                        cmd.args([opt, branch]);
                    }
                    ("create", "--draft") | ("merge", "--squash" | "--merge" | "--rebase") => {
                        cmd.arg(opt);
                    }
                    ("merge", "--match-head-commit") => {
                        let sha = opts.next()?;
                        if sha.len() != 40 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return None;
                        }
                        cmd.args([opt, sha]);
                    }
                    ("merge", n) if !number && n.parse::<u64>().ok()? > 0 => {
                        number = true;
                        cmd.arg(n);
                    }
                    _ => return None,
                }
            }
            if (*action == "create" && !head) || (*action == "merge" && !number) {
                return None;
            }
            let repo = match repo {
                Some(repo) => repo,
                None => github(&origin(false)?)?.to_owned(),
            };
            cmd.args(["-R", &repo]);
            (repo, permissions, intent)
        }
        _ => return None,
    };
    Some(Plan {
        repository: repo,
        command: cmd,
        permissions,
        intent: intent.into(),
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
            "repositoryIds": [id], "permissions": plan.permissions,
        }
    });
    let submission = request_body(&serde_json::to_vec(&request).ok()?, &mut SystemEntropy).ok()?;
    Some(super::named(&config, &session, &submission, plan.command))
}
