//! Opt-in shell integration. The CLI selects a request, never a grant.
use crate::git::{Push, isolated, push_origin, settings};
use mitomein::{
    broker::transport::SystemEntropy,
    command::SessionName,
    config::{ProviderRevocation, RunConfig, request_body},
};
use serde_json::{Value, json};
use std::{
    env, fs,
    os::unix::fs::DirBuilderExt,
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

mod gh;

struct Plan {
    repository: String,
    command: Command,
    intent: String,
    permissions: Value,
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
    git_plan(args, |push| {
        if push {
            push_origin(&env::current_dir().ok()?)
        } else {
            origin()
        }
    })
}

fn git_plan(args: &[&str], origin: impl FnOnce(bool) -> Option<String>) -> Option<Plan> {
    let (&op, rest) = args.split_first()?;
    let mut cmd = isolated("git");
    let push = if op == "push" {
        Some(Push::parse(rest)?)
    } else {
        None
    };
    let url = match (op, rest) {
        ("push", _) => origin(true)?,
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
            origin(false)?
        }
        ("pull", ["--ff-only", "origin", ..])
            if rest[2..].iter().all(|arg| !arg.starts_with('-')) =>
        {
            origin(false)?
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
    let mut permissions = json!({"metadata": "read", "contents": "read"});
    if let Some(push) = push {
        permissions["contents"] = json!("write");
        if push.workflows {
            permissions["workflows"] = json!("write");
        }
        // A literal, verified URL and explicit branch refspec avoid origin's
        // pushurl, configured refspecs, mirror mode and remote receive-pack.
        cmd.args([
            "-c",
            "push.followTags=false",
            "push",
            "--",
            &url,
            &push.refspec,
        ]);
    } else {
        cmd.args(args);
        if rest.is_empty() {
            cmd.arg("origin");
        }
    }
    Some(Plan {
        repository,
        command: cmd,
        intent: format!("git {op}"),
        permissions,
    })
}

pub fn run() -> Option<ExitCode> {
    let args = env::args_os()
        .skip(2)
        .map(|a| a.into_string().ok())
        .collect::<Option<Vec<_>>>()?;
    let words = args.iter().map(String::as_str).collect::<Vec<_>>();
    let mut plan = match words.as_slice() {
        ["git", args @ ..] => git(args)?,
        ["gh", args @ ..] => gh::plan(args, origin)?,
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
    // gh downloads the entire log archive before printing it. Keep the isolated
    // HOME read-only and never share that archive across delegated commands.
    let cache = if plan.command.get_program() == "gh"
        && plan
            .command
            .get_args()
            .any(|arg| arg == "--log" || arg == "--log-failed")
    {
        let root = PathBuf::from(env::var_os("XDG_RUNTIME_DIR")?);
        if !root.is_absolute() {
            return None;
        }
        let mut random = [0; 16];
        getrandom::fill(&mut random).ok()?;
        let dir = root.join(format!("mitomein-gh-{:032x}", u128::from_ne_bytes(random)));
        fs::DirBuilder::new().mode(0o700).create(&dir).ok()?;
        plan.command.env("XDG_CACHE_HOME", &dir);
        Some(dir)
    } else {
        None
    };
    let result = super::named(&config, &session, &submission, plan.command);
    if let Some(dir) = cache
        && fs::remove_dir_all(dir).is_err()
    {
        eprintln!("Could not remove the temporary GitHub Actions log cache.");
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_requests_minimum_permissions_and_only_an_explicit_workflow_push_adds_workflows() {
        let url = "https://github.com/owner/repo.git";
        for args in [
            vec!["clone", url],
            vec!["ls-remote", "--heads", url],
            vec!["fetch"],
            vec!["pull", "--ff-only", "origin", "main"],
        ] {
            let plan = git_plan(&args, |push| {
                assert!(!push);
                Some(url.into())
            })
            .unwrap();
            assert_eq!(plan.repository, "owner/repo");
            assert_eq!(
                plan.permissions,
                json!({"metadata":"read", "contents":"read"})
            );
        }
        for workflows in [false, true] {
            let mut args = vec!["push"];
            if workflows {
                args.push("--workflows");
            }
            args.extend(["origin", "HEAD:refs/heads/topic"]);
            let plan = git_plan(&args, |push| {
                assert!(push);
                Some(url.into())
            })
            .unwrap();
            let expected = if workflows {
                json!({"metadata":"read", "contents":"write", "workflows":"write"})
            } else {
                json!({"metadata":"read", "contents":"write"})
            };
            assert_eq!(plan.repository, "owner/repo");
            assert_eq!(plan.permissions, expected);
            let words = plan
                .command
                .get_args()
                .map(|word| word.to_str().unwrap())
                .collect::<Vec<_>>();
            assert!(words.ends_with(&[
                "-c",
                "push.followTags=false",
                "push",
                "--",
                url,
                "HEAD:refs/heads/topic"
            ]));
            assert!(!words.contains(&"--workflows"));
            assert!(!words.contains(&"origin"));
        }
        for args in [
            vec!["push", "--all"],
            vec!["push", "origin", "--force"],
            vec!["push", "origin", "topic", "other"],
            vec!["fetch", "--workflows", "origin"],
        ] {
            assert!(
                git_plan(&args, |_| panic!(
                    "unsupported input must not resolve origin"
                ))
                .is_none()
            );
        }
        assert!(git_plan(&["push", "origin", "topic"], |_| None).is_none());
        assert!(
            git_plan(&["push", "origin", "topic"], |_| Some(
                "https://elsewhere.test/owner/repo.git".into()
            ))
            .is_none()
        );
    }
}
