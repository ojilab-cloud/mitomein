//! Closed gh grammar: resolve one repository, then rebuild an explicit command.
use super::{Plan, component, github, isolated};
use serde_json::{Value, json};

fn repository(value: &str) -> Option<String> {
    let (owner, name) = value.split_once('/')?;
    (component(owner) && component(name)).then(|| value.to_owned())
}
fn number(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|b| b.is_ascii_digit())
        && value.parse::<u64>().is_ok_and(|n| n > 0)
}
fn branch(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with(['-', '/'])
        && !value.ends_with(['/', '.'])
        && !value.contains([':', '@', '\\', ' ', '~', '^', '?', '*', '['])
        && !value.contains("..")
        && !value.contains("//")
        && value
            .split('/')
            .all(|part| component(part) && !part.ends_with(".lock"))
}
fn permissions(scopes: &[(&str, &str)]) -> Value {
    let mut value = json!({"metadata":"read"});
    for (name, level) in scopes {
        value[*name] = json!(level);
    }
    value
}

/// Only the caller's isolated origin lookup is used; tests need no Git process.
pub(super) fn plan(args: &[&str], origin: impl FnOnce() -> Option<String>) -> Option<Plan> {
    if args.first() == Some(&"api") {
        return api(&args[1..]);
    }
    let mut repo = None;
    let mut words = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if matches!(args[i], "-R" | "--repo") {
            if repo.is_some() {
                return None;
            }
            repo = Some(repository(args.get(i + 1)?)?);
            i += 2;
        } else {
            words.push(args[i]);
            i += 1;
        }
    }
    let repo = match repo {
        Some(repo) => repo,
        None => repository(github(&origin()?)?)?,
    };
    let [group, operation, rest @ ..] = words.as_slice() else {
        return None;
    };
    let mut command = isolated("gh");
    command.env("GH_PROMPT_DISABLED", "1");
    command.args([*group, *operation, "--repo", &repo]);
    let scopes = match (*group, *operation) {
        ("issue", "list") => {
            options(
                rest,
                &[],
                &[
                    "--state",
                    "--label",
                    "--assignee",
                    "--author",
                    "--limit",
                    "--json",
                    "--jq",
                ],
                &mut command,
            )?;
            vec![("issues", "read")]
        }
        ("pr", "list") => {
            options(
                rest,
                &["--draft"],
                &[
                    "--state",
                    "--label",
                    "--assignee",
                    "--author",
                    "--base",
                    "--head",
                    "--limit",
                    "--json",
                    "--jq",
                ],
                &mut command,
            )?;
            vec![("pull_requests", "read")]
        }
        ("issue" | "pr", "view") => {
            let rest = identifier(rest, &mut command)?;
            options(rest, &["--comments"], &["--json", "--jq"], &mut command)?;
            vec![(
                if *group == "issue" {
                    "issues"
                } else {
                    "pull_requests"
                },
                "read",
            )]
        }
        ("issue", "create") => {
            required(rest, &["--title", "--body"])?;
            options(
                rest,
                &[],
                &["--title", "--body", "--label", "--assignee"],
                &mut command,
            )?;
            vec![("issues", "write")]
        }
        ("pr", "create") => {
            // No --fill, editor, fork, or implicit push. --head must name an
            // already-pushed branch in this repository, never OWNER:BRANCH.
            required(rest, &["--title", "--body", "--head"])?;
            options(
                rest,
                &["--draft"],
                &["--title", "--body", "--head", "--base"],
                &mut command,
            )?;
            vec![("pull_requests", "write"), ("contents", "read")]
        }
        ("issue" | "pr", "edit") => {
            let rest = identifier(rest, &mut command)?;
            if rest.is_empty() {
                return None;
            }
            options(rest, &[], &["--title", "--body"], &mut command)?;
            vec![(
                if *group == "issue" {
                    "issues"
                } else {
                    "pull_requests"
                },
                "write",
            )]
        }
        ("issue" | "pr", "comment") => {
            let rest = identifier(rest, &mut command)?;
            required(rest, &["--body"])?;
            options(rest, &[], &["--body"], &mut command)?;
            vec![(
                if *group == "issue" {
                    "issues"
                } else {
                    "pull_requests"
                },
                "write",
            )]
        }
        ("pr", "review") => {
            let rest = identifier(rest, &mut command)?;
            if rest
                .iter()
                .filter(|s| matches!(**s, "--approve" | "--comment" | "--request-changes"))
                .count()
                != 1
            {
                return None;
            }
            if !rest.contains(&"--approve") {
                required(rest, &["--body"])?;
            }
            options(
                rest,
                &["--approve", "--comment", "--request-changes"],
                &["--body"],
                &mut command,
            )?;
            vec![("pull_requests", "write")]
        }
        ("pr", "merge") => {
            let rest = identifier(rest, &mut command)?;
            if rest
                .iter()
                .filter(|s| matches!(**s, "--merge" | "--squash" | "--rebase"))
                .count()
                != 1
            {
                return None;
            }
            options(
                rest,
                &["--merge", "--squash", "--rebase"],
                &["--match-head-commit"],
                &mut command,
            )?;
            // --delete-branch is deliberately absent: it can run local Git.
            vec![("pull_requests", "read"), ("contents", "write")]
        }
        ("pr", "checks") => {
            let rest = identifier(rest, &mut command)?;
            options(
                rest,
                &["--required", "--watch", "--fail-fast"],
                &["--interval", "--json", "--jq"],
                &mut command,
            )?;
            vec![
                ("pull_requests", "read"),
                ("checks", "read"),
                ("statuses", "read"),
            ]
        }
        ("run", "list") => {
            options(
                rest,
                &[],
                &[
                    "--branch",
                    "--commit",
                    "--event",
                    "--status",
                    "--workflow",
                    "--limit",
                    "--json",
                    "--jq",
                ],
                &mut command,
            )?;
            vec![("actions", "read")]
        }
        ("run", "view") => {
            let rest = identifier(rest, &mut command)?;
            options(
                rest,
                &["--log", "--log-failed", "--exit-status"],
                &["--attempt", "--job", "--json", "--jq"],
                &mut command,
            )?;
            vec![("actions", "read")]
        }
        ("run", "watch") => {
            let rest = identifier(rest, &mut command)?;
            options(
                rest,
                &["--exit-status", "--compact"],
                &["--interval"],
                &mut command,
            )?;
            // gh run watch also reads check-run progress (gh's own help
            // explicitly requires checks:read for this operation).
            vec![("actions", "read"), ("checks", "read")]
        }
        ("run", "rerun") => {
            let rest = identifier(rest, &mut command)?;
            options(rest, &["--failed", "--debug"], &["--job"], &mut command)?;
            vec![("actions", "write")]
        }
        ("workflow", "run") => {
            let (workflow, rest) = rest.split_first()?;
            if !component(workflow) {
                return None;
            }
            command.arg(workflow);
            // Raw fields are literals, unlike --field (which can read @files).
            options(rest, &[], &["--ref", "--raw-field"], &mut command)?;
            vec![("actions", "write")]
        }
        _ => return None,
    };
    Some(Plan {
        repository: repo,
        command,
        intent: format!("gh {group} {operation}"),
        permissions: permissions(&scopes),
    })
}

fn identifier<'a>(
    args: &'a [&'a str],
    command: &mut std::process::Command,
) -> Option<&'a [&'a str]> {
    let (id, rest) = args.split_first()?;
    if !number(id) {
        return None;
    }
    command.arg(id);
    Some(rest)
}
fn required(args: &[&str], names: &[&str]) -> Option<()> {
    names.iter().all(|name| args.contains(name)).then_some(())
}
fn options(
    args: &[&str],
    switches: &[&str],
    values: &[&str],
    command: &mut std::process::Command,
) -> Option<()> {
    let mut seen = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let name = args[i];
        if seen.contains(&name) && !matches!(name, "--raw-field" | "--label" | "--assignee") {
            return None;
        }
        seen.push(name);
        if switches.contains(&name) {
            command.arg(name);
            i += 1;
        } else if values.contains(&name) {
            let value = *args.get(i + 1)?;
            if value.starts_with('-') || value.contains('\0') {
                return None;
            }
            if matches!(name, "--head" | "--base" | "--branch" | "--ref") && !branch(value) {
                return None;
            }
            if matches!(name, "--limit" | "--interval" | "--attempt" | "--job") && !number(value) {
                return None;
            }
            if name == "--match-head-commit" && !sha(value) {
                return None;
            }
            if name == "--raw-field"
                && !value.split_once('=').is_some_and(|(key, _)| component(key))
            {
                return None;
            }
            command.args([name, value]);
            i += 2;
        } else {
            return None;
        }
    }
    Some(())
}
fn sha(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn api(args: &[&str]) -> Option<Plan> {
    let (path, rest) = args.split_first()?;
    let path = path
        .strip_prefix('/')
        .unwrap_or(path)
        .strip_prefix("repos/")?;
    let segments = path.split('/').collect::<Vec<_>>();
    let [owner, name, route @ ..] = segments.as_slice() else {
        return None;
    };
    let repo = repository(&format!("{owner}/{name}"))?;
    let scopes: &[(&str, &str)] = match route {
        [] => &[],
        ["issues"] | ["issues", _] if route.len() == 1 || number(route[1]) => &[("issues", "read")],
        ["issues", id, "comments" | "labels"] if number(id) => &[("issues", "read")],
        ["pulls"] => &[("pull_requests", "read")],
        ["pulls", id] | ["pulls", id, "files" | "commits" | "reviews" | "comments"]
            if number(id) =>
        {
            &[("pull_requests", "read")]
        }
        ["branches" | "commits"] => &[("contents", "read")],
        ["commits", id] if sha(id) => &[("contents", "read")],
        ["commits", id, "check-runs"] if sha(id) => &[("checks", "read")],
        ["commits", id, "status" | "statuses"] if sha(id) => &[("statuses", "read")],
        ["check-runs", id] | ["check-runs", id, "annotations"] if number(id) => {
            &[("checks", "read")]
        }
        ["actions", "runs" | "workflows"] => &[("actions", "read")],
        ["actions", "runs", id] | ["actions", "runs", id, "jobs"] if number(id) => {
            &[("actions", "read")]
        }
        ["actions", "jobs", id] if number(id) => &[("actions", "read")],
        ["actions", "workflows", id] | ["actions", "workflows", id, "runs"] if component(id) => {
            &[("actions", "read")]
        }
        _ => return None,
    };
    let mut command = isolated("gh");
    command.env("GH_PROMPT_DISABLED", "1");
    command.args(["api", "--method", "GET", "--hostname", "github.com"]);
    options(rest, &["--paginate", "--slurp"], &["--jq"], &mut command)?;
    command.arg(format!("repos/{path}"));
    Some(Plan {
        repository: repo,
        command,
        intent: "gh api GET".into(),
        permissions: permissions(scopes),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(args: &[&str]) -> Option<Plan> {
        plan(args, || Some("https://github.com/owner/repo.git".into()))
    }

    #[test]
    fn operation_scopes_and_explicit_targets() {
        for (args, scope) in [
            (
                vec!["issue", "list"],
                json!({"metadata":"read","issues":"read"}),
            ),
            (
                vec!["issue", "create", "--title", "Title", "--body", "Body"],
                json!({"metadata":"read","issues":"write"}),
            ),
            (
                vec![
                    "pr",
                    "create",
                    "--head",
                    "feature/a",
                    "--title",
                    "Title",
                    "--body",
                    "Body",
                ],
                json!({"metadata":"read","pull_requests":"write","contents":"read"}),
            ),
            (
                vec!["pr", "merge", "123", "--squash"],
                json!({"metadata":"read","pull_requests":"read","contents":"write"}),
            ),
            (
                vec!["issue", "view", "1", "--comments"],
                json!({"metadata":"read","issues":"read"}),
            ),
            (
                vec!["issue", "edit", "1", "--title", "Title"],
                json!({"metadata":"read","issues":"write"}),
            ),
            (
                vec!["issue", "comment", "1", "--body", "Body"],
                json!({"metadata":"read","issues":"write"}),
            ),
            (
                vec!["pr", "list", "--state", "open"],
                json!({"metadata":"read","pull_requests":"read"}),
            ),
            (
                vec!["pr", "view", "1", "--comments"],
                json!({"metadata":"read","pull_requests":"read"}),
            ),
            (
                vec!["pr", "edit", "1", "--title", "Title"],
                json!({"metadata":"read","pull_requests":"write"}),
            ),
            (
                vec!["pr", "comment", "1", "--body", "Body"],
                json!({"metadata":"read","pull_requests":"write"}),
            ),
            (
                vec!["pr", "review", "1", "--approve"],
                json!({"metadata":"read","pull_requests":"write"}),
            ),
            (
                vec!["pr", "checks", "1", "--required"],
                json!({"metadata":"read","pull_requests":"read","checks":"read","statuses":"read"}),
            ),
            (
                vec!["run", "list", "--limit", "2"],
                json!({"metadata":"read","actions":"read"}),
            ),
            (
                vec!["run", "view", "1", "--log"],
                json!({"metadata":"read","actions":"read"}),
            ),
            (
                vec!["run", "watch", "1", "--exit-status"],
                json!({"metadata":"read","actions":"read","checks":"read"}),
            ),
            (
                vec!["run", "rerun", "123", "--failed"],
                json!({"metadata":"read","actions":"write"}),
            ),
            (
                vec![
                    "workflow",
                    "run",
                    "ci.yml",
                    "--ref",
                    "main",
                    "--raw-field",
                    "name=@literal",
                ],
                json!({"metadata":"read","actions":"write"}),
            ),
        ] {
            let plan = parse(&args).expect("supported command");
            assert_eq!(plan.permissions, scope);
            assert_eq!(plan.repository, "owner/repo");
            let argv = plan
                .command
                .get_args()
                .map(|s| s.to_str().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(&argv[2..4], &["--repo", "owner/repo"]);
        }
        let plan = plan(&["pr", "view", "12", "-R", "other/project"], || {
            panic!("explicit repo must not read origin")
        })
        .unwrap();
        assert_eq!(plan.repository, "other/project"); // Registry is checked by standard::run.
    }

    #[test]
    fn unknown_options_and_implicit_git_are_rejected() {
        for args in [
            vec!["pr", "create", "--title", "a", "--body", "b"],
            vec![
                "pr",
                "create",
                "--head",
                "other:branch",
                "--title",
                "a",
                "--body",
                "b",
            ],
            vec![
                "pr", "create", "--head", "main", "--fill", "--title", "a", "--body", "b",
            ],
            vec!["pr", "merge", "1", "--squash", "--delete-branch"],
            vec!["pr", "view", "https://github.com/other/repo/pull/1"],
            vec!["pr", "view"],
            vec!["pr", "review", "1", "--comment"],
            vec!["pr", "review", "1", "--request-changes"],
            vec!["pr", "checkout", "1"],
            vec!["issue", "list", "-R", "owner/repo", "--repo", "other/repo"],
            vec!["issue", "list", "-R", "github.com/owner/repo"],
            vec!["issue", "list", "--web"],
            // Search's additional repo: qualifiers can widen GitHub's search.
            vec!["issue", "list", "--search", "repo:other/project"],
            vec!["pr", "list", "--search", "repo:other/project"],
            vec!["issue", "list", "--hostname", "evil.example"],
            vec![
                "workflow",
                "run",
                "ci.yml",
                "--field",
                "input=@/tmp/private",
            ],
            vec!["run", "watch"],
            vec!["alias", "run", "anything"],
        ] {
            assert!(parse(&args).is_none(), "{args:?}");
        }
        assert!(plan(&["issue", "list"], || None).is_none());
    }

    #[test]
    fn api_route_cannot_escape_repository_or_widen_permission() {
        for route in [
            "issues",
            "pulls/1/files",
            "actions/runs/123/jobs",
            "check-runs/123/annotations",
        ] {
            let p = parse(&["api", &format!("repos/owner/repo/{route}"), "--jq", "."]).unwrap();
            assert_eq!(p.repository, "owner/repo");
            assert_eq!(p.permissions["metadata"], "read");
            assert!(
                p.permissions
                    .as_object()
                    .unwrap()
                    .values()
                    .all(|v| v == "read")
            );
        }
        for route in [
            "user",
            "graphql",
            "repos/owner/repo/secrets",
            "repos/owner/repo/issues?state=all",
            "repos/owner/repo/../other/issues",
            "repos/owner/repo/pulls/https:%2f%2fevil",
            "repos/owner/repo/actions/runs/{run}",
        ] {
            assert!(parse(&["api", route]).is_none(), "{route}");
        }
        for option in ["--method", "--input", "--field", "--header", "--hostname"] {
            assert!(parse(&["api", "repos/owner/repo/issues", option, "POST"]).is_none());
        }
        let sha = "a".repeat(40);
        let p = parse(&["api", &format!("repos/owner/repo/commits/{sha}/check-runs")]).unwrap();
        assert_eq!(p.permissions, json!({"metadata":"read","checks":"read"}));
    }
}
