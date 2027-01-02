//! Process isolation shared by every Git child that receives a credential.
use std::{env, path::Path, process::Command};

/// Pushes require an explicit branch target. Workflow permission is an explicit
/// request, not a prediction based on a local diff; GitHub enforces the boundary.
#[derive(Debug, PartialEq, Eq)]
pub struct Push {
    pub refspec: String,
    pub workflows: bool,
}

impl Push {
    pub fn parse(args: &[&str]) -> Option<Self> {
        let (workflows, args) = match args {
            ["--workflows", rest @ ..] => (true, rest),
            _ => (false, args),
        };
        let ["origin", refspec] = args else {
            return None;
        };
        let (source, destination) = match refspec.split_once(':') {
            Some((source, destination)) => (source, destination.strip_prefix("refs/heads/")?),
            None => (
                *refspec,
                refspec.strip_prefix("refs/heads/").unwrap_or(refspec),
            ),
        };
        let source = if source == "HEAD" && refspec.contains(':') {
            "HEAD".to_owned()
        } else {
            let branch = source.strip_prefix("refs/heads/").unwrap_or(source);
            valid_branch(branch).then(|| format!("refs/heads/{branch}"))?
        };
        valid_branch(destination).then(|| Self {
            refspec: format!("{source}:refs/heads/{destination}"),
            workflows,
        })
    }
}

fn valid_branch(name: &str) -> bool {
    !name.is_empty()
        && name != "HEAD"
        && !name.starts_with('-')
        && !name.contains("..")
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"/_.-".contains(&c))
        && name.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && !part.ends_with('.')
                && !part.ends_with(".lock")
        })
}

/// Refuse multiple URLs and a push destination different from the read origin.
/// No repository settings are changed, and no alternate transport is attempted.
pub fn push_origin(directory: &Path) -> Option<String> {
    fn url(directory: &Path, push: bool) -> Option<String> {
        let mut command = isolated("git");
        command
            .current_dir(directory)
            .args(["remote", "get-url", "--all"]);
        if push {
            command.arg("--push");
        }
        let output = command.arg("origin").output().ok()?;
        let text = String::from_utf8(output.stdout).ok()?;
        let mut lines = text.lines();
        let url = lines.next()?;
        (output.status.success() && lines.next().is_none()).then(|| url.to_owned())
    }
    let read = url(directory, false)?;
    (url(directory, true)? == read).then_some(read)
}

/// Personal configuration, logins, proxies, and prompts are not inherited.
pub fn isolated(program: &str) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        // A read-only directory without user dotfiles, hosts.yml or gh aliases.
        .env("HOME", "/proc/self")
        .env("GH_CONFIG_DIR", "/proc/self")
        .env("GH_HOST", "github.com")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        // Not `-c protocol.allow`: a repository's own protocol.<name>.allow wins
        // over it, and a rewritten URL could then use the person's SSH login.
        .env("GIT_ALLOW_PROTOCOL", "https")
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

/// `-c` values in order. The empty entry first discards helpers configured
/// elsewhere, so only the given helper can answer.
pub fn settings(helper: &str) -> [&str; 10] {
    [
        "credential.helper=",
        helper,
        "credential.useHttpPath=true",
        "http.extraHeader=",
        "http.followRedirects=false",
        "core.askPass=",
        "submodule.recurse=false",
        "fetch.recurseSubmodules=false",
        "push.recurseSubmodules=no",
        "core.hooksPath=/dev/null",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};

    #[test]
    fn pushes_have_one_explicit_branch_and_workflows_are_opt_in() {
        for (input, expected) in [
            (
                "feature/topic",
                "refs/heads/feature/topic:refs/heads/feature/topic",
            ),
            ("refs/heads/topic", "refs/heads/topic:refs/heads/topic"),
            ("HEAD:refs/heads/topic", "HEAD:refs/heads/topic"),
            (
                "topic:refs/heads/review",
                "refs/heads/topic:refs/heads/review",
            ),
        ] {
            let normal = Push::parse(&["origin", input]).unwrap();
            assert_eq!(normal.refspec, expected);
            assert!(!normal.workflows);
            let workflow = Push::parse(&["--workflows", "origin", input]).unwrap();
            assert_eq!(workflow.refspec, expected);
            assert!(workflow.workflows);
        }
        for input in [
            "",
            "HEAD",
            "+topic",
            ":refs/heads/topic",
            "topic:other",
            "topic:refs/tags/v1",
            "HEAD:refs/heads/*",
            "topic:refs/heads/../other",
            "topic:refs/heads/.hidden",
            "topic:refs/heads/other.lock",
            "topic:refs/heads/other.",
            "topic:refs/heads/a//b",
            "topic:refs/heads/a:b",
            "topic~1:refs/heads/topic",
            "--all",
        ] {
            assert!(Push::parse(&["origin", input]).is_none(), "{input}");
        }
        for input in [
            vec![],
            vec!["origin"],
            vec!["other", "topic"],
            vec!["origin", "topic", "other"],
            vec!["--force", "origin", "topic"],
            vec!["--workflows", "--workflows", "origin", "topic"],
            vec!["origin", "topic", "--workflows"],
        ] {
            assert!(Push::parse(&input).is_none(), "{input:?}");
        }
    }

    struct Repository(PathBuf);
    impl Repository {
        fn new() -> Self {
            let mut random = [0; 16];
            getrandom::fill(&mut random).unwrap();
            let path = env::temp_dir().join(format!(
                "mitomein-push-{:032x}",
                u128::from_ne_bytes(random)
            ));
            fs::create_dir(&path).unwrap();
            let result = isolated("git")
                .args(["init", "--quiet", "--template="])
                .arg(&path)
                .status()
                .unwrap();
            assert!(result.success());
            Self(path)
        }
        fn config(&self, args: &[&str]) {
            assert!(
                isolated("git")
                    .current_dir(&self.0)
                    .arg("config")
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        }
    }
    impl Drop for Repository {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn push_origin_refuses_destination_substitution_and_fanout_without_changing_config() {
        let repository = Repository::new();
        let url = "https://github.com/owner/repo.git";
        assert!(push_origin(&repository.0).is_none());
        repository.config(&["remote.origin.url", url]);
        assert_eq!(push_origin(&repository.0).as_deref(), Some(url));
        for target in [
            "https://github.com/owner/other.git",
            "https://elsewhere.test/repo",
            "git@github.com:owner/repo.git",
        ] {
            repository.config(&["remote.origin.pushurl", target]);
            let before = fs::read(repository.0.join(".git/config")).unwrap();
            assert!(push_origin(&repository.0).is_none());
            assert_eq!(fs::read(repository.0.join(".git/config")).unwrap(), before);
        }
        repository.config(&["remote.origin.pushurl", url]);
        assert_eq!(push_origin(&repository.0).as_deref(), Some(url));
        repository.config(&["--add", "remote.origin.pushurl", url]);
        assert!(push_origin(&repository.0).is_none());
        repository.config(&["--unset-all", "remote.origin.pushurl"]);
        repository.config(&[
            "url.https://elsewhere.test/.pushInsteadOf",
            "https://github.com/",
        ]);
        assert!(push_origin(&repository.0).is_none());
        repository.config(&["--unset-all", "url.https://elsewhere.test/.pushInsteadOf"]);
        repository.config(&["--add", "remote.origin.url", url]);
        assert!(push_origin(&repository.0).is_none());
    }
}
