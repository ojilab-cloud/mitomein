//! Process isolation shared by every Git child that receives a credential.
use std::{env, process::Command};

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

/// One owner or repository name, safe inside a URL path and the helper below.
pub fn component(s: &str) -> bool {
    s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}

/// Where the helper reads the credential. Neither puts it in an argument.
#[derive(Clone, Copy)]
pub enum TokenSource {
    /// `GH_TOKEN` of the Git child.
    Environment,
    /// The first line of descriptor 9, which can be read only once.
    Descriptor9,
}

/// None unless `repository` is `owner/name` with two valid components: the value is
/// placed inside a shell function, so nothing else may reach it.
/// Git broadcasts store/erase to all configured helpers. After `settings` resets the
/// list, this one answers only get, and only for this exact github.com repository.
pub fn credential_helper(repository: &str, source: TokenSource) -> Option<String> {
    let (owner, name) = repository.split_once('/')?;
    if !component(owner) || !component(name) {
        return None;
    }
    let read = match source {
        TokenSource::Environment => "t=$GH_TOKEN",
        TokenSource::Descriptor9 => "IFS= read -r t <&9",
    };
    Some(format!(
        r#"credential.helper=!f() {{ [ "$1" = get ] || exit 0; while IFS= read -r field; do case "$field" in protocol=https) p=1;; host=github.com) h=1;; path={repository}|path={repository}.git) r=1;; esac; done; if [ "$p$h$r" = 111 ] && {read}; then printf 'username=x-access-token\npassword=%s\n' "$t"; else echo quit=true; fi; }}; f"#
    ))
}
