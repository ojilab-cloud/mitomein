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
