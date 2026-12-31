#![cfg(target_os = "linux")]
//! Real transfers between new, empty local repositories. Nothing leaves the host.
#[path = "../src/git.rs"]
mod git;

use std::{
    env, fs,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process::{Command, Stdio},
};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let path =
            env::temp_dir().join(format!("mitomein-git-{:032x}", u128::from_ne_bytes(random)));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

/// Git without the product's isolation, and without the developer's configuration.
fn plain() -> Command {
    let mut cmd = Command::new("git");
    cmd.env_clear()
        .env("PATH", env::var_os("PATH").unwrap())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null");
    cmd
}

fn succeeds(cmd: &mut Command) -> bool {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success()
}

#[test]
fn a_repository_cannot_reenable_a_transport_other_than_https() {
    let fixture = Fixture::new();
    let source = fixture.0.join("source");
    let checkout = fixture.0.join("checkout");
    for repository in [&source, &checkout] {
        assert!(succeeds(
            plain()
                .args(["init", "--quiet", "--template="])
                .arg(repository)
        ));
    }
    assert!(succeeds(plain().current_dir(&checkout).args([
        "config",
        "--local",
        "protocol.file.allow",
        "always",
    ])));
    let fetches = |mut cmd: Command| {
        succeeds(
            cmd.current_dir(&checkout)
                .args(["fetch", "--no-auto-maintenance"])
                .arg(&source)
                .arg("+refs/heads/*:refs/remotes/origin/*"),
        )
    };

    assert!(fetches(plain()), "the transfer itself must work");
    let mut isolated = git::isolated("git");
    for setting in git::settings("credential.helper=") {
        isolated.args(["-c", setting]);
    }
    assert!(!fetches(isolated), "the isolation must refuse the transfer");
}
