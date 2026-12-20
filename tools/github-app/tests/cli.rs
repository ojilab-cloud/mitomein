use std::process::Command;

#[test]
fn help_and_version_describe_the_standalone_tool() {
    let help = Command::new(env!("CARGO_BIN_EXE_mitomein-github-app"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(help.status.success());
    assert!(help.stderr.is_empty());
    let help = String::from_utf8(help.stdout).unwrap();
    for action in ["create", "install-url", "status"] {
        assert!(help.contains(&format!("mitomein-github-app {action}")));
    }
    assert!(!help.contains("mitomein github"));
    let version = Command::new(env!("CARGO_BIN_EXE_mitomein-github-app"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(version.status.success());
    assert_eq!(
        version.stdout,
        format!("mitomein-github-app {}\n", env!("CARGO_PKG_VERSION")).as_bytes()
    );
}

#[test]
fn rejects_workload_commands_and_old_prefix_without_echoing_input() {
    for args in [
        vec![],
        vec!["github", "app", "status", "--org", "sensitive"],
        vec!["install", "--app", "sensitive"],
        vec!["login", "--session", "sensitive"],
        vec!["run", "--", "sensitive"],
        vec!["plan", "--org", "sensitive"],
        vec!["apply", "--org", "sensitive"],
        vec!["approval", "--org", "sensitive"],
        vec!["--help", "sensitive"],
        vec!["--version", "sensitive"],
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_mitomein-github-app"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&result.stderr).contains("sensitive"));
    }
}
