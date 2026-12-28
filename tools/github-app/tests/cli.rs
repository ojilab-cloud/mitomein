use std::process::Command;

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
