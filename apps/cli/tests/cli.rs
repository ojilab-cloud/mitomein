use std::process::Command;

#[test]
fn named_commands_validate_config_without_disclosing_paths() {
    for args in [
        vec![
            "login",
            "--config",
            "/sensitive/missing",
            "--session",
            "test",
        ],
        vec![
            "logout",
            "--config",
            "/sensitive/missing",
            "--session",
            "test",
        ],
        vec![
            "run",
            "--config",
            "/sensitive/missing",
            "--request",
            "/sensitive/request",
            "--session",
            "test",
            "--",
            "/sensitive/child",
        ],
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_mitomein"))
            .args(args)
            .env_remove("XDG_RUNTIME_DIR")
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        let stderr = String::from_utf8(result.stderr).unwrap();
        assert!(!stderr.contains("sensitive"));
    }
}

#[test]
fn rejects_unsupported_invocations_without_echoing_arguments() {
    for args in [
        vec![],
        vec!["run", "sensitive"],
        vec!["-h", "sensitive"],
        vec![
            "github",
            "app",
            "create",
            "--org",
            "sensitive",
            "--manifest",
            "m",
        ],
        vec!["github", "app", "install", "--app", "sensitive"],
        vec!["github", "app", "status", "--org", "sensitive"],
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_mitomein"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&result.stderr).contains("sensitive"));
    }
}
