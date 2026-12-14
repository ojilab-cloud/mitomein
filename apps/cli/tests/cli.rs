use std::process::Command;

#[test]
fn reports_the_package_version() {
    let result = Command::new(env!("CARGO_BIN_EXE_mitomein"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(result.status.success());
    assert_eq!(
        result.stdout,
        format!("mitomein {}\n", env!("CARGO_PKG_VERSION")).as_bytes()
    );
}

#[test]
fn rejects_unsupported_invocations_without_echoing_arguments() {
    for args in [vec![], vec!["run", "sensitive"], vec!["-h", "sensitive"]] {
        let result = Command::new(env!("CARGO_BIN_EXE_mitomein"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&result.stderr).contains("sensitive"));
    }
}
