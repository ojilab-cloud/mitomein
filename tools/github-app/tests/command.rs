use mitomein_github_app::command::{self, Command};
use std::ffi::OsString;

fn parse(args: &[&str]) -> Result<Command, command::UsageError> {
    command::parse(args.iter().map(OsString::from))
}
#[test]
fn github_app_commands_are_strict_and_keep_path_bytes() {
    let Command::GithubCreate(options) =
        parse(&["create", "--org", "Example", "--manifest", "manifest.json"]).unwrap()
    else {
        panic!()
    };
    assert_eq!(options.port, 47823);
    assert_eq!(options.wait_seconds, 900);
    assert_eq!(options.connection.api_origin, "https://api.github.com");
    assert!(matches!(
        parse(&["install-url", "--app", "test-app"]),
        Ok(Command::GithubInstall { .. })
    ));
    assert!(matches!(
        parse(&["status", "--org", "Example", "--client-id", "Iv1.test"]),
        Ok(Command::GithubStatus(_))
    ));
    for args in [
        vec![],
        vec!["github"],
        vec!["create"],
        vec!["create", "--org", "Example"],
        vec!["create", "--manifest", "m"],
        vec!["install-url"],
        vec!["status"],
        vec!["install-url", "--app", "Bad-slug"],
        vec!["status", "--org", "--bad"],
        vec!["status", "--org", "Example", "--org", "Other"],
    ] {
        assert!(parse(&args).is_err(), "{args:?}");
    }
    for extra in [
        vec!["--port", "0"],
        vec!["--port", "65536"],
        vec!["--port", "-1"],
        vec!["--port", "1", "--port", "2"],
        vec!["--wait-seconds", "0"],
        vec!["--wait-seconds", "18446744073709551615"],
        vec!["--manifest", "duplicate"],
        vec!["--trust-anchors", "--bad"],
        vec!["--github-api-origin", "http://api.test"],
        vec!["--client-id", "not-create"],
        vec!["--", "x"],
    ] {
        let mut args = vec!["create", "--org", "Example", "--manifest", "m"];
        args.extend(extra);
        assert!(parse(&args).is_err(), "{args:?}");
    }
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let path = OsString::from_vec(vec![b'm', 0xff]);
    let args = [
        "create".into(),
        "--org".into(),
        "Example".into(),
        "--manifest".into(),
        path.clone(),
    ];
    let Command::GithubCreate(options) = command::parse(args.into_iter()).unwrap() else {
        panic!()
    };
    assert_eq!(options.manifest.as_os_str().as_bytes(), path.as_bytes());
}
