#![cfg(unix)]

use mitomein::exec::{
    AcquireError, Acquired, Credential, Credentials, ProcessResult, Revocation, execute,
};
use std::{env, ffi::OsStr, process::Command};

const TOKEN: &str = "synthetic-workload-secret";

struct Adapter {
    fail: bool,
    acquired: usize,
    revoked: usize,
    result: Revocation,
}

impl Adapter {
    fn new(result: Revocation) -> Self {
        Self {
            fail: false,
            acquired: 0,
            revoked: 0,
            result,
        }
    }
}

impl Credentials for Adapter {
    fn acquire(&mut self) -> Result<Acquired, AcquireError> {
        self.acquired += 1;
        if self.fail {
            Err(AcquireError)
        } else {
            Ok(Acquired {
                credential: Credential::new(TOKEN)?,
                expires_at: 1_800_000_000,
            })
        }
    }

    fn revoke(&mut self, credential: &Credential) -> Revocation {
        assert_eq!(credential.expose(), OsStr::new(TOKEN));
        self.revoked += 1;
        std::mem::replace(&mut self.result, Revocation::Unknown)
    }
}

#[test]
fn revokes_once_after_success_and_nonzero_exit() {
    for code in [0, 23] {
        let mut adapter = Adapter::new(Revocation::Confirmed);
        let result = execute("/bin/sh", ["-c", &format!("exit {code}")], &mut adapter).unwrap();
        let ProcessResult::Exited(status) = result.process else {
            panic!("child did not exit");
        };
        assert_eq!(status.code(), Some(code));
        assert_eq!(result.revocation, Revocation::Confirmed);
        assert_eq!((adapter.acquired, adapter.revoked), (1, 1));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn pipe_delivers_one_line_once_without_the_environment() {
    use mitomein::exec::execute_with_pipe;
    let mut command = Command::new("/bin/sh");
    command.args([
        "-c",
        "fd=/proc/self/fd/$MITOMEIN_CREDENTIAL_FD; read -r a <$fd; read -r b <$fd && exit 1; \
         test \"$a\" = synthetic-workload-secret && test -z \"${GH_TOKEN+x}\" && \
         ! tr '\\0' '\\n' </proc/$$/environ | grep -q synthetic-workload-secret",
    ]);
    let mut adapter = Adapter::new(Revocation::Confirmed);
    let result = execute_with_pipe(command, &mut adapter).unwrap();
    assert!(matches!(result.process, ProcessResult::Exited(s) if s.success()));
    assert_eq!((adapter.acquired, adapter.revoked), (1, 1));
}

#[cfg(target_os = "linux")]
#[test]
fn pipe_revokes_a_credential_it_cannot_deliver_as_one_line() {
    use mitomein::exec::execute_with_pipe;
    struct Malformed(usize);
    impl Credentials for Malformed {
        fn acquire(&mut self) -> Result<Acquired, AcquireError> {
            Ok(Acquired {
                credential: Credential::new("synthetic\nurl=https://other.invalid")?,
                expires_at: 1_800_000_000,
            })
        }
        fn revoke(&mut self, _: &Credential) -> Revocation {
            self.0 += 1;
            Revocation::Unknown
        }
    }
    let mut adapter = Malformed(0);
    let result = execute_with_pipe(Command::new("/bin/true"), &mut adapter).unwrap();
    assert_eq!(
        result.process,
        ProcessResult::SpawnFailed(std::io::ErrorKind::InvalidInput)
    );
    assert_eq!((adapter.0, result.revocation), (1, Revocation::Unknown));
}

#[test]
fn revokes_once_after_signal_exit() {
    use std::os::unix::process::ExitStatusExt;
    let mut adapter = Adapter::new(Revocation::Confirmed);
    let result = execute("/bin/sh", ["-c", "kill -TERM $$"], &mut adapter).unwrap();
    let ProcessResult::Exited(status) = result.process else {
        panic!("child did not exit");
    };
    assert_eq!(status.signal(), Some(15));
    assert_eq!(adapter.revoked, 1);
}

#[test]
fn revokes_even_when_spawn_fails() {
    let mut adapter = Adapter::new(Revocation::Confirmed);
    let result = execute("/nonexistent/mitomein-workload", [""], &mut adapter).unwrap();
    assert_eq!(
        result.process,
        ProcessResult::SpawnFailed(std::io::ErrorKind::NotFound)
    );
    assert_eq!(adapter.revoked, 1);
}

#[test]
fn never_claims_failed_or_unknown_revocation_succeeded() {
    for revocation in [Revocation::Failed, Revocation::Unknown] {
        let expected = format!("{revocation:?}");
        let mut adapter = Adapter::new(revocation);
        let result = execute("/bin/sh", ["-c", "exit 0"], &mut adapter).unwrap();
        assert_eq!(format!("{:?}", result.revocation), expected);
        assert!(matches!(result.process, ProcessResult::Exited(status) if status.success()));
        assert_eq!(adapter.revoked, 1);
        assert!(!format!("{result:?}").contains(TOKEN));
    }
}

#[test]
fn rejects_empty_and_nul_credentials_and_redacts_debug() {
    assert_eq!(Credential::new("").unwrap_err(), AcquireError);
    assert_eq!(Credential::new("secret\0suffix").unwrap_err(), AcquireError);
    assert_eq!(
        format!("{:?}", Credential::new(TOKEN).unwrap()),
        "Credential([REDACTED])"
    );
}

// Environment mutation is confined to new processes, never unsafe set_var calls.
#[test]
fn isolated_environment_and_acquisition_failure() {
    for seeded in [false, true] {
        let mut command = Command::new(env::current_exe().unwrap());
        command.args(["--exact", "environment_fixture", "--ignored", "--nocapture"]);
        for key in [
            "GH_TOKEN",
            "GITHUB_TOKEN",
            "GH_ENTERPRISE_TOKEN",
            "GITHUB_ENTERPRISE_TOKEN",
        ] {
            command.env_remove(key);
            if seeded {
                command.env(key, "synthetic-parent-secret");
            }
        }
        let result = command.output().unwrap();
        assert!(result.status.success());
        for output in [&result.stdout, &result.stderr] {
            let text = String::from_utf8_lossy(output);
            assert!(!text.contains(TOKEN));
            assert!(!text.contains("synthetic-parent-secret"));
        }
    }
}

#[test]
#[ignore = "subprocess fixture with a controlled environment"]
fn environment_fixture() {
    let before: Vec<_> = env::vars_os().collect();
    let mut adapter = Adapter::new(Revocation::Confirmed);
    let result = execute(
        "/bin/sh",
        [
            "-c",
            "test \"$GH_TOKEN\" = synthetic-workload-secret && test -z \"${GITHUB_TOKEN+x}\" && test -z \"${GH_ENTERPRISE_TOKEN+x}\" && test -z \"${GITHUB_ENTERPRISE_TOKEN+x}\"",
        ],
        &mut adapter,
    )
    .unwrap();
    assert!(matches!(result.process, ProcessResult::Exited(status) if status.success()));
    assert_eq!(before, env::vars_os().collect::<Vec<_>>());

    // The child would create a marker if a failed acquisition ever launched it.
    let marker = env::temp_dir().join(format!("mitomein-no-launch-{}", std::process::id()));
    assert!(!marker.exists());
    adapter.fail = true;
    let result = execute("/usr/bin/touch", [&marker], &mut adapter);
    assert_eq!(result.unwrap_err(), AcquireError);
    assert!(!marker.exists());
    assert_eq!((adapter.acquired, adapter.revoked), (2, 1));
    assert_eq!(before, env::vars_os().collect::<Vec<_>>());
}
