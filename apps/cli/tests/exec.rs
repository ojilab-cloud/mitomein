#![cfg(unix)]

use mitomein::exec::{
    AcquireError, Acquired, Credential, Credentials, ProcessResult, Revocation, execute,
    execute_with,
};
use std::{env, ffi::OsStr, process::Command};

const TOKEN: &str = "synthetic-workload-secret";
const NOW: u64 = 1_800_000_000;

struct Adapter {
    fail: bool,
    acquired: usize,
    revoked: usize,
    result: Revocation,
    expires_at: Option<u64>,
}

impl Adapter {
    fn new(result: Revocation) -> Self {
        Self {
            fail: false,
            acquired: 0,
            revoked: 0,
            result,
            expires_at: Some(NOW + 1),
        }
    }
}

impl Credentials for Adapter {
    fn acquire(&mut self) -> Result<Acquired, AcquireError> {
        self.acquired += 1;
        if self.fail {
            Err(AcquireError)
        } else {
            Ok(Acquired::received(
                Credential::new(TOKEN)?,
                self.expires_at,
                NOW,
            ))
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
fn revokes_even_when_spawn_or_wait_fails() {
    let mut adapter = Adapter::new(Revocation::Confirmed);
    let result = execute("/nonexistent/mitomein-workload", [""], &mut adapter).unwrap();
    assert_eq!(
        result.process,
        ProcessResult::SpawnFailed(std::io::ErrorKind::NotFound)
    );
    assert_eq!(adapter.revoked, 1);

    let failed = || ProcessResult::WaitFailed(std::io::ErrorKind::Other);
    let mut adapter = Adapter::new(Revocation::Confirmed);
    let result = execute_with(&mut adapter, |_| failed()).unwrap();
    assert_eq!(result.process, failed());
    assert_eq!(adapter.revoked, 1);
}

#[test]
fn unusable_expiry_only_revokes_and_reports_no_expiry() {
    // A child that ran would exit, so the process result shows that none did.
    for expires_at in [None, Some(0), Some(NOW - 1), Some(NOW)] {
        let mut adapter = Adapter::new(Revocation::Unknown);
        adapter.expires_at = expires_at;
        let result = execute("/bin/sh", ["-c", "exit 0"], &mut adapter).unwrap();
        assert_eq!(result.process, ProcessResult::UnusableExpiry);
        assert_eq!(result.revocation, Revocation::Unknown);
        assert_eq!(result.credential_expires_at, None);
        assert_eq!((adapter.acquired, adapter.revoked), (1, 1));
    }
    let mut adapter = Adapter::new(Revocation::Confirmed);
    let result = execute("/bin/sh", ["-c", "exit 0"], &mut adapter).unwrap();
    assert!(matches!(result.process, ProcessResult::Exited(_)));
    assert_eq!(result.credential_expires_at, Some(NOW + 1));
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
