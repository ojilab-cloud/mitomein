#![cfg(unix)]

use mitomein::{
    exec::{
        AcquireError, Acquired, Credential, Credentials, Execution, ProcessResult, Revocation,
        execute,
    },
    report::summarize,
};
use std::{io::ErrorKind, os::unix::process::ExitStatusExt, process::ExitStatus};

const EXPIRES_AT: u64 = 1_800_000_000;
const TOKEN: &str = "synthetic-report-token";
const ARGUMENT: &str = "synthetic-private-argument";

#[test]
fn distinguishes_revocation_results_and_reports_expiry_only_without_confirmation() {
    for (revocation, message, expiry) in [
        (
            Revocation::Confirmed,
            "GitHub トークンの失効を確認しました。",
            false,
        ),
        (
            Revocation::Failed,
            "GitHub トークンの失効要求に失敗しました。",
            true,
        ),
        (
            Revocation::Unknown,
            "GitHub トークンの失効結果は不明です。",
            true,
        ),
    ] {
        let summary = summarize(&Execution {
            process: ProcessResult::Exited(ExitStatus::from_raw(0)),
            revocation,
            credential_expires_at: EXPIRES_AT,
        });
        assert!(summary.contains(message));
        assert_eq!(
            summary.contains("1800000000（Unix 時刻・秒）まで有効な可能性があります"),
            expiry
        );
        assert_eq!(summary.contains("失効は確認できていません。"), expiry);
        assert_eq!(
            summary.contains("GitHub トークンの失効を確認しました。"),
            !expiry
        );
        assert!(summary.contains("失効の対象は発行済みの GitHub トークンだけです。"));
        assert!(summary.contains("GitHub 上で追加された鍵やアクセス権は含みません。"));
    }
}

#[test]
fn distinguishes_process_outcomes_independently_of_revocation() {
    for (process, message) in [
        (
            ProcessResult::Exited(ExitStatus::from_raw(0)),
            "プロセスの終了結果: exit status: 0。",
        ),
        (
            ProcessResult::Exited(ExitStatus::from_raw(23 << 8)),
            "プロセスの終了結果: exit status: 23。",
        ),
        (
            ProcessResult::Exited(ExitStatus::from_raw(15)),
            "プロセスの終了結果: signal: 15",
        ),
        (
            ProcessResult::SpawnFailed(ErrorKind::NotFound),
            "プロセスの起動に失敗しました:",
        ),
        (
            ProcessResult::WaitFailed(ErrorKind::Other),
            "プロセスの終了確認に失敗しました:",
        ),
    ] {
        let summary = summarize(&Execution {
            process,
            revocation: Revocation::Unknown,
            credential_expires_at: EXPIRES_AT,
        });
        assert!(summary.contains(message), "{summary}");
        assert!(summary.contains("失効結果は不明です。"));
        assert!(summary.contains(&EXPIRES_AT.to_string()));
    }
}

struct Adapter(Revocation);

impl Credentials for Adapter {
    fn acquire(&mut self) -> Result<Acquired, AcquireError> {
        Ok(Acquired {
            credential: Credential::new(TOKEN)?,
            expires_at: EXPIRES_AT,
        })
    }

    fn revoke(&mut self, credential: &Credential) -> Revocation {
        assert_eq!(credential.expose(), TOKEN);
        std::mem::replace(&mut self.0, Revocation::Unknown)
    }
}

#[test]
fn summaries_do_not_disclose_tokens_arguments_or_environment() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "summary_environment_fixture", "--ignored"])
        .env(
            "MITOMEIN_REPORT_PRIVATE_ENV",
            "synthetic-private-environment",
        )
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

#[test]
#[ignore = "subprocess fixture with a controlled environment"]
fn summary_environment_fixture() {
    assert_eq!(
        std::env::var("MITOMEIN_REPORT_PRIVATE_ENV").unwrap(),
        "synthetic-private-environment"
    );
    for revocation in [
        Revocation::Confirmed,
        Revocation::Failed,
        Revocation::Unknown,
    ] {
        let execution = execute(
            "/bin/sh",
            ["-c", "exit 0", ARGUMENT],
            &mut Adapter(revocation),
        )
        .unwrap();
        assert_eq!(execution.credential_expires_at, EXPIRES_AT);
        let summary = summarize(&execution);
        assert!(!summary.contains(TOKEN));
        assert!(!summary.contains(ARGUMENT));
        assert!(!summary.contains("GH_TOKEN"));
        assert!(!summary.contains("MITOMEIN_REPORT_PRIVATE_ENV"));
        assert!(!summary.contains("synthetic-private-environment"));
    }
}
