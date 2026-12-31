//! One read of one private github.com repository into a new directory, without a CLI
//! Session. How the credential is authorized and transported belongs to the caller's
//! `Credentials`.
use crate::{
    exec::{Credential, Credentials, Execution, ProcessResult, execute_with},
    git::{TokenSource, credential_helper, isolated, settings},
};
use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process_group, waitid};
use std::{
    fs::DirBuilder,
    io::{self, ErrorKind, PipeReader, Read, Write},
    os::unix::{fs::DirBuilderExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

/// The caller's PATH must not choose what receives the credential. Git and the
/// shell are named absolutely; this covers the programs Git itself looks up.
const SYSTEM_PATH: &str = "/usr/bin:/bin";
const GIT: &str = "/usr/bin/git";
const FETCHED: &str = "refs/mitomein/fetched";
/// PIPE_BUF: always fits in an empty pipe, so writing before spawn cannot block.
const MAX_LINE: usize = 4096;
const POLL: Duration = Duration::from_millis(50);
/// Runs in the Git child only: the pipe arrives as its standard input, so this
/// process never owns an inheritable descriptor that another child could receive.
const TO_DESCRIPTOR_9: &str = r#"exec 9<&0 </dev/null && exec "$@""#;

/// What to read, fixed before any credential is requested. There is no field for
/// another host, trust anchors, credentials, or an existing repository.
pub struct FetchTarget<'a> {
    pub owner: &'a str,
    pub repository: &'a str,
    /// Without `refs/heads/`.
    pub branch: &'a str,
    /// The full commit ID the branch must have.
    pub expected_commit: &'a str,
    /// Absolute path that does not exist yet. It is created with mode 0700 and
    /// remains afterwards, also on failure.
    pub directory: &'a Path,
    /// Limits only the transfer; Git and its children are then killed.
    pub transfer_limit: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchError {
    /// Nothing was created or requested.
    InvalidTarget,
    /// The new directory could not be prepared. No credential was requested.
    Preparation,
    /// No credential was received. The adapter knows whether one may exist.
    NotAcquired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitCheck {
    Matched,
    Mismatched,
    /// Git did not finish successfully, or the fetched ref could not be read.
    NotFetched,
}

/// Separate facts: none may be inferred from another.
#[derive(Debug)]
pub struct FetchOutcome {
    /// A transfer stopped by `transfer_limit` is reported as ended by SIGKILL.
    pub execution: Execution,
    /// Whether the pipe holding the credential was found empty after the transfer.
    /// True means only that some child read it, not that it was sent or that the
    /// server accepted it. A public repository is readable without either.
    pub credential_pipe_drained: bool,
    pub commit: CommitCheck,
}

/// Prepare, acquire once, start Git's transfer at most once, revoke once, then compare
/// the commit. Git is never started again and has no other source of authentication, but
/// one Git process makes several HTTP requests and may itself resend one. Termination of this
/// process by a signal is not contained: the credential then remains until expiry.
pub fn fetch(
    target: &FetchTarget<'_>,
    credentials: &mut impl Credentials,
) -> Result<FetchOutcome, FetchError> {
    let checkout = Checkout::prepare(target)?;
    let mut credential_pipe_drained = false;
    let execution = execute_with(credentials, |credential| {
        let (process, drained) = checkout.transfer(credential, target.transfer_limit);
        credential_pipe_drained = drained;
        process
    })
    .map_err(|_| FetchError::NotAcquired)?;
    let commit = match &execution.process {
        ProcessResult::Exited(status) if status.success() => {
            checkout.compare(target.expected_commit)
        }
        _ => CommitCheck::NotFetched,
    };
    Ok(FetchOutcome {
        execution,
        credential_pipe_drained,
        commit,
    })
}

/// A repository created here, so that no existing configuration can rewrite the URL
/// or add headers, proxies, and helpers.
struct Checkout {
    directory: PathBuf,
    transfer: Vec<String>,
}

impl Checkout {
    fn prepare(target: &FetchTarget<'_>) -> Result<Self, FetchError> {
        let commit = target.expected_commit.as_bytes();
        let repository = format!("{}/{}", target.owner, target.repository);
        let helper = credential_helper(&repository, TokenSource::Descriptor9)
            .ok_or(FetchError::InvalidTarget)?;
        if target.repository.ends_with(".git")
            || commit.len() != 40
            || !commit
                .iter()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            || !target.directory.is_absolute()
        {
            return Err(FetchError::InvalidTarget);
        }
        let branch = format!("refs/heads/{}", target.branch);
        let valid = quiet(system(GIT).args(["check-ref-format", &branch]));
        if !valid.map_err(|_| FetchError::Preparation)? {
            return Err(FetchError::InvalidTarget);
        }

        DirBuilder::new()
            .mode(0o700)
            .create(target.directory)
            .map_err(|_| FetchError::Preparation)?;
        let created = quiet(
            system(GIT)
                .args(["init", "--quiet", "--template=", "--initial-branch=main"])
                .current_dir(target.directory),
        );
        if !created.is_ok_and(|created| created) {
            return Err(FetchError::Preparation);
        }

        let mut transfer = Vec::new();
        for setting in settings(&helper).into_iter().chain([
            "http.sslVerify=true",
            // A detached maintenance process would outlive the revocation.
            "maintenance.auto=false",
            "gc.auto=0",
        ]) {
            transfer.extend(["-c".to_owned(), setting.to_owned()]);
        }
        transfer.extend(
            [
                "fetch",
                "--quiet",
                "--no-tags",
                "--no-recurse-submodules",
                "--no-auto-maintenance",
                "--no-write-fetch-head",
            ]
            .map(str::to_owned),
        );
        transfer.push(format!("https://github.com/{repository}.git"));
        transfer.push(format!("+{branch}:{FETCHED}"));
        Ok(Self {
            directory: target.directory.to_owned(),
            transfer,
        })
    }

    /// Every outcome returns, so the shared sequence always reaches revocation.
    fn transfer(&self, credential: &Credential, limit: Duration) -> (ProcessResult, bool) {
        let mut command = system("/bin/sh");
        command
            .args(["-c", TO_DESCRIPTOR_9, "sh", GIT])
            .args(&self.transfer)
            .current_dir(&self.directory)
            .stdout(Stdio::null())
            // Server text and the target are not repeated to the caller's terminal.
            .stderr(Stdio::null())
            .process_group(0);
        let unread = match credential_stdin(&mut command, credential) {
            Ok(unread) => unread,
            Err(error) => return (ProcessResult::SpawnFailed(error.kind()), false),
        };
        let child = command.spawn();
        // Closes this process's copy of the pipe given to the child.
        drop(command);
        let process = match child {
            Ok(child) => wait_group(child, limit),
            Err(error) => ProcessResult::SpawnFailed(error.kind()),
        };
        (process, unread.was_drained())
    }

    /// Runs after revocation and without any credential.
    fn compare(&self, expected: &str) -> CommitCheck {
        let output = system(GIT)
            .args(["rev-parse", "--verify", "--quiet"])
            .arg(format!("{FETCHED}^{{commit}}"))
            .current_dir(&self.directory)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output();
        match output {
            Ok(output) if output.status.success() => {
                if output.stdout.strip_suffix(b"\n") == Some(expected.as_bytes()) {
                    CommitCheck::Matched
                } else {
                    CommitCheck::Mismatched
                }
            }
            _ => CommitCheck::NotFetched,
        }
    }
}

fn system(program: &str) -> Command {
    let mut command = isolated(program);
    command.env("PATH", SYSTEM_PATH);
    command
}

fn quiet(command: &mut Command) -> io::Result<bool> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
}

/// Wait for the leader of its own process group, then kill what is left of the group.
/// The leader is reaped last: until then its ID cannot name an unrelated group.
fn wait_group(mut child: Child, limit: Duration) -> ProcessResult {
    let started = Instant::now();
    let group = Pid::from_child(&child);
    let exited = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG;
    // A failed query also ends the wait; the kill below then stops the transfer.
    while let Ok(None) | Err(rustix::io::Errno::INTR) = waitid(WaitId::Pid(group), exited) {
        let Some(left) = limit.checked_sub(started.elapsed()) else {
            break;
        };
        thread::sleep(left.min(POLL));
    }
    let _ = kill_process_group(group, Signal::KILL);
    match child.wait() {
        Ok(status) => ProcessResult::Exited(status),
        Err(error) => ProcessResult::WaitFailed(error.kind()),
    }
}

/// Make the credential, as one line, the standard input of `command` only: never its
/// arguments or environment, and never inheritable from this process.
fn credential_stdin(command: &mut Command, credential: &Credential) -> io::Result<Unread> {
    let value = credential.expose().as_encoded_bytes();
    // The value becomes one line of git's line-based credential protocol.
    if value.len() >= MAX_LINE || !value.iter().all(|b| (0x21..=0x7e).contains(b)) {
        return Err(ErrorKind::InvalidInput.into());
    }
    let (reader, mut writer) = io::pipe()?;
    let unread = Unread(reader.try_clone()?);
    let mut line = Zeroizing::new(Vec::with_capacity(value.len() + 1));
    line.extend_from_slice(value);
    line.push(b'\n');
    writer.write_all(&line)?;
    command.stdin(reader);
    Ok(unread)
}

/// This process's own end of the pipe, for what the child left in it.
struct Unread(PipeReader);
impl Unread {
    /// Empties the pipe. Never waits for EOF before revocation: a descendant that
    /// left the process group may still hold the pipe.
    fn was_drained(mut self) -> bool {
        let mut rest = Zeroizing::new([0; MAX_LINE]);
        rustix::fs::fcntl_setfl(&self.0, rustix::fs::OFlags::NONBLOCK).is_ok()
            && match self.0.read(rest.as_mut_slice()) {
                Ok(0) => true,
                Ok(_) => false,
                Err(error) => error.kind() == ErrorKind::WouldBlock,
            }
    }
}
