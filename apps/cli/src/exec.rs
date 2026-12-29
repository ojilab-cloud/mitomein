use std::{
    ffi::{OsStr, OsString},
    fmt,
    io::ErrorKind,
    process::{Command, ExitStatus},
};

/// A credential already authorized for this workload by the acquisition adapter.
/// Intentionally not Clone; diagnostics never reveal the value.
pub struct Credential(OsString);

impl Credential {
    /// Reject missing or malformed values rather than falling back to local auth.
    pub fn new(value: impl Into<OsString>) -> Result<Self, AcquireError> {
        let value = value.into();
        if value.is_empty() || value.as_encoded_bytes().contains(&0) {
            return Err(AcquireError);
        }
        Ok(Self(value))
    }

    /// For the revocation adapter only; do not include this in diagnostics.
    pub fn expose(&self) -> &OsStr {
        &self.0
    }
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credential([REDACTED])")
    }
}

/// Adapter errors carry no untrusted response or credential text.
#[derive(Debug, PartialEq, Eq)]
pub struct AcquireError;

/// Only an explicit provider confirmation means the token is revoked.
#[derive(Debug, PartialEq, Eq)]
pub enum Revocation {
    Confirmed,
    Failed,
    Unknown,
}

/// A received credential, usable or not. The fields stay private so that only this
/// module can hand it to a child, and only while its expiry permits; an unusable
/// one can reach nothing but revocation.
#[derive(Debug)]
pub struct Acquired {
    credential: Credential,
    /// Present only when it was later than the time of receipt.
    expires_at: Option<u64>,
}

impl Acquired {
    /// Times are seconds since the Unix epoch. Pass None for a missing or malformed
    /// provider expiry rather than discarding a credential that needs revocation.
    pub fn received(credential: Credential, expires_at: Option<u64>, now: u64) -> Self {
        Self {
            credential,
            expires_at: expires_at.filter(|end| *end > now),
        }
    }

    /// None means the credential may only be revoked.
    pub fn usable_until(&self) -> Option<u64> {
        self.expires_at
    }
}

/// No default implementation: missing acquisition configuration cannot run a child.
/// Adapters must return errors rather than panic and must not log secrets.
pub trait Credentials {
    fn acquire(&mut self) -> Result<Acquired, AcquireError>;
    fn revoke(&mut self, credential: &Credential) -> Revocation;
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProcessResult {
    Exited(ExitStatus),
    SpawnFailed(ErrorKind),
    WaitFailed(ErrorKind),
    /// Never started: the credential had no expiry later than its receipt.
    UnusableExpiry,
}

/// Process and revocation results stay separate, including when revocation fails.
#[derive(Debug, PartialEq, Eq)]
pub struct Execution {
    pub process: ProcessResult,
    pub revocation: Revocation,
    /// Provider-confirmed expiry in seconds since the Unix epoch, not Grant expiry.
    /// None when no usable expiry was received; it is never replaced by a guess.
    pub credential_expires_at: Option<u64>,
}

/// Acquire once, run at most once, then revoke once. Every received credential
/// reaches revocation, whatever `run` returns or when its expiry forbids `run`.
/// A failed or unknown acquisition is returned without running or acquiring again.
/// `run` owns the hand-off to the child and must return errors rather than panic.
pub fn execute_with(
    credentials: &mut impl Credentials,
    run: impl FnOnce(&Credential) -> ProcessResult,
) -> Result<Execution, AcquireError> {
    let Acquired {
        credential,
        expires_at,
    } = credentials.acquire()?;
    let process = match expires_at {
        Some(_) => run(&credential),
        None => ProcessResult::UnusableExpiry,
    };
    let revocation = credentials.revoke(&credential);
    Ok(Execution {
        process,
        revocation,
        credential_expires_at: expires_at,
    })
}

/// Acquire once, run exactly one command without a shell wrapper, then revoke once.
/// Arguments must not contain credentials. Only the child's GH_TOKEN is changed;
/// inherited GitHub token aliases are removed, including enterprise aliases.
/// Child stdout/stderr are inherited, not inspected or logged by this module.
/// The recipient (and its descendants) can read or disclose its own credential.
/// Parent termination, adapter panics, and surviving descendants are not contained.
pub fn execute(
    program: impl AsRef<OsStr>,
    args: impl IntoIterator<Item = impl AsRef<OsStr>>,
    credentials: &mut impl Credentials,
) -> Result<Execution, AcquireError> {
    let mut command = Command::new(program);
    command.args(args);
    execute_command(command, credentials)
}

pub(crate) fn execute_command(
    mut command: Command,
    credentials: &mut impl Credentials,
) -> Result<Execution, AcquireError> {
    for name in [
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "GH_ENTERPRISE_TOKEN",
        "GITHUB_ENTERPRISE_TOKEN",
    ] {
        command.env_remove(name);
    }
    execute_with(credentials, move |credential| {
        command.env("GH_TOKEN", credential.expose());
        // Returning drops Command and its environment copy before revocation.
        match command.spawn() {
            Ok(mut child) => loop {
                match child.wait() {
                    Ok(status) => break ProcessResult::Exited(status),
                    Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                    Err(error) => {
                        // Do not intentionally leave a running child on a wait failure.
                        let _ = child.kill();
                        let _ = child.wait();
                        break ProcessResult::WaitFailed(error.kind());
                    }
                }
            },
            Err(error) => ProcessResult::SpawnFailed(error.kind()),
        }
    })
}
