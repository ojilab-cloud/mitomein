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

/// The provider-confirmed expiry, in seconds since the Unix epoch.
#[derive(Debug)]
pub struct Acquired {
    pub credential: Credential,
    pub expires_at: u64,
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
}

/// Process and revocation results stay separate, including when revocation fails.
#[derive(Debug, PartialEq, Eq)]
pub struct Execution {
    pub process: ProcessResult,
    pub revocation: Revocation,
    /// Provider-confirmed expiry in seconds since the Unix epoch, not Grant expiry.
    pub credential_expires_at: u64,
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
    let Acquired {
        credential,
        expires_at,
    } = credentials.acquire()?;
    command.env("GH_TOKEN", credential.expose());
    let process = match command.spawn() {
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
    };
    // Drop Command's environment copy before calling the revocation adapter.
    drop(command);
    let revocation = credentials.revoke(&credential);
    Ok(Execution {
        process,
        revocation,
        credential_expires_at: expires_at,
    })
}
