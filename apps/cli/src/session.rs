//! Memory-only session lifecycle. Callers validate files and construct transport first.
use crate::{
    broker::{
        BrokerClient, Error, LoginClient, LoginSession, LogoutView, Submission, transport::*,
    },
    config::RunConfig,
    exec::{Credential, ProcessResult, Revocation},
    flow::{self, FlowConfig, ProviderRevoker},
    report,
};
use mitomein_httpsig::SessionKey;
use std::{ffi::OsStr, io::Write, process::ExitCode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginFailure {
    KeyGeneration,
    Broker(Error),
    Output,
}
pub type LogoutResult = Result<LogoutView, Error>;

// Local forwarding adapters keep the existing public protocol APIs unchanged.
struct BorrowTransport<'a, T>(&'a mut T);
impl<T: Transport> Transport for BorrowTransport<'_, T> {
    fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        self.0.send(request)
    }
}
struct BorrowClock<'a, C>(&'a C);
impl<C: Clock> Clock for BorrowClock<'_, C> {
    fn now(&self) -> u64 {
        self.0.now()
    }
}
struct BorrowEntropy<'a, E>(&'a mut E);
impl<E: Entropy> Entropy for BorrowEntropy<'_, E> {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        self.0.fill(out)
    }
}

pub fn establish<T: Transport, C: Clock, E: Entropy, S: Sleep>(
    transport: &mut T,
    clock: &C,
    entropy: &mut E,
    sleep: &mut S,
    config: &RunConfig,
    out: &mut impl Write,
) -> Result<(SessionKey, LoginSession), LoginFailure> {
    for attempt in 0..2 {
        let key = SessionKey::generate().map_err(|_| LoginFailure::KeyGeneration)?;
        let mut login = LoginClient::new(
            key,
            BorrowTransport(transport),
            BorrowClock(clock),
            BorrowEntropy(entropy),
            config.broker_config(),
        )
        .map_err(LoginFailure::Broker)?;
        let started = match login.begin_login(&config.label) {
            Err(Error::Conflict) if attempt == 0 => continue,
            other => other.map_err(LoginFailure::Broker)?,
        };
        writeln!(
            out,
            "Open: {}\nCode: {}\nExpires: {}",
            started.verification_url, started.confirmation_code, started.expires_at
        )
        .and_then(|_| out.flush())
        .map_err(|_| LoginFailure::Output)?;
        let session = login
            .wait_for_session(config.login_wait_seconds, sleep)
            .map_err(LoginFailure::Broker)?;
        let key = login
            .into_key()
            .ok_or(LoginFailure::Broker(Error::SessionRejected))?;
        return Ok((key, session));
    }
    Err(LoginFailure::Broker(Error::Conflict))
}

pub fn finish<T: Transport, C: Clock, E: Entropy>(
    client: &mut BrokerClient<'_, T, C, E>,
) -> LogoutResult {
    client.logout()
}

pub struct NotRequested;
impl ProviderRevoker for NotRequested {
    fn revoke(&mut self, _credential: &Credential) -> Revocation {
        Revocation::Unknown
    }
}

/// Runs one validated submission and child. A successful establishment always
/// reaches finish, even if reporting fails. Panics and forced termination are
/// not contained. The key is dropped before this function returns.
// Keep injected boundaries explicit rather than introducing a settings bag that
// mixes process execution with transport, entropy, clock and output ownership.
#[allow(clippy::too_many_arguments)]
pub fn run<T: Transport, C: Clock, E: Entropy, S: Sleep>(
    transport: &mut T,
    clock: &C,
    entropy: &mut E,
    sleep: &mut S,
    config: &RunConfig,
    submission: &Submission,
    program: impl AsRef<OsStr>,
    args: impl IntoIterator<Item = impl AsRef<OsStr>>,
    out: &mut impl Write,
) -> ExitCode {
    let (key, _session) = match establish(transport, clock, entropy, sleep, config, out) {
        Ok(session) => session,
        Err(error) => {
            let _ = writeln!(out, "Login failed: {error:?}");
            return ExitCode::from(3);
        }
    };
    let mut client = match BrokerClient::new(
        &key,
        BorrowTransport(transport),
        BorrowClock(clock),
        BorrowEntropy(entropy),
        config.broker_config(),
    ) {
        Ok(client) => client,
        // LoginClient already validated this exact BrokerConfig.
        Err(_) => unreachable!("established session has validated broker settings"),
    };
    let outcome = flow::run(
        &mut client,
        submission,
        program,
        args,
        &mut NotRequested,
        sleep,
        FlowConfig {
            approval_wait_seconds: config.approval_wait_seconds,
            poll_interval_seconds: config.approval_poll_interval_seconds,
        },
    );
    let code = match outcome.execution.as_ref().map(|e| &e.process) {
        Some(ProcessResult::Exited(status)) => child_code(status),
        Some(ProcessResult::SpawnFailed(_) | ProcessResult::WaitFailed(_)) => 5,
        None => 4,
    };
    let _ = writeln!(out, "{}", report::summarize_flow(&outcome));
    let _ = writeln!(out, "Provider での失効は要求していない");
    let logout = finish(&mut client);
    let _ = writeln!(
        out,
        "{}",
        if logout.is_ok() {
            "ログアウトした"
        } else {
            "ログアウトを確認できなかった"
        }
    );
    drop(client);
    drop(key);
    ExitCode::from(code)
}
fn child_code(status: &std::process::ExitStatus) -> u8 {
    if let Some(code) = status.code() {
        return code as u8;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return (128 + signal) as u8;
        }
    }
    5
}
