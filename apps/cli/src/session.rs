//! One-shot and explicitly named session lifecycles.
use crate::{
    assertion_flow,
    broker::{
        BrokerClient, Error, LoginClient, LoginSession, LogoutView, Submission,
        assertion::AssertionRequest, transport::*,
    },
    command::{SessionName, SessionTtl},
    config::{ProviderRevocation, RunConfig},
    exec::{Credential, Execution, ProcessResult, Revocation},
    flow::{self, FlowConfig, ProviderRevoker},
    report,
    runtime_store::{RuntimeStore, Snapshot},
    stored_session::{Binding, SessionRecord, StoredSession},
};
use mitomein_httpsig::SessionKey;
use std::{ffi::OsStr, io::Write, process::ExitCode};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginFailure {
    KeyGeneration,
    Broker(Error),
    Output,
}
impl LoginFailure {
    pub fn message(self) -> &'static str {
        match self {
            Self::Broker(Error::SessionRejected) => "Login was denied, locked, or expired.",
            Self::Broker(Error::WaitLimit) => "Login was not approved within the wait limit.",
            Self::Broker(Error::NotSent | Error::Lost | Error::Unavailable) => {
                "Broker could not be reached."
            }
            _ => "Login failed.",
        }
    }
}
pub type LogoutResult = Result<LogoutView, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredSessionError {
    Store,
    Missing,
    Corrupt,
    Binding,
    Expired,
    Cleanup,
}
impl StoredSessionError {
    pub fn exit_code(self) -> u8 {
        match self {
            Self::Store | Self::Binding | Self::Cleanup => 2,
            Self::Missing | Self::Corrupt | Self::Expired => 3,
        }
    }

    pub fn message(self, name: &SessionName) -> String {
        let name = name.as_str();
        match self {
            Self::Store => "Invalid or unavailable runtime store.".into(),
            Self::Missing => {
                format!("No stored session {name}. Run mitomein login --session {name}.")
            }
            Self::Corrupt => format!(
                "Stored session {name} is unreadable or from another version. Run mitomein logout --session {name}, then log in again."
            ),
            Self::Binding => format!(
                "Stored session {name} belongs to a different Broker origin or trust anchors. Log in again with this configuration."
            ),
            Self::Expired => {
                format!("Stored session {name} expired and was removed. Log in again.")
            }
            Self::Cleanup => {
                format!("Stored session {name} expired but could not be removed safely.")
            }
        }
    }
}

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
    establish_with(transport, clock, entropy, sleep, config, None, out, || {
        SessionKey::generate()
            .map(|key| (key, ()))
            .map_err(|_| LoginFailure::KeyGeneration)
    })
    .map(|(key, session, ())| (key, session))
}

#[allow(clippy::too_many_arguments)]
fn establish_with<T: Transport, C: Clock, E: Entropy, S: Sleep, K>(
    transport: &mut T,
    clock: &C,
    entropy: &mut E,
    sleep: &mut S,
    config: &RunConfig,
    session_ttl: Option<SessionTtl>,
    out: &mut impl Write,
    mut fresh: impl FnMut() -> Result<(SessionKey, K), LoginFailure>,
) -> Result<(SessionKey, LoginSession, K), LoginFailure> {
    for attempt in 0..2 {
        let (key, material) = fresh()?;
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
        // begin_login has already checked the Broker URL against its exact expected value.
        let verification_url = match session_ttl {
            Some(ttl) => format!("{}&session-ttl={}h", started.verification_url, ttl.hours()),
            None => started.verification_url,
        };
        writeln!(
            out,
            "Open: {}\nCode: {}\nExpires: {}",
            verification_url, started.confirmation_code, started.expires_at
        )
        .and_then(|_| out.flush())
        .map_err(|_| LoginFailure::Output)?;
        let session = login
            .wait_for_session(config.login_wait_seconds, sleep)
            .map_err(LoginFailure::Broker)?;
        let key = login
            .into_key()
            .ok_or(LoginFailure::Broker(Error::SessionRejected))?;
        return Ok((key, session, material));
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
    revoker: &mut impl ProviderRevoker,
) -> ExitCode {
    let (key, _session) = match establish(transport, clock, entropy, sleep, config, out) {
        Ok(session) => session,
        Err(error) => {
            let _ = writeln!(out, "{}", error.message());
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
    let mut command = std::process::Command::new(program);
    command.args(args);
    let outcome = flow::run_command(
        &mut client,
        submission,
        command,
        revoker,
        sleep,
        FlowConfig {
            approval_wait_seconds: config.approval_wait_seconds,
            poll_interval_seconds: config.approval_poll_interval_seconds,
        },
        out,
    );
    let code = execution_code(outcome.execution.as_ref());
    let _ = writeln!(out, "{}", report::summarize_flow(&outcome));
    if config.provider_revocation == ProviderRevocation::NotRequested {
        let _ = writeln!(out, "Provider での失効は要求していない");
    }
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
fn execution_code(execution: Option<&Execution>) -> u8 {
    match execution.map(|e| &e.process) {
        Some(ProcessResult::Exited(status)) => child_code(status),
        Some(ProcessResult::SpawnFailed(_) | ProcessResult::WaitFailed(_)) => 5,
        Some(ProcessResult::UnusableExpiry) | None => 4,
    }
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

/// A pinned read, validated against the caller configuration before transport creation.
pub struct LoadedSession {
    snapshot: Snapshot,
    session: StoredSession,
}

fn binding(config: &RunConfig) -> Result<Binding, u8> {
    Binding::new(config.broker_origin.clone(), &config.trust_anchors).map_err(|_| 2)
}

fn cleanup(store: &RuntimeStore, name: &SessionName, snapshot: &Snapshot) -> Result<(), u8> {
    store
        .lock(name.as_str())
        .and_then(|lock| lock.remove_if_unchanged(snapshot))
        .map(|_| ())
        .map_err(|_| 2)
}

pub fn load_stored(
    store: &RuntimeStore,
    name: &SessionName,
    config: &RunConfig,
    now: u64,
) -> Result<LoadedSession, StoredSessionError> {
    let snapshot = store
        .read(name.as_str())
        .map_err(|_| StoredSessionError::Store)?
        .ok_or(StoredSessionError::Missing)?;
    let record =
        SessionRecord::decode(snapshot.as_bytes()).map_err(|_| StoredSessionError::Corrupt)?;
    if !record
        .binding()
        .matches(&binding(config).map_err(|_| StoredSessionError::Binding)?)
    {
        return Err(StoredSessionError::Binding);
    }
    if record.is_expired(now) {
        cleanup(store, name, &snapshot).map_err(|_| StoredSessionError::Cleanup)?;
        return Err(StoredSessionError::Expired);
    }
    Ok(LoadedSession {
        snapshot,
        session: record.restore(),
    })
}

/// Uses an existing named session for delegation reads and proposals only.
/// Returns CLI exit codes; rejected sessions are removed only if unchanged.
#[allow(clippy::too_many_arguments)]
pub fn delegation_stored<T: Transport, C: Clock, E: Entropy>(
    loaded: LoadedSession,
    store: &RuntimeStore,
    name: &SessionName,
    transport: &mut T,
    clock: &C,
    entropy: &mut E,
    config: &RunConfig,
    action: &crate::delegation::Action,
    out: &mut impl Write,
) -> Result<serde_json::Value, u8> {
    if !binding(config).is_ok_and(|binding| loaded.session.binding.matches(&binding)) {
        return Err(2);
    }
    if clock.now() >= loaded.session.expires_at {
        cleanup(store, name, &loaded.snapshot)?;
        return Err(3);
    }
    let mut client = BrokerClient::new(
        &loaded.session.key,
        BorrowTransport(transport),
        BorrowClock(clock),
        BorrowEntropy(entropy),
        config.broker_config(),
    )
    .map_err(|_| 2)?;
    let result =
        crate::delegation::execute(&mut client, action, &loaded.session.workload_session_id);
    match result {
        Ok(value) => Ok(value),
        Err(error) => {
            if matches!(error, Error::SessionRejected | Error::SessionMismatch) {
                cleanup(store, name, &loaded.snapshot)?;
                let _ = writeln!(
                    out,
                    "Session rejected. Log in again with an explicit session name."
                );
                return Err(3);
            }
            let _ = writeln!(out, "{error}");
            Err(4)
        }
    }
}

fn logout_key<T: Transport, C: Clock, E: Entropy>(
    key: &SessionKey,
    transport: &mut T,
    clock: &C,
    entropy: &mut E,
    config: &RunConfig,
) -> LogoutResult {
    BrokerClient::new(
        key,
        BorrowTransport(transport),
        BorrowClock(clock),
        BorrowEntropy(entropy),
        config.broker_config(),
    )?
    .logout()
}

#[allow(clippy::too_many_arguments)]
pub fn login<T: Transport, C: Clock, E: Entropy, S: Sleep>(
    store: &RuntimeStore,
    name: &SessionName,
    session_ttl: Option<SessionTtl>,
    transport: &mut T,
    clock: &C,
    entropy: &mut E,
    sleep: &mut S,
    config: &RunConfig,
    out: &mut impl Write,
) -> ExitCode {
    // Inspect both the lock and existing record before asking for Human approval.
    if store
        .lock(name.as_str())
        .and_then(|lock| lock.read())
        .is_err()
    {
        let _ = writeln!(out, "Invalid runtime store.");
        return ExitCode::from(2);
    }
    let Ok(binding) = binding(config) else {
        return ExitCode::from(2);
    };
    let (key, established, seed) = match establish_with(
        transport,
        clock,
        entropy,
        sleep,
        config,
        session_ttl,
        out,
        || {
            let mut seed = Zeroizing::new([0; 32]);
            getrandom::fill(seed.as_mut()).map_err(|_| LoginFailure::KeyGeneration)?;
            Ok((SessionKey::from_seed(*seed), seed))
        },
    ) {
        Ok(value) => value,
        Err(error) => {
            let _ = writeln!(out, "{}", error.message());
            return ExitCode::from(3);
        }
    };
    let (human, workload, expires) = match established {
        LoginSession::Created {
            human_session_id,
            workload_session_id,
            expires_at,
        } => (
            human_session_id.as_str().to_owned(),
            workload_session_id.as_str().to_owned(),
            expires_at,
        ),
        LoginSession::Recovered(view) => (
            view.human_session_id,
            view.workload_session_id,
            view.expires_at,
        ),
    };
    let save = || {
        let record = SessionRecord::new(
            seed,
            binding.clone(),
            expires,
            crate::broker::Id::parse(&key.key_id()).map_err(|_| ())?,
            workload,
            human,
        )
        .map_err(|_| ())?;
        let lock = store.lock(name.as_str()).map_err(|_| ())?;
        let old = lock.read().map_err(|_| ())?;
        lock.replace(&record.encode()).map_err(|_| ())?;
        Ok::<_, ()>(old)
    };
    let old = match save() {
        Ok(old) => old,
        Err(()) => {
            // A failed directory sync can follow a successful rename. Remove only
            // our just-published record, never a concurrent replacement.
            if let Ok(Some(snapshot)) = store.read(name.as_str())
                && let Ok(record) = SessionRecord::decode(snapshot.as_bytes())
                && record.key_thumbprint().as_str() == key.key_id()
            {
                let _ = cleanup(store, name, &snapshot);
            }
            let result = logout_key(&key, transport, clock, entropy, config);
            let _ = writeln!(
                out,
                "Session storage failed. New session logout confirmed: {}.",
                result.is_ok()
            );
            return ExitCode::from(3);
        }
    };
    let _ = writeln!(out, "Session {} stored. Expires: {expires}", name.as_str());
    if let Some(old) = old {
        let result = SessionRecord::decode(old.as_bytes())
            .ok()
            .filter(|r| r.binding().matches(&binding))
            .map(|r| logout_key(&r.restore().key, transport, clock, entropy, config));
        let _ = writeln!(
            out,
            "Previous session logout confirmed: {}.{}",
            matches!(result, Some(Ok(_))),
            if matches!(result, Some(Ok(_))) {
                ""
            } else {
                " Previous session may remain until expiry."
            }
        );
    }
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_arguments)]
pub fn run_stored<T: Transport, C: Clock, E: Entropy, S: Sleep>(
    loaded: LoadedSession,
    store: &RuntimeStore,
    name: &SessionName,
    transport: &mut T,
    clock: &C,
    entropy: &mut E,
    sleep: &mut S,
    config: &RunConfig,
    submission: &Submission,
    program: impl AsRef<OsStr>,
    args: impl IntoIterator<Item = impl AsRef<OsStr>>,
    out: &mut impl Write,
    revoker: &mut impl ProviderRevoker,
) -> ExitCode {
    let mut command = std::process::Command::new(program);
    command.args(args);
    run_stored_command(
        loaded, store, name, transport, clock, entropy, sleep, config, submission, command, out,
        revoker,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_stored_command<T: Transport, C: Clock, E: Entropy, S: Sleep>(
    loaded: LoadedSession,
    store: &RuntimeStore,
    name: &SessionName,
    transport: &mut T,
    clock: &C,
    entropy: &mut E,
    sleep: &mut S,
    config: &RunConfig,
    submission: &Submission,
    command: std::process::Command,
    out: &mut impl Write,
    revoker: &mut impl ProviderRevoker,
) -> ExitCode {
    if let Err(code) = recheck(&loaded, store, name, config, clock.now()) {
        return ExitCode::from(code);
    }
    let mut client = match BrokerClient::new(
        &loaded.session.key,
        BorrowTransport(transport),
        BorrowClock(clock),
        BorrowEntropy(entropy),
        config.broker_config(),
    ) {
        Ok(client) => client,
        Err(_) => return ExitCode::from(2),
    };
    let outcome = flow::run_command(
        &mut client,
        submission,
        command,
        revoker,
        sleep,
        FlowConfig {
            approval_wait_seconds: config.approval_wait_seconds,
            poll_interval_seconds: config.approval_poll_interval_seconds,
        },
        out,
    );
    let rejected = |error: &Error| matches!(error, Error::SessionRejected | Error::SessionMismatch);
    if outcome.error.as_ref().is_some_and(rejected)
        || matches!(&outcome.wait, Some(flow::WaitResult::Failed(e)) if rejected(e))
        || matches!(&outcome.acquisition, Some(flow::AcquisitionResult::Failed(e)) if rejected(e))
        || matches!(&outcome.report, Some(flow::ReportResult::Failed(e)) if rejected(e))
    {
        discard_rejected(&loaded, store, name, out);
    }
    let code = execution_code(outcome.execution.as_ref());
    let _ = writeln!(out, "{}", report::summarize_flow(&outcome));
    if config.provider_revocation == ProviderRevocation::NotRequested {
        let _ = writeln!(out, "Provider での失効は要求していない");
    }
    let _ = writeln!(
        out,
        "Session {} remains until {}",
        name.as_str(),
        loaded.session.expires_at
    );
    ExitCode::from(code)
}

/// The loaded value may have outlived preparation or be passed with a different
/// configuration by a library caller. Recheck before using its signing key.
fn recheck(
    loaded: &LoadedSession,
    store: &RuntimeStore,
    name: &SessionName,
    config: &RunConfig,
    now: u64,
) -> Result<(), u8> {
    if !binding(config).is_ok_and(|binding| loaded.session.binding.matches(&binding)) {
        return Err(2);
    }
    if now >= loaded.session.expires_at {
        cleanup(store, name, &loaded.snapshot)?;
        return Err(3);
    }
    Ok(())
}

fn discard_rejected(
    loaded: &LoadedSession,
    store: &RuntimeStore,
    name: &SessionName,
    out: &mut impl Write,
) {
    if cleanup(store, name, &loaded.snapshot).is_err() {
        let _ = writeln!(out, "Session cleanup could not be confirmed.");
    }
    let _ = writeln!(
        out,
        "Session rejected. Log in again with an explicit session name."
    );
}

/// `run --assertion` with an existing named session. Refuses an unsupported request or
/// revocation setting before any communication.
#[allow(clippy::too_many_arguments)]
pub fn run_stored_assertion<T: Transport, C: Clock, E: Entropy, S: Sleep>(
    loaded: LoadedSession,
    store: &RuntimeStore,
    name: &SessionName,
    transport: &mut T,
    clock: &C,
    entropy: &mut E,
    sleep: &mut S,
    config: &RunConfig,
    submission: &Submission,
    command: std::process::Command,
    out: &mut impl Write,
    revoker: &mut impl ProviderRevoker,
) -> ExitCode {
    let Ok(request) = AssertionRequest::from_submission(submission) else {
        let _ = writeln!(
            out,
            "--assertion supports exactly one repository with contents:read and metadata:read."
        );
        return ExitCode::from(2);
    };
    if config.provider_revocation != ProviderRevocation::Recipient {
        let _ = writeln!(
            out,
            "--assertion requires providerRevocation \"recipient\"."
        );
        return ExitCode::from(2);
    }
    if let Err(code) = recheck(&loaded, store, name, config, clock.now()) {
        return ExitCode::from(code);
    }
    let Ok(mut client) = BrokerClient::new(
        &loaded.session.key,
        BorrowTransport(transport),
        BorrowClock(clock),
        BorrowEntropy(entropy),
        config.broker_config(),
    ) else {
        return ExitCode::from(2);
    };
    let outcome = assertion_flow::run_command(
        &mut client,
        &request,
        command,
        revoker,
        sleep,
        FlowConfig {
            approval_wait_seconds: config.approval_wait_seconds,
            poll_interval_seconds: config.approval_poll_interval_seconds,
        },
        out,
    );
    if outcome.session_rejected() {
        discard_rejected(&loaded, store, name, out);
    }
    let _ = writeln!(out, "{}", report::summarize_assertion(&outcome));
    ExitCode::from(execution_code(outcome.execution.as_ref()))
}

/// Remove locally before constructing any network transport. Failed remote logout
/// never restores a key the user explicitly asked to discard.
pub fn logout<T: Transport, C: Clock, E: Entropy>(
    store: &RuntimeStore,
    name: &SessionName,
    config: &RunConfig,
    transport: impl FnOnce() -> Result<T, ()>,
    clock: &C,
    entropy: &mut E,
    out: &mut impl Write,
) -> ExitCode {
    let remove = || {
        let lock = store.lock(name.as_str()).map_err(|_| 2)?;
        let snapshot = lock.read().map_err(|_| 2)?.ok_or(3)?;
        lock.remove_if_unchanged(&snapshot).map_err(|_| 2)?;
        Ok::<_, u8>(snapshot)
    };
    let snapshot = match remove() {
        Ok(snapshot) => snapshot,
        Err(code) => {
            if code == 3 {
                let _ = writeln!(out, "No stored session {}.", name.as_str());
            }
            return ExitCode::from(code);
        }
    };
    let record = SessionRecord::decode(snapshot.as_bytes())
        .ok()
        .filter(|r| binding(config).is_ok_and(|b| r.binding().matches(&b)));
    let confirmed = record.is_some_and(|record| {
        transport().is_ok_and(|mut transport| {
            logout_key(
                &record.restore().key,
                &mut transport,
                clock,
                entropy,
                config,
            )
            .is_ok()
        })
    });
    let _ = writeln!(
        out,
        "Session {} removed. Broker logout confirmed: {}.{}",
        name.as_str(),
        confirmed,
        if confirmed {
            ""
        } else {
            " Broker session may remain until expiry."
        }
    );
    ExitCode::from(if confirmed { 0 } else { 4 })
}
