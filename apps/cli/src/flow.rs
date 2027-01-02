//! All command executions use the same application, presentation and revocation sequence.
use crate::{
    broker::{
        BrokerClient, Error, Id, SessionView,
        assertion::{
            ApplicationOutcome, Assertion, AssertionApplication, NotDelivered, Submission,
        },
        transport::{Clock, Entropy, Sleep, Transport},
    },
    config::RunConfig,
    exec::{self, AcquireError, Acquired, Credential, Credentials, Execution, Revocation},
};
use std::{io::Write, time::Instant};

/// Recipient-side Provider revocation, independent of Broker reporting.
pub trait ProviderRevoker {
    fn revoke(&mut self, credential: &Credential) -> Revocation;
}

/// Why no assertions were obtained. Nothing was presented, so nothing was issued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopped {
    Session(Error),
    /// The current GitHub integration is unknown, so nothing was applied for.
    InstallationBinding(Error),
    Application(Error),
    Rejected,
    Refused,
    Ended,
    Conflict,
    /// The application cannot be withdrawn and stays in Console until its deadline.
    WaitLimit,
}

/// Each boundary has its own result; a Broker report never overwrites Provider evidence.
#[derive(Debug, Default)]
pub struct AssertionOutcome {
    pub stopped: Option<Stopped>,
    pub not_delivered: Option<NotDelivered>,
    pub execution: Option<Execution>,
    /// Ok only when the Broker answered with exactly the result that was reported.
    pub report: Option<Result<(), Error>>,
}
impl AssertionOutcome {
    /// Whether the Broker refused the session itself, not one presentation.
    pub(crate) fn session_rejected(&self) -> bool {
        let error = match (&self.stopped, &self.report) {
            (
                Some(
                    Stopped::Session(e) | Stopped::InstallationBinding(e) | Stopped::Application(e),
                ),
                _,
            )
            | (_, Some(Err(e))) => e,
            _ => return false,
        };
        matches!(error, Error::SessionRejected | Error::SessionMismatch)
    }
}

pub(crate) fn run_command<T: Transport, C: Clock, E: Entropy>(
    client: &mut BrokerClient<'_, T, C, E>,
    request: &Submission,
    command: std::process::Command,
    revoker: &mut impl ProviderRevoker,
    sleep: &mut impl Sleep,
    config: &RunConfig,
    progress: &mut impl Write,
) -> AssertionOutcome {
    let mut outcome = AssertionOutcome::default();
    let (session, assertions) = match obtain(client, request, sleep, config, progress) {
        Ok(obtained) => obtained,
        Err(stopped) => {
            outcome.stopped = Some(stopped);
            return outcome;
        }
    };
    let mut credentials = PresentedCredentials {
        client,
        request,
        workload_session_id: &session.workload_session_id,
        assertions: &assertions,
        revoker,
        issuance_id: None,
        not_delivered: None,
        report: None,
    };
    outcome.execution = exec::execute_command(command, &mut credentials).ok();
    outcome.not_delivered = credentials.not_delivered;
    outcome.report = credentials.report;
    outcome
}

fn obtain<T: Transport, C: Clock, E: Entropy>(
    client: &mut BrokerClient<'_, T, C, E>,
    request: &Submission,
    sleep: &mut impl Sleep,
    config: &RunConfig,
    progress: &mut impl Write,
) -> Result<(SessionView, Vec<Assertion>), Stopped> {
    let session = client.session().map_err(Stopped::Session)?;
    let binding = client
        .installation_binding(request)
        .map_err(Stopped::InstallationBinding)?;
    let application = client
        .assertion_application(request, &binding, session.expires_at)
        .map_err(Stopped::Application)?;
    let _ = writeln!(
        progress,
        "申請の受付期限は {}（Unix 時刻・秒）です。grantDurationSeconds はこの期限だけを決め、GitHub トークンの有効期間は指定しません。\nenvironment は申請に含まれず、承認画面に表示されません。",
        application.expires_at()
    );
    let assertions = wait(client, &application, sleep, config, progress)?;
    Ok((session, assertions))
}

fn wait<T: Transport, C: Clock, E: Entropy>(
    client: &mut BrokerClient<'_, T, C, E>,
    application: &AssertionApplication,
    sleep: &mut impl Sleep,
    config: &RunConfig,
    progress: &mut impl Write,
) -> Result<Vec<Assertion>, Stopped> {
    let limit = config
        .approval_wait_seconds
        .min(application.seconds_left_when_created());
    // A zero interval would never reach the limit under an injected sleeper.
    let interval = config.approval_poll_interval_seconds.max(1);
    let start = Instant::now();
    let mut slept = 0;
    let mut pending: Option<Id> = None;
    loop {
        let id = match client
            .submit_application(application)
            .map_err(Stopped::Application)?
        {
            ApplicationOutcome::Issued(assertions) => return Ok(assertions),
            ApplicationOutcome::Pending(id) => id,
            ApplicationOutcome::Rejected => return Err(Stopped::Rejected),
            ApplicationOutcome::Refused => return Err(Stopped::Refused),
            ApplicationOutcome::Ended => return Err(Stopped::Ended),
            ApplicationOutcome::Conflict => return Err(Stopped::Conflict),
        };
        match &pending {
            Some(first) if *first != id => {
                return Err(Stopped::Application(Error::InvalidResponse));
            }
            Some(_) => {}
            None => {
                let _ = writeln!(
                    progress,
                    "個別承認が必要です。承認画面: {}/#request={}",
                    client.origin().as_str(),
                    id.as_str()
                );
                let _ = progress.flush();
                pending = Some(id);
            }
        }
        // Count requested sleeps too, so injected no-op sleepers cannot spin forever.
        let elapsed = slept.max(start.elapsed().as_secs());
        if elapsed < limit {
            let interval = interval.min(limit - elapsed);
            sleep.sleep(interval);
            slept += interval;
        }
        // At the limit do not ask again: an approval found then would be used too late.
        if slept.max(start.elapsed().as_secs()) >= limit {
            return Err(Stopped::WaitLimit);
        }
    }
}

struct PresentedCredentials<'a, 'k, T, C, E, R> {
    client: &'a mut BrokerClient<'k, T, C, E>,
    request: &'a Submission,
    workload_session_id: &'a str,
    assertions: &'a [Assertion],
    revoker: &'a mut R,
    issuance_id: Option<Id>,
    not_delivered: Option<NotDelivered>,
    report: Option<Result<(), Error>>,
}
impl<T: Transport, C: Clock, E: Entropy, R: ProviderRevoker> Credentials
    for PresentedCredentials<'_, '_, T, C, E, R>
{
    fn acquire(&mut self) -> Result<Acquired, AcquireError> {
        match self
            .client
            .present(self.request, self.workload_session_id, self.assertions)
        {
            Ok(delivery) => {
                self.issuance_id = Some(delivery.issuance_id);
                Ok(delivery.acquired)
            }
            Err(reason) => {
                self.not_delivered = Some(reason);
                Err(AcquireError)
            }
        }
    }
    fn revoke(&mut self, credential: &Credential) -> Revocation {
        let result = self.revoker.revoke(credential);
        // Only an acquired credential reaches here, and it came with its issuance ID.
        self.report = self
            .issuance_id
            .as_ref()
            .map(|id| self.client.report_delegated_revocation(id, &result));
        result
    }
}
