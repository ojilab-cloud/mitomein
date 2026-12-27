//! Offline composition only: callers supply all policy values and Provider behavior.
use std::{ffi::OsStr, time::Instant};

use crate::{
    broker::{
        Acquisition, BrokerClient, Decision, Error, Id, IssuanceView, RequestState, RequestView,
        RevocationActor, RevocationState, Submission,
        transport::{Clock, Entropy, Sleep, Transport},
    },
    exec::{self, AcquireError, Acquired, Credential, Credentials, Execution, Revocation},
};

pub struct FlowConfig {
    pub approval_wait_seconds: u64,
    pub poll_interval_seconds: u64,
}

/// Recipient-side Provider revocation, independent of Broker reporting.
/// Implementations must return structured results, not panic or log credentials.
pub trait ProviderRevoker {
    fn revoke(&mut self, credential: &Credential) -> Revocation;
}

#[derive(Debug)]
pub enum AcquisitionResult {
    Delivered,
    Issuance(IssuanceView),
    Failed(Error),
}
#[derive(Debug)]
pub enum ReportResult {
    Accepted(IssuanceView),
    Reconciled,
    Failed(Error),
}
#[derive(Debug)]
pub enum WaitResult {
    NotRequired,
    Approved,
    Stopped(RequestState),
    Limit {
        cancellation: Result<RequestView, Error>,
    },
    Failed(Error),
}

/// Each boundary has its own result; a Broker report never overwrites Provider evidence.
#[derive(Debug, Default)]
pub struct FlowOutcome {
    pub error: Option<Error>,
    pub request: Option<RequestView>,
    pub approval_url: Option<String>,
    pub wait: Option<WaitResult>,
    pub acquisition: Option<AcquisitionResult>,
    pub execution: Option<Execution>,
    pub report: Option<ReportResult>,
}

pub fn run<T: Transport, C: Clock, E: Entropy>(
    client: &mut BrokerClient<'_, T, C, E>,
    submission: &Submission,
    program: impl AsRef<OsStr>,
    args: impl IntoIterator<Item = impl AsRef<OsStr>>,
    revoker: &mut impl ProviderRevoker,
    sleep: &mut impl Sleep,
    config: FlowConfig,
) -> FlowOutcome {
    let mut command = std::process::Command::new(program);
    command.args(args);
    run_command(
        client,
        submission,
        command,
        revoker,
        sleep,
        config,
        &mut std::io::sink(),
    )
}

pub(crate) fn run_command<T: Transport, C: Clock, E: Entropy>(
    client: &mut BrokerClient<'_, T, C, E>,
    submission: &Submission,
    command: std::process::Command,
    revoker: &mut impl ProviderRevoker,
    sleep: &mut impl Sleep,
    config: FlowConfig,
    progress: &mut impl std::io::Write,
) -> FlowOutcome {
    let mut outcome = FlowOutcome::default();
    if config.poll_interval_seconds == 0 {
        outcome.error = Some(Error::Invalid);
        return outcome;
    }
    if let Err(error) = client.session() {
        outcome.error = Some(error);
        return outcome;
    }
    let request = match client.create_request(submission) {
        Ok(request) => request,
        Err(error) => {
            outcome.error = Some(error);
            return outcome;
        }
    };
    outcome.request = Some(request);
    let request = outcome.request.as_ref().unwrap();
    match request.decision {
        Decision::Deny | Decision::Failed => return outcome,
        Decision::Permit => {
            if !matches!(
                request.state,
                RequestState::Pending | RequestState::Approved
            ) {
                outcome.wait = Some(WaitResult::Stopped(request.state));
                return outcome;
            }
            outcome.wait = Some(WaitResult::NotRequired);
        }
        Decision::RequireApproval => {
            // wire validates approvalPath as the fixed Console path for this request ID.
            outcome.approval_url = request
                .approval_path
                .as_ref()
                .map(|path| format!("{}{path}", client.origin().as_str()));
            if let Some(url) = &outcome.approval_url {
                let _ = writeln!(progress, "RequireApproval — 承認画面: {url}");
                let _ = progress.flush();
            }
            let start = Instant::now();
            let mut slept = 0;
            loop {
                let request = outcome.request.as_ref().unwrap();
                match request.state {
                    RequestState::Approved => {
                        outcome.wait = Some(WaitResult::Approved);
                        break;
                    }
                    RequestState::Pending => {}
                    state => {
                        outcome.wait = Some(WaitResult::Stopped(state));
                        return outcome;
                    }
                }
                // Count requested sleeps too, so injected no-op sleepers cannot spin forever.
                let elapsed = slept.max(start.elapsed().as_secs());
                if elapsed >= config.approval_wait_seconds {
                    outcome.wait = Some(WaitResult::Limit {
                        cancellation: client.cancel_request(&request.request_id),
                    });
                    return outcome;
                }
                let interval = config
                    .poll_interval_seconds
                    .min(config.approval_wait_seconds - elapsed);
                sleep.sleep(interval);
                slept += interval;
                // At the limit do not accept a late approval or start a child.
                if slept.max(start.elapsed().as_secs()) >= config.approval_wait_seconds {
                    continue;
                }
                let next = client.get_request(&request.request_id);
                if start.elapsed().as_secs() >= config.approval_wait_seconds {
                    outcome.wait = Some(WaitResult::Limit {
                        cancellation: client.cancel_request(&request.request_id),
                    });
                    return outcome;
                }
                match next {
                    Ok(next)
                        if next.request_id == request.request_id
                            && next.content_hash == request.content_hash
                            && next.decision == Decision::RequireApproval =>
                    {
                        outcome.request = Some(next)
                    }
                    Ok(_) => {
                        outcome.wait = Some(WaitResult::Failed(Error::InvalidResponse));
                        return outcome;
                    }
                    Err(error) => {
                        outcome.wait = Some(WaitResult::Failed(error));
                        return outcome;
                    }
                }
            }
        }
    }
    let Some(grant_id) = outcome.request.as_ref().unwrap().grant_id.as_ref() else {
        outcome.error = Some(Error::InvalidResponse);
        return outcome;
    };
    let mut credentials = BrokerCredentials {
        client,
        grant_id,
        revoker,
        issuance_id: None,
        acquisition: None,
        report: None,
    };
    outcome.execution = exec::execute_command(command, &mut credentials).ok();
    outcome.acquisition = credentials.acquisition;
    outcome.report = credentials.report;
    outcome
}

struct BrokerCredentials<'a, 'k, T, C, E, R> {
    client: &'a mut BrokerClient<'k, T, C, E>,
    grant_id: &'a Id,
    revoker: &'a mut R,
    issuance_id: Option<Id>,
    acquisition: Option<AcquisitionResult>,
    report: Option<ReportResult>,
}
impl<T: Transport, C: Clock, E: Entropy, R: ProviderRevoker> Credentials
    for BrokerCredentials<'_, '_, T, C, E, R>
{
    fn acquire(&mut self) -> Result<Acquired, AcquireError> {
        let result = self
            .client
            .acquisition_id()
            .and_then(|id| self.client.acquire(self.grant_id, &id));
        match result {
            Ok(Acquisition::Delivered {
                issuance_id,
                credential,
                expires_at,
            }) => {
                self.issuance_id = Some(issuance_id);
                self.acquisition = Some(AcquisitionResult::Delivered);
                Ok(Acquired {
                    credential,
                    expires_at,
                })
            }
            Ok(Acquisition::Issuance(view)) => {
                self.acquisition = Some(AcquisitionResult::Issuance(view));
                Err(AcquireError)
            }
            Err(error) => {
                self.acquisition = Some(AcquisitionResult::Failed(error));
                Err(AcquireError)
            }
        }
    }
    fn revoke(&mut self, credential: &Credential) -> Revocation {
        let result = self.revoker.revoke(credential);
        // Preserve the Provider result independently of the value consumed by reporting.
        let (expected, report_value) = match result {
            Revocation::Confirmed => (RevocationState::Confirmed, Revocation::Confirmed),
            Revocation::Failed => (RevocationState::Failed, Revocation::Failed),
            Revocation::Unknown => (RevocationState::Unknown, Revocation::Unknown),
        };
        let id = self.issuance_id.as_ref().unwrap();
        self.report = Some(match self.client.report_revocation(id, report_value) {
            Ok(view)
                if view.issuance_id == *id
                    && view.revocation.actor == Some(RevocationActor::Recipient)
                    && view.revocation.state == expected =>
            {
                ReportResult::Accepted(view)
            }
            Ok(_) => ReportResult::Failed(Error::InvalidResponse),
            Err(Error::Conflict) => match self.client.grant_status(self.grant_id) {
                Ok(grant)
                    if grant.grant_id == *self.grant_id
                        && grant.issuances.iter().any(|view| {
                            view.issuance_id == *id
                                && view.revocation.actor == Some(RevocationActor::Recipient)
                                && view.revocation.state == expected
                        }) =>
                {
                    ReportResult::Reconciled
                }
                Ok(_) => ReportResult::Failed(Error::Conflict),
                Err(error) => ReportResult::Failed(error),
            },
            Err(error) => ReportResult::Failed(error),
        });
        result
    }
}
