//! Credentials for one read by a registered guest: challenge, host evidence, use,
//! revocation, and report are each attempted at most once. There is no retry and no
//! fallback to a CLI Session or personal authentication.
use crate::{
    broker::{
        BrokerOrigin, Error, Id,
        https::SystemClock,
        transport::{Clock, HttpResponse, Transport, TransportError},
        wire,
    },
    exec::{AcquireError, Acquired, Credential, Credentials, Revocation},
    flow::ProviderRevoker,
    guest_fetch::{
        ChallengeTarget, FetchTarget, RevocationTarget, revocation_name, signed_challenge_request,
        signed_request, signed_revocation_report,
    },
    host_evidence,
};
use std::{path::Path, time::Duration};

pub struct GuestTarget<'a> {
    pub store_dir: &'a Path,
    pub origin: &'a BrokerOrigin,
    pub permit: &'a str,
    pub human: &'a str,
    pub host: &'a str,
    pub guest: &'a str,
    pub workload: &'a str,
    pub repository_id: u64,
    pub ttl_seconds: u64,
}

/// How far the single acquisition got. This describes only this run: other requests
/// under the same challenge or permit may have led to a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Acquisition {
    /// The use request was never sent.
    NoChallenge,
    NoHostEvidence,
    NotSent,
    /// The Broker itself stated that handling the request it received asked for no
    /// issuance. Had it been delivered twice, the other copy could still have.
    NotRequested,
    /// The Broker spent the challenge on asking the human to verify in the Console, and
    /// asked for no issuance. Another run is up to the user; it takes a new challenge.
    ConfirmationRequired,
    /// Anything else, including responses a proxy could have produced. A credential
    /// may exist that this guest cannot revoke.
    Unknown,
    Received,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Report {
    /// Nothing to report, or no issuance ID to report it for.
    NotAttempted,
    Accepted,
    /// Not sent, refused, or lost. Says nothing about the revocation itself.
    Unconfirmed,
}

/// A received credential, and the ID to report about when it was readable.
#[derive(Debug)]
pub struct Issued {
    pub acquired: Acquired,
    pub issuance: Option<Id>,
}

pub struct GuestCredentials<'a, T: Transport, R: ProviderRevoker> {
    target: GuestTarget<'a>,
    broker: T,
    revoker: R,
    issuance: Option<Id>,
    acquisition: Acquisition,
    report: Report,
}
impl<'a, T: Transport, R: ProviderRevoker> GuestCredentials<'a, T, R> {
    pub fn new(target: GuestTarget<'a>, broker: T, revoker: R) -> Self {
        Self {
            target,
            broker,
            revoker,
            issuance: None,
            acquisition: Acquisition::NoChallenge,
            report: Report::NotAttempted,
        }
    }
    pub fn acquisition(&self) -> Acquisition {
        self.acquisition
    }
    pub fn report(&self) -> Report {
        self.report
    }

    fn acquire_once(&mut self) -> Result<Issued, Acquisition> {
        let target = &self.target;
        let request = signed_challenge_request(
            target.store_dir,
            &ChallengeTarget {
                origin: target.origin,
                permit: target.permit,
                human: target.human,
                host: target.host,
                guest: target.guest,
            },
            SystemClock.now(),
        )
        .map_err(|_| Acquisition::NoChallenge)?;
        let response = self.broker.send(&request);
        let (challenge, challenge_expires_at) = response
            .ok()
            .and_then(|response| challenge(&response).ok())
            .ok_or(Acquisition::NoChallenge)?;

        let now = SystemClock.now();
        let mut signed = signed_request(
            target.store_dir,
            &FetchTarget {
                origin: target.origin,
                human: target.human,
                host: target.host,
                guest: target.guest,
                workload: target.workload,
                repository_id: target.repository_id,
                ttl_seconds: target.ttl_seconds,
                challenge: challenge.as_str(),
                challenge_expires_at,
            },
            now,
        )
        .map_err(|_| Acquisition::NoChallenge)?;
        // The host sees the body to be sent and nothing else of this request.
        let evidence = host_evidence::request(
            signed.request.body.as_deref().unwrap_or_default(),
            signed.expires,
            Duration::from_secs(signed.expires.saturating_sub(now)),
        )
        .map_err(|_| Acquisition::NoHostEvidence)?;
        signed.request.headers.push(evidence.header());
        if SystemClock.now() >= signed.expires {
            return Err(Acquisition::NotSent);
        }
        let response = self.broker.send(&signed.request);
        issued(response, SystemClock.now())
    }

    fn report_once(&mut self, issuance: &Id, result: &Revocation) -> Report {
        let target = &self.target;
        let request = signed_revocation_report(
            target.store_dir,
            &RevocationTarget {
                origin: target.origin,
                human: target.human,
                host: target.host,
                guest: target.guest,
                issuance,
                result,
            },
            SystemClock.now(),
        );
        let accepted = request
            .ok()
            .and_then(|request| self.broker.send(&request).ok())
            .is_some_and(|response| report_accepted(&response, issuance, result));
        if accepted {
            Report::Accepted
        } else {
            Report::Unconfirmed
        }
    }
}

impl<T: Transport, R: ProviderRevoker> Credentials for GuestCredentials<'_, T, R> {
    fn acquire(&mut self) -> Result<Acquired, AcquireError> {
        match self.acquire_once() {
            Ok(Issued { acquired, issuance }) => {
                self.acquisition = Acquisition::Received;
                self.issuance = issuance;
                Ok(acquired)
            }
            Err(acquisition) => {
                self.acquisition = acquisition;
                Err(AcquireError)
            }
        }
    }
    /// The provider is asked first. Reporting cannot change that result.
    fn revoke(&mut self, credential: &Credential) -> Revocation {
        let result = self.revoker.revoke(credential);
        if let Some(issuance) = self.issuance.take() {
            self.report = self.report_once(&issuance, &result);
        }
        result
    }
}

fn challenge(response: &HttpResponse) -> Result<(Id, u64), Error> {
    let value = wire::success(response, 201)?;
    let object = wire::exact(&value, &["challenge", "expiresAt"])?;
    Ok((
        wire::id(&object["challenge"])?,
        wire::number(&object["expiresAt"])?,
    ))
}

/// Classify the single response to a use request. A readable token in a 201 is always
/// returned, but it is usable only when everything around it is as specified.
pub fn issued(
    response: Result<HttpResponse, TransportError>,
    now: u64,
) -> Result<Issued, Acquisition> {
    let response = response.map_err(|error| match error {
        TransportError::NotSent => Acquisition::NotSent,
        TransportError::Lost => Acquisition::Unknown,
    })?;
    if response.status == 400 && stated(&response, "not-requested") {
        return Err(Acquisition::NotRequested);
    }
    if response.status == 403 && stated(&response, "confirmation-required") {
        return Err(Acquisition::ConfirmationRequired);
    }
    if response.status != 201 {
        return Err(Acquisition::Unknown);
    }
    let mut value = wire::json(&response).map_err(|_| Acquisition::Unknown)?;
    let token = value.get_mut("token").map(serde_json::Value::take);
    let Some(serde_json::Value::String(token)) = token else {
        return Err(Acquisition::Unknown);
    };
    let credential = Credential::new(token).map_err(|_| Acquisition::Unknown)?;
    let issuance = value.get("issuanceId").and_then(|id| wire::id(id).ok());
    let specified = wire::is_json(&response)
        && issuance.is_some()
        && wire::exact(&value, &["issuanceId", "token", "expiresAt", "revocation"]).is_ok()
        && value["revocation"]
            == serde_json::json!({ "target": "github-installation-access-token" });
    let expires_at = wire::number(&value["expiresAt"]).ok().filter(|_| specified);
    Ok(Issued {
        acquired: Acquired::received(credential, expires_at, now),
        issuance,
    })
}

fn stated(response: &HttpResponse, issuance: &str) -> bool {
    wire::is_json(response)
        && wire::json(response)
            .is_ok_and(|value| value == serde_json::json!({ "issuance": issuance }))
}

fn report_accepted(response: &HttpResponse, issuance: &Id, result: &Revocation) -> bool {
    wire::success(response, 200).is_ok_and(|value| {
        value
            == serde_json::json!({
                "issuanceId": issuance.as_str(),
                "result": revocation_name(result),
            })
    })
}
