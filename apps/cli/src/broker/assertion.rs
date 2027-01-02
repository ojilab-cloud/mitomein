//! Signed applications, proof of possession, credential delivery and revocation reports.
use super::*;
use std::collections::BTreeSet;

const RPRV: &str = "github";
/// The Phase 4A ceiling, independent of the Broker's current Policy decisions.
const PERMISSION_LEVELS: [(&str, &[&str]); 8] = [
    ("actions", &["read", "write"]),
    ("checks", &["read"]),
    ("contents", &["read", "write"]),
    ("issues", &["read", "write"]),
    ("metadata", &["read"]),
    ("pull_requests", &["read", "write"]),
    ("statuses", &["read"]),
    ("workflows", &["write"]),
];
// One application is bounded by the Broker's assertion count and response size limits.
const MAX_PERMISSIONS: usize = 7;
const BINDING_CONDITION: &str = "github:installation-binding";
const CREDENTIALS_PATH: &str = "/v1/credentials";
/// The verifier's limit for one proof of possession.
const MAX_PROOF_SECONDS: u64 = 60;
const MAX_ASSERTION_LENGTH: usize = 8192;

/// An explicit subset of the supported development permissions for one repository.
/// Workflow editing still requires the Broker to obtain individual approval.
pub struct Submission {
    application_id: String,
    intent: String,
    installation_id: u64,
    organization_id: u64,
    repository_id: u64,
    operations: Vec<String>,
    accept_within_seconds: u64,
}
impl Submission {
    /// Refuses any other scope instead of narrowing or extending what was written.
    pub fn parse(v: Value) -> Result<Self, Error> {
        let exact = |v: &Value, keys: &[&str]| {
            super::wire::exact(v, keys)
                .map(|_| ())
                .map_err(|_| Error::Invalid)
        };
        exact(
            &v,
            &[
                "applicationId",
                "intent",
                "environment",
                "github",
                "grantDurationSeconds",
            ],
        )?;
        let github = &v["github"];
        exact(
            github,
            &[
                "installationId",
                "organizationId",
                "repositoryIds",
                "permissions",
            ],
        )?;
        let number = |v: &Value| {
            v.as_u64()
                .filter(|n| (1..=SAFE_INTEGER).contains(n))
                .ok_or(Error::Invalid)
        };
        let text = |v: &Value| {
            v.as_str()
                .filter(|s| !s.is_empty() && s.encode_utf16().count() <= 2000)
                .map(str::to_owned)
                .ok_or(Error::Invalid)
        };
        text(&v["environment"])?;
        let application_id = text(&v["applicationId"])?;
        if application_id.len() > 128 || !base64url(&application_id) {
            return Err(Error::Invalid);
        }
        let repositories = github["repositoryIds"].as_array().ok_or(Error::Invalid)?;
        let [repository] = repositories.as_slice() else {
            return Err(Error::Invalid);
        };
        let permissions = github["permissions"].as_object().ok_or(Error::Invalid)?;
        // Metadata is an implicit GitHub right, but must be requested explicitly.
        if permissions.len() > MAX_PERMISSIONS
            || permissions.get("metadata") != Some(&json!("read"))
        {
            return Err(Error::Invalid);
        }
        let mut operations = Vec::with_capacity(permissions.len());
        for (name, level) in permissions {
            let level = level.as_str().ok_or(Error::Invalid)?;
            if !PERMISSION_LEVELS
                .iter()
                .any(|(supported, levels)| name == supported && levels.contains(&level))
            {
                return Err(Error::Invalid);
            }
            operations.push(format!("github:{name}:{level}"));
        }
        // Input member order must not change the signed application or presentation.
        operations.sort_unstable();
        Ok(Self {
            application_id,
            intent: text(&v["intent"])?,
            installation_id: number(&github["installationId"])?,
            organization_id: number(&github["organizationId"])?,
            repository_id: number(repository)?,
            operations,
            accept_within_seconds: number(&v["grantDurationSeconds"])?,
        })
    }
    fn permissions(&self) -> Vec<[String; 3]> {
        self.operations
            .iter()
            .map(|operation| {
                [
                    RPRV.to_owned(),
                    format!("github:repository:{}", self.repository_id),
                    operation.to_owned(),
                ]
            })
            .collect()
    }
}

/// Names the integration as the Broker recorded it, which may predate the current ID format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallationBindingId(String);
impl InstallationBindingId {
    pub fn parse(value: &str) -> Result<Self, Error> {
        if !(1..=128).contains(&value.len()) || !base64url(value) {
            return Err(Error::InvalidResponse);
        }
        Ok(Self(value.to_owned()))
    }
}

/// One application with fixed bytes. Sending it again asks for the outcome of the same one.
pub struct AssertionApplication {
    body: Vec<u8>,
    now: u64,
    expires_at: u64,
    permission_count: usize,
}
impl AssertionApplication {
    /// The deadline for acceptance, not the lifetime of an assertion or a Credential.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    pub fn seconds_left_when_created(&self) -> u64 {
        self.expires_at - self.now
    }
}

/// A compact JWS. Not verified here: only the verifier of the presentation trusts the DA.
pub struct Assertion(String);
impl std::fmt::Debug for Assertion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Assertion([REDACTED])")
    }
}

#[derive(Debug)]
pub enum ApplicationOutcome {
    /// One assertion for every Permission applied for.
    Issued(Vec<Assertion>),
    Pending(Id),
    Rejected,
    Refused,
    /// Issued before, but no longer usable. Only a new application can lead further.
    Ended,
    Conflict,
}

#[derive(Debug)]
pub struct Delivery {
    pub issuance_id: Id,
    pub acquired: Acquired,
}

/// Why no Credential was received. None of these may be retried automatically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotDelivered {
    /// The presentation was not sent.
    NotSent(Error),
    /// Refused with this HTTP status before anything was issued.
    Refused(u16),
    /// The Provider certainly issued nothing.
    Failed,
    /// Issued, withheld, and confirmed by the Broker as revoked.
    Revoked { issuance_id: Id },
    /// A Credential may exist that this process never received.
    PossiblyIssued { issuance_id: Option<Id> },
}

impl<T: Transport, C: Clock, E: Entropy> BrokerClient<'_, T, C, E> {
    /// Looks up the integration that is current now, so that the approval names it.
    pub fn installation_binding(
        &mut self,
        request: &Submission,
    ) -> Result<InstallationBindingId, Error> {
        let body = json!({"installationId": request.installation_id, "organizationId": request.organization_id});
        let response = self.send(
            Method::Post,
            "/v1/github/installation-binding",
            Some(body.to_string().into_bytes()),
        )?;
        wire::installation_binding(&wire::success(&response, 200)?)
    }

    pub fn assertion_application(
        &self,
        request: &Submission,
        binding: &InstallationBindingId,
        session_expires_at: u64,
    ) -> Result<AssertionApplication, Error> {
        let now = self.clock.now();
        let expires_at = now
            .checked_add(request.accept_within_seconds)
            .ok_or(Error::Invalid)?
            .min(session_expires_at);
        if expires_at <= now {
            return Err(Error::SessionRejected);
        }
        let conditions = json!([{"type": BINDING_CONDITION, "value": binding.0}]);
        let requests: Vec<_> = request
            .permissions()
            .into_iter()
            .map(|[rprv, resource, operation]| {
                json!({
                    "permission": {"rprv": rprv, "resource": resource, "operation": operation},
                    "conditions": conditions,
                })
            })
            .collect();
        let body = json!({
            "applicationId": request.application_id,
            "audience": format!("{}{CREDENTIALS_PATH}", self.config.origin.as_str()),
            "expiresAt": expires_at,
            "requests": requests,
            "intent": request.intent,
        });
        Ok(AssertionApplication {
            body: body.to_string().into_bytes(),
            now,
            expires_at,
            permission_count: request.operations.len(),
        })
    }

    pub fn submit_application(
        &mut self,
        application: &AssertionApplication,
    ) -> Result<ApplicationOutcome, Error> {
        let response = self.send(Method::Post, "/v1/requests", Some(application.body.clone()))?;
        wire::application(&response, application.permission_count)
    }

    /// Presents the assertions with one proof of possession by the same key, exactly once:
    /// another presentation could issue another Credential.
    pub fn present(
        &mut self,
        request: &Submission,
        workload_session_id: &str,
        assertions: &[Assertion],
    ) -> Result<Delivery, NotDelivered> {
        if assertions.len() != request.operations.len() {
            return Err(NotDelivered::NotSent(Error::Invalid));
        }
        let issuer = format!("{}/cli", self.config.origin.as_str());
        let body = presentation_body(
            [&issuer, workload_session_id],
            &request.permissions(),
            assertions,
            self.key,
        );
        let lifetime = self
            .config
            .signature_lifetime_seconds
            .min(MAX_PROOF_SECONDS);
        let response = self
            .send_as(
                Profile::DelegationPresentation,
                lifetime,
                Method::Post,
                CREDENTIALS_PATH,
                Some(body),
                1,
            )
            .map_err(|error| match error {
                Error::Lost | Error::Redirect | Error::ResponseTooLarge => {
                    NotDelivered::PossiblyIssued { issuance_id: None }
                }
                error => NotDelivered::NotSent(error),
            })?;
        wire::delivery(&response, self.clock.now())
    }

    /// The record accepts one report. After a lost response, a Conflict does not show whether
    /// this report was the one recorded, so it stays an error.
    pub fn report_delegated_revocation(
        &mut self,
        id: &Id,
        result: &Revocation,
    ) -> Result<(), Error> {
        let result = match result {
            Revocation::Confirmed => "confirmed",
            Revocation::Failed => "failed",
            Revocation::Unknown => "unknown",
        };
        let response = self.send(
            Method::Post,
            &format!("/v1/issuances/{}/revocation", id.as_str()),
            Some(json!({"result": result}).to_string().into_bytes()),
        )?;
        wire::delegated_revocation(&wire::success(&response, 200)?, id, result)
    }
}

/// The verifier accepts only this spelling, so the member order is written out.
fn presentation_body(
    [issuer, subject]: [&str; 2],
    permissions: &[[String; 3]],
    assertions: &[Assertion],
    key: &SessionKey,
) -> Vec<u8> {
    let quote = |value: &str| Value::from(value).to_string();
    let permissions: Vec<_> = permissions
        .iter()
        .map(|[rprv, resource, operation]| {
            format!(
                r#"{{"rprv":{},"resource":{},"operation":{}}}"#,
                quote(rprv),
                quote(resource),
                quote(operation)
            )
        })
        .collect();
    let assertions: Vec<_> = assertions.iter().map(|a| quote(&a.0)).collect();
    format!(
        r#"{{"recipient":{{"issuer":{},"subject":{}}},"permissions":[{}],"assertions":[{}],"presenterKey":{}}}"#,
        quote(issuer),
        quote(subject),
        permissions.join(","),
        assertions.join(","),
        quote(&key.public_key_base64url())
    )
    .into_bytes()
}

mod wire {
    pub(super) use super::super::wire::success;
    use super::super::wire::{exact, id, is_json, json, number, text};
    use super::*;

    pub(super) fn installation_binding(v: &Value) -> Result<InstallationBindingId, Error> {
        InstallationBindingId::parse(text(&exact(v, &["bindingId"])?["bindingId"])?)
    }

    fn assertion(v: &Value) -> Result<Assertion, Error> {
        let token = text(v)?;
        let parts: Vec<_> = token.split('.').collect();
        if token.len() > MAX_ASSERTION_LENGTH
            || parts.len() != 3
            || !parts.iter().all(|p| !p.is_empty() && base64url(p))
        {
            return Err(Error::InvalidResponse);
        }
        Ok(Assertion(token.to_owned()))
    }

    pub(super) fn application(
        response: &HttpResponse,
        permission_count: usize,
    ) -> Result<ApplicationOutcome, Error> {
        if matches!(response.status, 202 | 403 | 409) && is_json(response) {
            let v = json(response)?;
            return match (response.status, v["status"].as_str()) {
                (202, Some("pending")) => Ok(ApplicationOutcome::Pending(id(&exact(
                    &v,
                    &["status", "id"],
                )?["id"])?)),
                (403, Some("rejected")) => Ok(ApplicationOutcome::Rejected),
                (403, Some("refused")) => Ok(ApplicationOutcome::Refused),
                (403, Some("ended")) => Ok(ApplicationOutcome::Ended),
                (409, Some("conflict")) => Ok(ApplicationOutcome::Conflict),
                _ => Err(Error::InvalidResponse),
            };
        }
        let v = success(response, 200)?;
        let o = exact(&v, &["status", "assertions"])?;
        let received = o["assertions"].as_array().ok_or(Error::InvalidResponse)?;
        if received.len() != permission_count {
            return Err(Error::InvalidResponse);
        }
        let assertions = received
            .iter()
            .map(assertion)
            .collect::<Result<Vec<_>, _>>()?;
        let distinct: BTreeSet<_> = assertions.iter().map(|a| &a.0).collect();
        if o["status"] != "issued" || distinct.len() != assertions.len() {
            return Err(Error::InvalidResponse);
        }
        Ok(ApplicationOutcome::Issued(assertions))
    }

    pub(super) fn delivery(response: &HttpResponse, now: u64) -> Result<Delivery, NotDelivered> {
        // A problem response with one of these statuses precedes the claim. 503 may follow it.
        if matches!(response.status, 400 | 401 | 403 | 404 | 409 | 413) && !is_json(response) {
            return Err(NotDelivered::Refused(response.status));
        }
        let unknown = NotDelivered::PossiblyIssued { issuance_id: None };
        if !is_json(response) {
            return Err(unknown);
        }
        let Ok(v) = json(response) else {
            return Err(unknown);
        };
        if response.status == 201 {
            return delivered(v, now).map_err(|_| unknown);
        }
        Err(undelivered(response.status, &v).unwrap_or(unknown))
    }

    /// An unusable expiry must not discard a Credential that needs revocation.
    fn delivered(mut v: Value, now: u64) -> Result<Delivery, Error> {
        let expires_at = v
            .as_object_mut()
            .and_then(|o| o.remove("expiresAt"))
            .and_then(|end| number(&end).ok());
        let issuance_id = id(&exact(&v, &["issuanceId", "credential"])?["issuanceId"])?;
        let Value::String(token) = v["credential"].take() else {
            return Err(Error::InvalidResponse);
        };
        let credential = Credential::new(token).map_err(|_| Error::InvalidResponse)?;
        Ok(Delivery {
            issuance_id,
            acquired: Acquired::received(credential, expires_at, now),
        })
    }

    fn undelivered(status: u16, v: &Value) -> Result<NotDelivered, Error> {
        let issuance_id = id(&v["issuanceId"])?;
        Ok(match (status, text(&v["status"])?) {
            (502, "failed") => NotDelivered::Failed,
            (409, "withheld") | (503, "unconfirmed") if v["revocation"] == "confirmed" => {
                NotDelivered::Revoked { issuance_id }
            }
            _ => NotDelivered::PossiblyIssued {
                issuance_id: Some(issuance_id),
            },
        })
    }

    pub(super) fn delegated_revocation(
        v: &Value,
        reported: &Id,
        expected: &str,
    ) -> Result<(), Error> {
        let o = exact(v, &["issuanceId", "expiresAt", "revocation"])?;
        let r = exact(&o["revocation"], &["state", "actor", "updatedAt"])?;
        number(&o["expiresAt"])?;
        number(&r["updatedAt"])?;
        if id(&o["issuanceId"])? != *reported || r["state"] != expected || r["actor"] != "recipient"
        {
            return Err(Error::InvalidResponse);
        }
        Ok(())
    }
}
