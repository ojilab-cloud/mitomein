use super::*;
use serde_json::Map;

pub(super) fn exact<'a>(v: &'a Value, keys: &[&str]) -> Result<&'a Map<String, Value>, Error> {
    let object = v.as_object().ok_or(Error::InvalidResponse)?;
    if object.len() != keys.len() || !keys.iter().all(|k| object.contains_key(*k)) {
        return Err(Error::InvalidResponse);
    }
    Ok(object)
}
pub(super) fn text(v: &Value) -> Result<&str, Error> {
    v.as_str().ok_or(Error::InvalidResponse)
}
pub(super) fn id(v: &Value) -> Result<Id, Error> {
    Id::parse(text(v)?).map_err(|_| Error::InvalidResponse)
}
pub(super) fn number(v: &Value) -> Result<u64, Error> {
    v.as_u64()
        .filter(|n| *n <= SAFE_INTEGER)
        .ok_or(Error::InvalidResponse)
}
fn optional<T>(
    v: &Value,
    parse: impl FnOnce(&Value) -> Result<T, Error>,
) -> Result<Option<T>, Error> {
    if v.is_null() {
        Ok(None)
    } else {
        parse(v).map(Some)
    }
}
fn media(response: &HttpResponse) -> Option<&str> {
    response
        .content_type
        .as_deref()?
        .split(';')
        .next()
        .map(str::trim)
}
pub(super) fn is_json(response: &HttpResponse) -> bool {
    media(response) == Some("application/json")
}
pub(super) fn json(response: &HttpResponse) -> Result<Value, Error> {
    serde_json::from_slice(&response.body).map_err(|_| Error::InvalidResponse)
}
pub(super) fn success(response: &HttpResponse, status: u16) -> Result<Value, Error> {
    if response.status != status {
        return Err(match response.status {
            400 => Error::Invalid,
            401 => Error::SessionRejected,
            404 => Error::NotFound,
            409 => Error::Conflict,
            503 => Error::Unavailable,
            _ => Error::InvalidResponse,
        });
    }
    if !is_json(response) {
        return Err(Error::InvalidResponse);
    }
    json(response)
}
pub(super) fn validate_submission(v: &Value) -> Result<(), Error> {
    fn validate(v: &Value) -> Result<(), Error> {
        let o = exact(
            v,
            &[
                "idempotencyKey",
                "intent",
                "environment",
                "github",
                "grantDurationSeconds",
            ],
        )?;
        fn bounded(v: &Value, max: usize) -> bool {
            v.as_str()
                .is_some_and(|s| !s.is_empty() && s.encode_utf16().count() <= max)
        }
        if !bounded(&o["idempotencyKey"], 256)
            || text(&o["idempotencyKey"])?.contains('\0')
            || !bounded(&o["intent"], 2000)
            || !bounded(&o["environment"], 2000)
            || number(&o["grantDurationSeconds"])? == 0
        {
            return Err(Error::Invalid);
        }
        let g = exact(
            &o["github"],
            &[
                "installationId",
                "organizationId",
                "repositoryIds",
                "permissions",
            ],
        )?;
        if number(&g["installationId"])? == 0 || number(&g["organizationId"])? == 0 {
            return Err(Error::Invalid);
        }
        let repos = g["repositoryIds"].as_array().ok_or(Error::Invalid)?;
        let mut seen = std::collections::BTreeSet::new();
        if repos.is_empty() {
            return Err(Error::Invalid);
        }
        for repo in repos {
            let n = number(repo)?;
            if n == 0 || !seen.insert(n) {
                return Err(Error::Invalid);
            }
        }
        let permissions = g["permissions"].as_object().ok_or(Error::Invalid)?;
        if permissions.is_empty()
            || !permissions.iter().all(|(k, v)| {
                !k.is_empty()
                    && k.encode_utf16().count() <= 100
                    && matches!(v.as_str(), Some("read" | "write"))
            })
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    validate(v).map_err(|_| Error::Invalid)
}
pub(super) fn login_started(v: &Value, origin: &BrokerOrigin) -> Result<LoginStarted, Error> {
    let o = exact(
        v,
        &[
            "loginId",
            "verificationUrl",
            "confirmationCode",
            "expiresAt",
            "pollIntervalSeconds",
        ],
    )?;
    let login_id = id(&o["loginId"])?;
    let verification_url = text(&o["verificationUrl"])?;
    let code = text(&o["confirmationCode"])?;
    // The code is eight Crockford symbols; tolerate the display separator on
    // the wire and always return the grouped form for the terminal.
    let symbols = if code.len() == 9 && code.as_bytes()[4] == b'-' {
        format!("{}{}", &code[..4], &code[5..])
    } else {
        code.to_owned()
    };
    let poll_interval_seconds = number(&o["pollIntervalSeconds"])?;
    if verification_url != format!("{}/#cli-login={}", origin.as_str(), login_id.as_str())
        || symbols.len() != 8
        || !symbols
            .bytes()
            .all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b))
        || poll_interval_seconds == 0
    {
        return Err(Error::InvalidResponse);
    }
    Ok(LoginStarted {
        login_id,
        verification_url: verification_url.to_owned(),
        confirmation_code: format!("{}-{}", &symbols[..4], &symbols[4..]),
        expires_at: number(&o["expiresAt"])?,
        poll_interval_seconds,
    })
}
pub(super) fn login_poll(response: &HttpResponse) -> Result<LoginPoll, Error> {
    if response.status == 429 {
        let retry = response
            .retry_after_seconds
            .filter(|s| *s > 0 && *s <= SAFE_INTEGER)
            .ok_or(Error::InvalidResponse)?;
        return Ok(LoginPoll::Pending {
            retry_after_seconds: retry,
        });
    }
    if response.status == 202 {
        let v = success(response, 202)?;
        let o = exact(&v, &["status", "retryAfterSeconds"])?;
        let retry = number(&o["retryAfterSeconds"])?;
        if text(&o["status"])? != "pending" || retry == 0 {
            return Err(Error::InvalidResponse);
        }
        return Ok(LoginPoll::Pending {
            retry_after_seconds: retry,
        });
    }
    login_session(&success(response, 201)?).map(LoginPoll::Session)
}
pub(super) fn login_session(v: &Value) -> Result<LoginSession, Error> {
    let o = exact(v, &["humanSessionId", "workloadSessionId", "expiresAt"])?;
    Ok(LoginSession::Created {
        human_session_id: id(&o["humanSessionId"])?,
        workload_session_id: id(&o["workloadSessionId"])?,
        expires_at: number(&o["expiresAt"])?,
    })
}
pub(super) fn logout(v: &Value) -> Result<LogoutView, Error> {
    let o = exact(v, &["humanSessionId"])?;
    Ok(LogoutView {
        human_session_id: text(&o["humanSessionId"])?.to_owned(),
    })
}
pub(super) fn session(v: &Value) -> Result<SessionView, Error> {
    let o = exact(
        v,
        &[
            "workloadSessionId",
            "humanSessionId",
            "humanId",
            "keyThumbprint",
            "expiresAt",
        ],
    )?;
    Ok(SessionView {
        workload_session_id: text(&o["workloadSessionId"])?.to_owned(),
        human_session_id: text(&o["humanSessionId"])?.to_owned(),
        human_id: text(&o["humanId"])?.to_owned(),
        key_thumbprint: id(&o["keyThumbprint"])?,
        expires_at: number(&o["expiresAt"])?,
    })
}
pub(super) fn request(v: &Value) -> Result<RequestView, Error> {
    let o = exact(
        v,
        &[
            "requestId",
            "contentHash",
            "decision",
            "reason",
            "grantId",
            "approvalPath",
            "state",
        ],
    )?;
    let reason = optional(&o["reason"], |v| {
        Ok(match text(v)? {
            "preapproved" => RequestReason::Preapproved,
            "approval-required" => RequestReason::ApprovalRequired,
            "session-inactive" => RequestReason::SessionInactive,
            "session-mismatch" => RequestReason::SessionMismatch,
            "request-expired" => RequestReason::RequestExpired,
            "authority-absent" => RequestReason::AuthorityAbsent,
            "authority-out-of-scope" => RequestReason::AuthorityOutOfScope,
            "basis-changed" => RequestReason::BasisChanged,
            "unresolved-target" => RequestReason::UnresolvedTarget,
            "invalid-target" => RequestReason::InvalidTarget,
            "unsupported-or-empty-permissions" => RequestReason::UnsupportedPermissions,
            "request" => RequestReason::Request,
            "session" => RequestReason::Session,
            "authority" => RequestReason::Authority,
            "policies" => RequestReason::Policies,
            "effectiveCapabilities" => RequestReason::EffectiveCapabilities,
            "mandatoryApproval" => RequestReason::MandatoryApproval,
            "input" => RequestReason::Input,
            _ => RequestReason::Unrecognized,
        })
    })?;
    let request_id = id(&o["requestId"])?;
    let approval_path = optional(&o["approvalPath"], |v| Ok(text(v)?.to_owned()))?;
    if approval_path
        .as_ref()
        .is_some_and(|p| *p != format!("/#request={}", request_id.as_str()))
    {
        return Err(Error::InvalidResponse);
    }
    Ok(RequestView {
        request_id,
        content_hash: id(&o["contentHash"])?,
        decision: Decision::parse(&o["decision"])?,
        reason,
        grant_id: optional(&o["grantId"], id)?,
        approval_path,
        state: RequestState::parse(&o["state"])?,
    })
}
pub(super) fn issuance(v: &Value) -> Result<IssuanceView, Error> {
    let o = exact(
        v,
        &[
            "issuanceId",
            "acquisitionId",
            "state",
            "claimedAt",
            "providerResultAt",
            "expiresAt",
            "possiblyValidUntil",
            "withheldReason",
            "revocation",
        ],
    )?;
    let r = exact(&o["revocation"], &["state", "actor", "updatedAt"])?;
    Ok(IssuanceView {
        issuance_id: id(&o["issuanceId"])?,
        acquisition_id: AcquisitionId::parse(text(&o["acquisitionId"])?)
            .map_err(|_| Error::InvalidResponse)?,
        state: IssuanceState::parse(&o["state"])?,
        claimed_at: number(&o["claimedAt"])?,
        provider_result_at: optional(&o["providerResultAt"], number)?,
        expires_at: optional(&o["expiresAt"], number)?,
        possibly_valid_until: optional(&o["possiblyValidUntil"], number)?,
        withheld_reason: optional(&o["withheldReason"], WithheldReason::parse)?,
        revocation: RevocationView {
            state: RevocationState::parse(&r["state"])?,
            actor: optional(&r["actor"], RevocationActor::parse)?,
            updated_at: optional(&r["updatedAt"], number)?,
        },
    })
}
pub(super) fn grant(v: &Value) -> Result<GrantStatus, Error> {
    let o = exact(
        v,
        &[
            "grantId",
            "validUntil",
            "claimCount",
            "maxIssuances",
            "issuances",
        ],
    )?;
    Ok(GrantStatus {
        grant_id: id(&o["grantId"])?,
        valid_until: optional(&o["validUntil"], number)?,
        claim_count: number(&o["claimCount"])?,
        max_issuances: number(&o["maxIssuances"])?,
        issuances: o["issuances"]
            .as_array()
            .ok_or(Error::InvalidResponse)?
            .iter()
            .map(issuance)
            .collect::<Result<_, _>>()?,
    })
}
/// A missing or malformed expiry must not discard a token that needs revocation, so
/// it is taken out first. Everything else is still required to match exactly.
pub(super) fn delivered(mut v: Value, now: u64) -> Result<Acquisition, Error> {
    let expires_at = v
        .as_object_mut()
        .and_then(|o| o.remove("expiresAt"))
        .and_then(|end| number(&end).ok());
    exact(&v, &["issuanceId", "token", "revocation"])?;
    let r = exact(&v["revocation"], &["target"])?;
    if text(&r["target"])? != "github-installation-access-token" {
        return Err(Error::InvalidResponse);
    }
    let issuance_id = id(&v["issuanceId"])?;
    let token = v["token"].take();
    let Value::String(token) = token else {
        return Err(Error::InvalidResponse);
    };
    let credential = Credential::new(token).map_err(|_| Error::InvalidResponse)?;
    Ok(Acquisition::Delivered {
        issuance_id,
        acquired: Acquired::received(credential, expires_at, now),
    })
}
