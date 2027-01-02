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
