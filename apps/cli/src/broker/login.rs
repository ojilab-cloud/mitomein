//! Experimental pairing client only: no command, persistence, or production transport.
use super::*;
use std::time::Instant;
use transport::Sleep;

pub struct LoginStarted {
    pub login_id: Id,
    pub verification_url: String,
    /// Display only. Never send this code back from the CLI.
    pub confirmation_code: String,
    pub expires_at: u64,
    pub poll_interval_seconds: u64,
}
impl std::fmt::Debug for LoginStarted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginStarted")
            .field("login_id", &self.login_id)
            .field("verification_url", &self.verification_url)
            .field("expires_at", &self.expires_at)
            .field("poll_interval_seconds", &self.poll_interval_seconds)
            .finish_non_exhaustive()
    }
}
#[derive(Debug)]
pub enum LoginSession {
    Created {
        human_session_id: Id,
        workload_session_id: Id,
        expires_at: u64,
    },
    /// The creation reply was lost; session metadata and expiry were recovered.
    Recovered(SessionView),
}
#[derive(Debug)]
pub enum LoginPoll {
    Pending { retry_after_seconds: u64 },
    Session(LoginSession),
}

/// Owns the new login key and destroys it on failed start or polling.
/// A caller may restart a conflicting begin with a new key at most once.
pub struct LoginClient<T, C, E> {
    key: Option<SessionKey>,
    transport: T,
    clock: C,
    entropy: E,
    config: BrokerConfig,
    pending: Option<(Id, u64, u64)>,
    finished: bool,
}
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
    fn fill(&mut self, out: &mut [u8]) -> Result<(), transport::EntropyError> {
        self.0.fill(out)
    }
}
type BorrowClient<'a, T, C, E> =
    BrokerClient<'a, BorrowTransport<'a, T>, BorrowClock<'a, C>, BorrowEntropy<'a, E>>;
impl<T: Transport, C: Clock, E: Entropy> LoginClient<T, C, E> {
    pub fn new(
        key: SessionKey,
        transport: T,
        clock: C,
        entropy: E,
        config: BrokerConfig,
    ) -> Result<Self, Error> {
        if config.signature_lifetime_seconds == 0
            || config.signature_lifetime_seconds > SAFE_INTEGER
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            key: Some(key),
            transport,
            clock,
            entropy,
            config,
            pending: None,
            finished: false,
        })
    }
    fn client(&mut self) -> Result<BorrowClient<'_, T, C, E>, Error> {
        Ok(BrokerClient {
            key: self.key.as_ref().ok_or(Error::SessionRejected)?,
            transport: BorrowTransport(&mut self.transport),
            clock: BorrowClock(&self.clock),
            entropy: BorrowEntropy(&mut self.entropy),
            config: BrokerConfig {
                origin: self.config.origin.clone(),
                signature_lifetime_seconds: self.config.signature_lifetime_seconds,
            },
        })
    }
    pub fn begin_login(&mut self, label: &str) -> Result<LoginStarted, Error> {
        if self.key.is_none() {
            return Err(Error::SessionRejected);
        }
        if self.finished
            || self.pending.is_some()
            || label.is_empty()
            || label.len() > 64
            || !label.bytes().all(|b| (0x20..=0x7e).contains(&b))
        {
            return Err(Error::Invalid);
        }
        let result = self.begin(label);
        match &result {
            Ok(started) => {
                self.pending = Some((
                    started.login_id.clone(),
                    started.expires_at,
                    started.poll_interval_seconds,
                ))
            }
            Err(_) => {
                self.key.take();
            }
        }
        result
    }
    fn begin(&mut self, label: &str) -> Result<LoginStarted, Error> {
        let public: Value = serde_json::from_str(
            &self
                .key
                .as_ref()
                .ok_or(Error::SessionRejected)?
                .public_jwk(),
        )
        .map_err(|_| Error::Signing)?;
        let body = json!({"publicKey":public,"label":label})
            .to_string()
            .into_bytes();
        let response = self
            .client()?
            .send(Method::Post, "/v1/cli-logins", Some(body))?;
        let started = wire::login_started(&wire::success(&response, 201)?, &self.config.origin)?;
        if started.expires_at <= self.clock.now() {
            return Err(Error::InvalidResponse);
        }
        Ok(started)
    }
    /// A mandatory local wait bound also counts requested sleeps, so a no-op
    /// injected sleeper or a backwards clock cannot produce an unbounded loop.
    pub fn wait_for_session(
        &mut self,
        wait_seconds: u64,
        sleep: &mut impl Sleep,
    ) -> Result<LoginSession, Error> {
        let result = self.wait(wait_seconds, sleep);
        self.pending.take();
        self.finished = true;
        if result.is_err() {
            self.key.take();
        }
        result
    }
    fn wait(&mut self, wait_seconds: u64, sleep: &mut impl Sleep) -> Result<LoginSession, Error> {
        let (id, expires, interval) = self.pending.clone().ok_or(Error::Invalid)?;
        let initial = self.clock.now();
        let limit = wait_seconds.min(expires.saturating_sub(initial));
        let start = Instant::now();
        let mut slept = 0u64;
        let mut lost_poll = false;
        let elapsed = |slept: u64, now: u64| {
            slept
                .max(now.saturating_sub(initial))
                .max(start.elapsed().as_secs())
        };
        loop {
            if elapsed(slept, self.clock.now()) >= limit || self.clock.now() >= expires {
                return Err(Error::WaitLimit);
            }
            let poll = match self.poll(&id, &mut lost_poll) {
                Ok(poll) => poll,
                Err(Error::NotSent | Error::Lost | Error::Unavailable) => LoginPoll::Pending {
                    retry_after_seconds: interval,
                },
                Err(error) => return Err(error),
            };
            if elapsed(slept, self.clock.now()) >= limit || self.clock.now() >= expires {
                return Err(Error::WaitLimit);
            }
            match poll {
                LoginPoll::Session(session) => return Ok(session),
                LoginPoll::Pending {
                    retry_after_seconds,
                } => {
                    let remaining = limit.saturating_sub(elapsed(slept, self.clock.now()));
                    let delay = interval.max(retry_after_seconds).min(remaining);
                    sleep.sleep(delay);
                    slept += delay;
                }
            }
        }
    }
    fn poll(&mut self, id: &Id, lost_poll: &mut bool) -> Result<LoginPoll, Error> {
        let mut client = self.client()?;
        // Do not let generic transport retries bypass the pairing poll interval.
        let response = client.send_with_attempts(
            Method::Post,
            &format!("/v1/cli-logins/{}/session", id.as_str()),
            Some(b"{}".to_vec()),
            1,
        );
        let poll = response.and_then(|response| wire::login_poll(&response));
        if matches!(poll, Err(Error::Lost)) {
            *lost_poll = true;
        }
        match poll {
            Err(Error::Lost) | Err(Error::Conflict) if *lost_poll => {
                // Reconcile once, without generic retries consuming the next poll.
                let response = client.send_with_attempts(Method::Get, "/v1/session", None, 1)?;
                let value = match wire::success(&response, 200) {
                    Ok(value) => value,
                    // Only the next poll can authoritatively reject this login.
                    Err(Error::SessionRejected) => {
                        return Ok(LoginPoll::Pending {
                            retry_after_seconds: 0,
                        });
                    }
                    Err(error) => return Err(error),
                };
                let session = wire::session(&value)?;
                if session.key_thumbprint.as_str() != client.key.key_id() {
                    return Err(Error::SessionMismatch);
                }
                Ok(LoginPoll::Session(LoginSession::Recovered(session)))
            }
            result => result,
        }
    }
    /// Transfers the surviving key to the caller; None means it was discarded.
    pub fn into_key(self) -> Option<SessionKey> {
        self.key
    }
}
