//! Experimental wire client only: no command, persistence, or production transport.
use super::*;

#[derive(Debug)]
pub struct LoginStarted {
    pub login_id: Id,
    pub authorization_url: String,
    pub expires_at: u64,
}
#[derive(Debug)]
pub enum LoginSession {
    Created {
        human_session_id: Id,
        workload_session_id: Id,
        expires_at: u64,
    },
    /// The creation reply was lost. The session endpoint has no expiry field.
    Recovered(SessionView),
}

/// Owns the new login key so a conflict or unsuccessful redemption can destroy it.
/// No Debug implementation: login codes and PKCE verifiers are never diagnostics.
/// A caller may restart a conflicting begin with a new key at most once.
pub struct LoginClient<T, C, E> {
    key: Option<SessionKey>,
    transport: T,
    clock: C,
    entropy: E,
    config: BrokerConfig,
    login_id: Option<Id>,
    finished: bool,
}
struct BorrowTransport<'a, T> {
    inner: &'a mut T,
    lost: bool,
}
impl<T: Transport> Transport for BorrowTransport<'_, T> {
    fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        let result = self.inner.send(request);
        self.lost |= matches!(result, Err(TransportError::Lost));
        result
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
            login_id: None,
            finished: false,
        })
    }
    fn client(&mut self) -> Result<BorrowClient<'_, T, C, E>, Error> {
        Ok(BrokerClient {
            key: self.key.as_ref().ok_or(Error::SessionRejected)?,
            transport: BorrowTransport {
                inner: &mut self.transport,
                lost: false,
            },
            clock: BorrowClock(&self.clock),
            entropy: BorrowEntropy(&mut self.entropy),
            config: BrokerConfig {
                origin: self.config.origin.clone(),
                signature_lifetime_seconds: self.config.signature_lifetime_seconds,
            },
        })
    }
    pub fn begin_login(
        &mut self,
        redirect_uri: &str,
        code_challenge: &str,
    ) -> Result<LoginStarted, Error> {
        if self.finished
            || self.login_id.is_some()
            || !valid_redirect(redirect_uri)
            || Id::parse(code_challenge).is_err()
        {
            return Err(Error::Invalid);
        }
        let public: Value = serde_json::from_str(
            &self
                .key
                .as_ref()
                .ok_or(Error::SessionRejected)?
                .public_jwk(),
        )
        .map_err(|_| Error::Signing)?;
        let body =
            json!({"publicKey":public,"redirectUri":redirect_uri,"codeChallenge":code_challenge})
                .to_string()
                .into_bytes();
        let response = self
            .client()?
            .send(Method::Post, "/v1/cli-logins", Some(body))?;
        if response.status == 409 {
            self.key.take();
            return Err(Error::Conflict);
        }
        let started = wire::login_started(&wire::success(&response, 201)?, &self.config.origin)?;
        self.login_id = Some(started.login_id.clone());
        Ok(started)
    }
    pub fn redeem_login(
        &mut self,
        login_id: &Id,
        code: &str,
        verifier: &str,
    ) -> Result<LoginSession, Error> {
        if self.login_id.as_ref() != Some(login_id)
            || Id::parse(code).is_err()
            || !(43..=128).contains(&verifier.len())
            || !verifier
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        {
            return Err(Error::Invalid);
        }
        let result = self.redeem(login_id, code, verifier);
        self.finished = true;
        self.login_id.take();
        if result.is_err() {
            self.key.take();
        }
        result
    }
    fn redeem(&mut self, login_id: &Id, code: &str, verifier: &str) -> Result<LoginSession, Error> {
        let body = json!({"loginId":login_id.as_str(),"code":code,"verifier":verifier})
            .to_string()
            .into_bytes();
        let mut client = self.client()?;
        let response = client.send(Method::Post, "/v1/sessions", Some(body));
        let result = response.and_then(|r| wire::login_session(&wire::success(&r, 201)?));
        // A lost first exchange can be followed by 401, NotSent, or another failure.
        // Only a matching, authenticated session read resolves this ambiguity.
        if result.is_err() && client.transport.lost {
            client.session().map(LoginSession::Recovered)
        } else {
            result
        }
    }
    /// Transfers the surviving key to the caller; None means it was discarded.
    pub fn into_key(self) -> Option<SessionKey> {
        self.key
    }
}
fn valid_redirect(value: &str) -> bool {
    let Some(authority) = value
        .strip_prefix("http://")
        .and_then(|s| s.strip_suffix("/callback"))
    else {
        return false;
    };
    let port = authority
        .strip_prefix("127.0.0.1:")
        .or_else(|| authority.strip_prefix("[::1]:"));
    port.is_some_and(|p| {
        !p.is_empty()
            && !p.starts_with('0')
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u16>().is_ok_and(|p| p != 0)
    })
}
