-- The OAuth state parameter and browser/session credentials are stored only as SHA-256 hashes.
-- The nonce and PKCE verifier are short-lived protocol state, not OP tokens.
CREATE TABLE oidc_logins (
  state_hash TEXT PRIMARY KEY,
  nonce TEXT NOT NULL,
  code_verifier TEXT NOT NULL,
  browser_binding_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER
) STRICT;

ALTER TABLE human_sessions ADD COLUMN token_hash TEXT
  CHECK (token_hash IS NULL OR (kind = 'console' AND length(token_hash) = 64));
CREATE UNIQUE INDEX human_sessions_token_hash ON human_sessions(token_hash)
  WHERE token_hash IS NOT NULL;

CREATE TRIGGER console_session_token_immutable BEFORE UPDATE OF token_hash ON human_sessions
WHEN NEW.token_hash IS NOT OLD.token_hash
BEGIN SELECT RAISE(ABORT, 'session credential cannot be rebound'); END;

CREATE TRIGGER oidc_login_immutable BEFORE UPDATE ON oidc_logins
WHEN NEW.state_hash IS NOT OLD.state_hash OR NEW.nonce IS NOT OLD.nonce
  OR NEW.code_verifier IS NOT OLD.code_verifier OR NEW.browser_binding_hash IS NOT OLD.browser_binding_hash
  OR NEW.expires_at IS NOT OLD.expires_at
  OR (OLD.consumed_at IS NOT NULL AND NEW.consumed_at IS NOT OLD.consumed_at)
BEGIN SELECT RAISE(ABORT, 'login cannot be rebound or reused'); END;
