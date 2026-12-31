-- One registration in progress, from the Console's start to the Human's confirmation.
-- The Human follows from the immutable session. Rows are deleted by registration, by a
-- failed callback, or by maintenance after expiry; nothing here outlives the attempt.
CREATE TABLE webauthn_registration_attempts (
  id TEXT PRIMARY KEY CHECK (length(id) = 43),
  human_session_id TEXT NOT NULL REFERENCES human_sessions(id),
  browser_binding_hash TEXT NOT NULL CHECK (length(browser_binding_hash) = 64),
  -- Challenges are not credentials: they only have to be fresh and match what was signed.
  creation_challenge TEXT NOT NULL CHECK (length(creation_challenge) = 43),
  started_at INTEGER NOT NULL CHECK (started_at >= 0),
  expires_at INTEGER NOT NULL CHECK (expires_at > started_at AND expires_at <= started_at + 600),
  -- Fixed together before the browser leaves for the OP.
  credential_id TEXT CHECK (length(credential_id) BETWEEN 2 AND 1364),
  public_key TEXT CHECK (length(public_key) = 87),
  state_hash TEXT UNIQUE CHECK (length(state_hash) = 64),
  -- Erased as soon as the authorization succeeds.
  nonce TEXT,
  code_verifier TEXT,
  state_consumed_at INTEGER CHECK (state_consumed_at >= started_at AND state_consumed_at < expires_at),
  authorized_at INTEGER CHECK (authorized_at >= state_consumed_at AND authorized_at < expires_at),
  assertion_challenge TEXT CHECK (length(assertion_challenge) = 43),
  CHECK ((credential_id IS NULL) = (public_key IS NULL) AND (credential_id IS NULL) = (state_hash IS NULL)),
  CHECK ((nonce IS NOT NULL) = (state_hash IS NOT NULL AND authorized_at IS NULL)),
  CHECK ((nonce IS NULL) = (code_verifier IS NULL)),
  CHECK (state_consumed_at IS NULL OR state_hash IS NOT NULL),
  CHECK (authorized_at IS NULL OR state_consumed_at IS NOT NULL),
  CHECK (assertion_challenge IS NULL OR authorized_at IS NOT NULL)
) STRICT, WITHOUT ROWID;
CREATE INDEX webauthn_registration_attempt_expiry ON webauthn_registration_attempts(expires_at, id);
CREATE TRIGGER webauthn_registration_attempt_insert BEFORE INSERT ON webauthn_registration_attempts BEGIN
  SELECT RAISE(ABORT, 'webauthn: existing attempt') WHERE EXISTS (
    SELECT 1 FROM webauthn_registration_attempts WHERE id = NEW.id);
  SELECT RAISE(ABORT, 'webauthn: attempt must start empty') WHERE NEW.state_hash IS NOT NULL;
END;
-- What the Human authorizes and confirms cannot be exchanged once it is fixed.
CREATE TRIGGER webauthn_registration_attempt_update BEFORE UPDATE ON webauthn_registration_attempts BEGIN
  SELECT RAISE(ABORT, 'webauthn: attempt cannot be rebound or reused') WHERE
    NEW.id IS NOT OLD.id OR NEW.human_session_id IS NOT OLD.human_session_id
    OR NEW.browser_binding_hash IS NOT OLD.browser_binding_hash OR NEW.creation_challenge IS NOT OLD.creation_challenge
    OR NEW.started_at IS NOT OLD.started_at OR NEW.expires_at IS NOT OLD.expires_at
    OR (OLD.state_hash IS NOT NULL AND (NEW.credential_id IS NOT OLD.credential_id
      OR NEW.public_key IS NOT OLD.public_key OR NEW.state_hash IS NOT OLD.state_hash))
    OR (OLD.nonce IS NOT NULL AND NEW.nonce IS NOT NULL
      AND (NEW.nonce IS NOT OLD.nonce OR NEW.code_verifier IS NOT OLD.code_verifier))
    OR (OLD.state_consumed_at IS NOT NULL AND NEW.state_consumed_at IS NOT OLD.state_consumed_at)
    OR (OLD.authorized_at IS NOT NULL AND NEW.authorized_at IS NOT OLD.authorized_at);
END;

-- A registration identifies a key. It is neither user verification nor permission.
-- Removal erases the credential ID and key; the hashes remain, with who acted and when,
-- so that neither can be registered again. SQL cannot check that a hash matches.
CREATE TABLE webauthn_registrations (
  id TEXT PRIMARY KEY,
  human_id TEXT NOT NULL REFERENCES humans(id),
  credential_hash TEXT NOT NULL UNIQUE CHECK (length(credential_hash) = 64),
  public_key_hash TEXT NOT NULL UNIQUE CHECK (length(public_key_hash) = 64),
  credential_id TEXT CHECK (length(credential_id) BETWEEN 2 AND 1364),
  public_key TEXT CHECK (length(public_key) = 87),
  created_at INTEGER NOT NULL CHECK (created_at >= 0),
  created_session_id TEXT NOT NULL REFERENCES human_sessions(id),
  revoked_at INTEGER CHECK (revoked_at >= created_at),
  revoked_session_id TEXT REFERENCES human_sessions(id),
  CHECK ((revoked_at IS NULL) = (revoked_session_id IS NULL)),
  CHECK ((revoked_at IS NULL) = (credential_id IS NOT NULL)),
  CHECK ((revoked_at IS NULL) = (public_key IS NOT NULL))
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX webauthn_current_registration ON webauthn_registrations(human_id) WHERE revoked_at IS NULL;
-- A statement that decides something from a registration joins this view itself;
-- an earlier read does not order that decision against removal.
CREATE VIEW webauthn_current_registrations AS
SELECT id, human_id, credential_id, public_key FROM webauthn_registrations
WHERE revoked_at IS NULL AND (SELECT count(*) FROM humans) = 1;
-- REPLACE can delete conflicting rows without firing DELETE triggers.
CREATE TRIGGER webauthn_registration_insert BEFORE INSERT ON webauthn_registrations BEGIN
  SELECT RAISE(ABORT, 'webauthn: existing registration') WHERE EXISTS (
    SELECT 1 FROM webauthn_registrations WHERE id = NEW.id OR credential_hash = NEW.credential_hash
      OR public_key_hash = NEW.public_key_hash OR (human_id = NEW.human_id AND revoked_at IS NULL));
  SELECT RAISE(ABORT, 'webauthn: registration must start current') WHERE NEW.revoked_at IS NOT NULL;
END;
CREATE TRIGGER webauthn_registration_apply AFTER INSERT ON webauthn_registrations BEGIN
  -- Only one registration may be current, so every other attempt is void as well.
  DELETE FROM webauthn_registration_attempts WHERE human_session_id IN (
    SELECT id FROM human_sessions WHERE human_id = NEW.human_id);
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'webauthn_registered', NEW.created_at);
END;
CREATE TRIGGER webauthn_registration_update BEFORE UPDATE ON webauthn_registrations BEGIN
  SELECT RAISE(ABORT, 'webauthn: only one removal is permitted') WHERE
    NEW.id IS NOT OLD.id OR NEW.human_id IS NOT OLD.human_id OR NEW.credential_hash IS NOT OLD.credential_hash
    OR NEW.public_key_hash IS NOT OLD.public_key_hash
    OR NEW.credential_id IS NOT NULL OR NEW.public_key IS NOT NULL OR NEW.created_at IS NOT OLD.created_at
    OR NEW.created_session_id IS NOT OLD.created_session_id
    OR OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL;
END;
CREATE TRIGGER webauthn_registration_removed AFTER UPDATE ON webauthn_registrations BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'webauthn_removed', NEW.revoked_at);
END;
CREATE TRIGGER webauthn_registration_delete BEFORE DELETE ON webauthn_registrations BEGIN
  SELECT RAISE(ABORT, 'webauthn: registration records cannot be deleted');
END;
