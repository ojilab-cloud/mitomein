-- Experimental H3 prototype. No production route registers these operations.
ALTER TABLE cli_logins ADD COLUMN public_key TEXT;
ALTER TABLE cli_logins ADD COLUMN redirect_uri TEXT;
ALTER TABLE cli_logins ADD COLUMN cli_challenge TEXT;
ALTER TABLE cli_logins ADD COLUMN state_hash TEXT;
ALTER TABLE cli_logins ADD COLUMN nonce_hash TEXT;
ALTER TABLE cli_logins ADD COLUMN verifier_hash TEXT;
ALTER TABLE cli_logins ADD COLUMN browser_binding_hash TEXT;
ALTER TABLE cli_logins ADD COLUMN callback_consumed_at INTEGER;
ALTER TABLE cli_logins ADD COLUMN code_hash TEXT;
ALTER TABLE cli_logins ADD COLUMN code_expires_at INTEGER;
ALTER TABLE cli_logins ADD COLUMN human_id TEXT REFERENCES humans(id);
ALTER TABLE cli_logins ADD COLUMN human_session_id TEXT;
ALTER TABLE cli_logins ADD COLUMN workload_session_id TEXT;
ALTER TABLE cli_logins ADD COLUMN session_expires_at INTEGER;
ALTER TABLE cli_logins ADD COLUMN workload_expires_at INTEGER;
CREATE UNIQUE INDEX cli_login_state ON cli_logins(state_hash) WHERE state_hash IS NOT NULL;
CREATE UNIQUE INDEX cli_login_code ON cli_logins(code_hash) WHERE code_hash IS NOT NULL;

-- A single conditional UPDATE both consumes the code and creates both sessions.
-- Any failed insert rolls back the consumption and the other insert.
CREATE TRIGGER cli_login_sessions AFTER UPDATE OF consumed_at ON cli_logins
WHEN OLD.consumed_at IS NULL AND NEW.consumed_at IS NOT NULL
BEGIN
  SELECT CASE WHEN NEW.human_id IS NULL OR NEW.public_key IS NULL OR NEW.code_hash IS NULL
    OR NEW.callback_consumed_at IS NULL OR NEW.code_expires_at <= NEW.consumed_at
    OR NEW.expires_at <= NEW.consumed_at OR NEW.session_expires_at <= NEW.consumed_at
    OR NEW.workload_expires_at <= NEW.consumed_at OR NEW.workload_expires_at > NEW.session_expires_at
    OR NEW.human_session_id IS NULL OR NEW.workload_session_id IS NULL
    THEN RAISE(ABORT, 'incomplete CLI login') END;
  INSERT INTO human_sessions (id, human_id, kind, expires_at)
    VALUES (NEW.human_session_id, NEW.human_id, 'cli', NEW.session_expires_at);
  INSERT INTO workload_sessions (id, human_session_id, public_key, key_thumbprint, signature_algorithm, expires_at)
    VALUES (NEW.workload_session_id, NEW.human_session_id, NEW.public_key, NEW.key_thumbprint, 'ml-dsa-65', NEW.workload_expires_at);
  INSERT INTO audit_events (entity_id, event, occurred_at)
    VALUES (NEW.workload_session_id, 'cli_session_started', NEW.consumed_at);
END;

CREATE TRIGGER cli_login_binding_immutable BEFORE UPDATE ON cli_logins
WHEN NEW.id IS NOT OLD.id OR NEW.key_thumbprint IS NOT OLD.key_thumbprint
  OR NEW.expires_at IS NOT OLD.expires_at OR NEW.public_key IS NOT OLD.public_key
  OR NEW.redirect_uri IS NOT OLD.redirect_uri OR NEW.cli_challenge IS NOT OLD.cli_challenge
  OR (OLD.state_hash IS NOT NULL AND (NEW.state_hash IS NOT OLD.state_hash
    OR NEW.nonce_hash IS NOT OLD.nonce_hash OR NEW.verifier_hash IS NOT OLD.verifier_hash
    OR NEW.browser_binding_hash IS NOT OLD.browser_binding_hash))
  OR (OLD.callback_consumed_at IS NOT NULL AND NEW.callback_consumed_at IS NOT OLD.callback_consumed_at)
  OR (OLD.code_hash IS NOT NULL AND (NEW.code_hash IS NOT OLD.code_hash
    OR NEW.code_expires_at IS NOT OLD.code_expires_at OR NEW.human_id IS NOT OLD.human_id))
  OR (OLD.consumed_at IS NOT NULL AND (NEW.consumed_at IS NOT OLD.consumed_at
    OR NEW.human_session_id IS NOT OLD.human_session_id OR NEW.workload_session_id IS NOT OLD.workload_session_id
    OR NEW.session_expires_at IS NOT OLD.session_expires_at OR NEW.workload_expires_at IS NOT OLD.workload_expires_at))
BEGIN SELECT RAISE(ABORT, 'CLI login cannot be rebound or reused'); END;
