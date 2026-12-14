-- Pairing is isolated from production routing until all owner decisions are supplied.
ALTER TABLE cli_logins ADD COLUMN public_key TEXT;
ALTER TABLE cli_logins ADD COLUMN label TEXT;
ALTER TABLE cli_logins ADD COLUMN initiator_ip TEXT;
ALTER TABLE cli_logins ADD COLUMN initiator_country TEXT;
ALTER TABLE cli_logins ADD COLUMN created_at INTEGER;
ALTER TABLE cli_logins ADD COLUMN confirmation_hash TEXT;
ALTER TABLE cli_logins ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts BETWEEN 0 AND 5);
ALTER TABLE cli_logins ADD COLUMN locked_at INTEGER;
ALTER TABLE cli_logins ADD COLUMN last_polled_at INTEGER;
ALTER TABLE cli_logins ADD COLUMN human_id TEXT REFERENCES humans(id);
ALTER TABLE cli_logins ADD COLUMN approver_session_id TEXT REFERENCES human_sessions(id);
ALTER TABLE cli_logins ADD COLUMN approved_at INTEGER;
ALTER TABLE cli_logins ADD COLUMN denied_at INTEGER;
ALTER TABLE cli_logins ADD COLUMN human_session_id TEXT;
ALTER TABLE cli_logins ADD COLUMN workload_session_id TEXT;
ALTER TABLE cli_logins ADD COLUMN session_expires_at INTEGER;
ALTER TABLE cli_logins ADD COLUMN workload_expires_at INTEGER;

CREATE TRIGGER cli_login_approved AFTER UPDATE OF approved_at ON cli_logins
WHEN OLD.approved_at IS NULL AND NEW.approved_at IS NOT NULL
BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'cli_login_approved', NEW.approved_at);
END;
CREATE TRIGGER cli_login_denied AFTER UPDATE OF denied_at ON cli_logins
WHEN OLD.denied_at IS NULL AND NEW.denied_at IS NOT NULL
BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'cli_login_denied', NEW.denied_at);
END;
CREATE TRIGGER cli_login_locked AFTER UPDATE OF locked_at ON cli_logins
WHEN OLD.locked_at IS NULL AND NEW.locked_at IS NOT NULL
BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'cli_login_locked', NEW.locked_at);
END;

CREATE TRIGGER cli_login_sessions AFTER UPDATE OF consumed_at ON cli_logins
WHEN OLD.consumed_at IS NULL AND NEW.consumed_at IS NOT NULL
BEGIN
  SELECT CASE WHEN NEW.human_id IS NULL OR NEW.public_key IS NULL OR NEW.approved_at IS NULL
    OR NEW.approver_session_id IS NULL OR NEW.denied_at IS NOT NULL OR NEW.locked_at IS NOT NULL
    OR NEW.expires_at <= NEW.consumed_at OR NEW.session_expires_at IS NULL OR NEW.workload_expires_at IS NULL
    OR NEW.session_expires_at <= NEW.consumed_at OR NEW.workload_expires_at <= NEW.consumed_at
    OR NEW.workload_expires_at > NEW.session_expires_at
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
  OR NEW.label IS NOT OLD.label OR NEW.initiator_ip IS NOT OLD.initiator_ip
  OR NEW.initiator_country IS NOT OLD.initiator_country OR NEW.created_at IS NOT OLD.created_at
  OR NEW.confirmation_hash IS NOT OLD.confirmation_hash
  OR (OLD.approved_at IS NOT NULL AND (NEW.approved_at IS NOT OLD.approved_at
    OR NEW.human_id IS NOT OLD.human_id OR NEW.approver_session_id IS NOT OLD.approver_session_id))
  OR (OLD.denied_at IS NOT NULL AND NEW.denied_at IS NOT OLD.denied_at)
  OR (OLD.locked_at IS NOT NULL AND NEW.locked_at IS NOT OLD.locked_at)
  OR NEW.failed_attempts < OLD.failed_attempts
  OR (OLD.consumed_at IS NOT NULL AND (NEW.consumed_at IS NOT OLD.consumed_at
    OR NEW.human_session_id IS NOT OLD.human_session_id OR NEW.workload_session_id IS NOT OLD.workload_session_id
    OR NEW.session_expires_at IS NOT OLD.session_expires_at OR NEW.workload_expires_at IS NOT OLD.workload_expires_at))
BEGIN SELECT RAISE(ABORT, 'CLI login cannot be rebound or reused'); END;
