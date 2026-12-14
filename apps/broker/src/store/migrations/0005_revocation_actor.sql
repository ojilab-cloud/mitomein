-- Historical attribution only. The caller authenticates and authorizes the Human.
CREATE TABLE revocations (
  target_kind TEXT NOT NULL CHECK (target_kind IN (
    'grant', 'delegation', 'policy', 'policy_approval', 'request_approval', 'human_session', 'workload_session'
  )),
  target_id TEXT NOT NULL,
  human_id TEXT NOT NULL REFERENCES humans(id),
  authority_reference TEXT NOT NULL CHECK (length(authority_reference) > 0),
  human_session_id TEXT NOT NULL REFERENCES human_sessions(id),
  revoked_at INTEGER NOT NULL,
  PRIMARY KEY (target_kind, target_id)
) STRICT;
CREATE TRIGGER revocation_no_update BEFORE UPDATE ON revocations BEGIN
  SELECT RAISE(ABORT, 'revocation is append only');
END;
CREATE TRIGGER revocation_no_delete BEFORE DELETE ON revocations BEGIN
  SELECT RAISE(ABORT, 'revocation is append only');
END;
CREATE TRIGGER revocation_basis BEFORE INSERT ON revocations BEGIN
  SELECT RAISE(ABORT, 'revocation actor session mismatch') WHERE NOT EXISTS (
    SELECT 1 FROM human_sessions WHERE id = NEW.human_session_id AND human_id = NEW.human_id
  );
  SELECT RAISE(ABORT, 'revocation target is not live') WHERE NOT (
    EXISTS (SELECT 1 FROM grants WHERE NEW.target_kind = 'grant' AND id = NEW.target_id AND revoked_at IS NULL)
    OR EXISTS (SELECT 1 FROM delegation_permissions WHERE NEW.target_kind = 'delegation' AND id = NEW.target_id AND revoked_at IS NULL)
    OR EXISTS (SELECT 1 FROM policy_versions WHERE NEW.target_kind = 'policy' AND id = NEW.target_id AND revoked_at IS NULL)
    OR EXISTS (SELECT 1 FROM policy_approvals WHERE NEW.target_kind = 'policy_approval' AND id = NEW.target_id AND revoked_at IS NULL)
    OR EXISTS (SELECT 1 FROM request_approvals WHERE NEW.target_kind = 'request_approval' AND request_id = NEW.target_id AND revoked_at IS NULL)
    OR EXISTS (SELECT 1 FROM human_sessions WHERE NEW.target_kind = 'human_session' AND id = NEW.target_id AND revoked_at IS NULL)
    OR EXISTS (SELECT 1 FROM workload_sessions WHERE NEW.target_kind = 'workload_session' AND id = NEW.target_id AND revoked_at IS NULL)
  );
END;
-- The existing revoked_at audit triggers run inside this same INSERT statement.
CREATE TRIGGER revocation_apply AFTER INSERT ON revocations BEGIN
  UPDATE grants SET revoked_at = NEW.revoked_at WHERE NEW.target_kind = 'grant' AND id = NEW.target_id;
  UPDATE delegation_permissions SET revoked_at = NEW.revoked_at WHERE NEW.target_kind = 'delegation' AND id = NEW.target_id;
  UPDATE policy_versions SET revoked_at = NEW.revoked_at WHERE NEW.target_kind = 'policy' AND id = NEW.target_id;
  UPDATE policy_approvals SET revoked_at = NEW.revoked_at WHERE NEW.target_kind = 'policy_approval' AND id = NEW.target_id;
  UPDATE request_approvals SET revoked_at = NEW.revoked_at WHERE NEW.target_kind = 'request_approval' AND request_id = NEW.target_id;
  UPDATE human_sessions SET revoked_at = NEW.revoked_at WHERE NEW.target_kind = 'human_session' AND id = NEW.target_id;
  UPDATE workload_sessions SET revoked_at = NEW.revoked_at WHERE NEW.target_kind = 'workload_session' AND id = NEW.target_id;
END;
