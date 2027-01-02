-- Basis for issuing Delegation Assertions. Additive only: nothing here reads or converts the
-- MVP policies, permission sets, requests or grants, and the MVP never reads these tables.

-- Registrations as their own adapters currently record them; no copy is kept. One branch per
-- authentication method, and only the existing CLI registrations so far.
CREATE VIEW current_registrations AS
SELECT 'cli' AS method, w.id AS binding_id, w.id AS principal, h.human_id AS delegator, w.key_thumbprint,
  min(w.expires_at, h.expires_at) AS valid_until, w.revoked_at IS NULL AND h.revoked_at IS NULL AS active
FROM workload_sessions w JOIN human_sessions h ON h.id = w.human_session_id AND h.kind = 'cli';

-- Policies confirmed by the delegator in Console. Withdrawal is a separate fact.
CREATE TABLE assertion_policies (
  id TEXT PRIMARY KEY,
  human_id TEXT NOT NULL REFERENCES humans(id),
  human_session_id TEXT NOT NULL REFERENCES human_sessions(id),
  condition TEXT NOT NULL CHECK (json_valid(condition) AND json_extract(condition, '$.kind') IN ('cli', 'cli-session')),
  audiences TEXT NOT NULL CHECK (json_valid(audiences) AND json_type(audiences) = 'array' AND json_array_length(audiences) > 0),
  permissions TEXT NOT NULL CHECK (json_valid(permissions) AND json_type(permissions) = 'array' AND json_array_length(permissions) > 0),
  conditions TEXT NOT NULL CHECK (json_valid(conditions) AND json_type(conditions) = 'array'),
  rule TEXT NOT NULL CHECK (rule IN ('Permit', 'ApprovalRequest')),
  created_at INTEGER NOT NULL CHECK (created_at >= 0),
  expires_at INTEGER CHECK (expires_at > created_at)
) STRICT, WITHOUT ROWID;
CREATE TABLE assertion_policy_withdrawals (
  policy_id TEXT PRIMARY KEY REFERENCES assertion_policies(id),
  human_session_id TEXT NOT NULL REFERENCES human_sessions(id),
  withdrawn_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- REPLACE deletes conflicting rows without firing DELETE triggers, so inserts refuse them first.
CREATE TRIGGER assertion_policy_insert BEFORE INSERT ON assertion_policies BEGIN
  SELECT RAISE(ABORT, 'assertion basis: existing policy') WHERE EXISTS (SELECT 1 FROM assertion_policies WHERE id = NEW.id);
  SELECT RAISE(ABORT, 'assertion basis: forbidden actor') WHERE NOT EXISTS (
    SELECT 1 FROM human_sessions WHERE id = NEW.human_session_id AND human_id = NEW.human_id
      AND kind = 'console' AND revoked_at IS NULL AND expires_at > NEW.created_at);
  SELECT RAISE(ABORT, 'assertion basis: inactive registration')
    WHERE json_extract(NEW.condition, '$.kind') = 'cli-session' AND NOT EXISTS (
      SELECT 1 FROM current_registrations WHERE method = 'cli' AND binding_id = json_extract(NEW.condition, '$.sessionId')
        AND delegator = NEW.human_id AND active AND valid_until > NEW.created_at);
END;
CREATE TRIGGER assertion_policy_audit AFTER INSERT ON assertion_policies BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'assertion_policy_confirmed', NEW.created_at);
END;
CREATE TRIGGER assertion_policy_no_update BEFORE UPDATE ON assertion_policies BEGIN
  SELECT RAISE(ABORT, 'assertion basis: immutable');
END;
CREATE TRIGGER assertion_policy_no_delete BEFORE DELETE ON assertion_policies BEGIN
  SELECT RAISE(ABORT, 'assertion basis: immutable');
END;
CREATE TRIGGER assertion_policy_withdrawal_insert BEFORE INSERT ON assertion_policy_withdrawals BEGIN
  SELECT RAISE(ABORT, 'assertion basis: already withdrawn') WHERE EXISTS (
    SELECT 1 FROM assertion_policy_withdrawals WHERE policy_id = NEW.policy_id);
  SELECT RAISE(ABORT, 'assertion basis: forbidden actor') WHERE NOT EXISTS (
    SELECT 1 FROM assertion_policies p JOIN human_sessions h ON h.human_id = p.human_id
    WHERE p.id = NEW.policy_id AND h.id = NEW.human_session_id
      AND h.kind = 'console' AND h.revoked_at IS NULL AND h.expires_at > NEW.withdrawn_at);
END;
CREATE TRIGGER assertion_policy_withdrawal_audit AFTER INSERT ON assertion_policy_withdrawals BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.policy_id, 'assertion_policy_withdrawn', NEW.withdrawn_at);
END;
CREATE TRIGGER assertion_policy_withdrawal_no_update BEFORE UPDATE ON assertion_policy_withdrawals BEGIN
  SELECT RAISE(ABORT, 'assertion basis: immutable');
END;
CREATE TRIGGER assertion_policy_withdrawal_no_delete BEFORE DELETE ON assertion_policy_withdrawals BEGIN
  SELECT RAISE(ABORT, 'assertion basis: immutable');
END;

-- One row per application identifier of a delegatee, binding it to the key and content first
-- received. expires_at is what was submitted; this schema sets no length for it. policies holds
-- the one policy adopted for each entry of requests, in the same order, or null where none
-- applied. It is fixed with the row, so a basis is never replaced. intent is self-reported.
CREATE TABLE assertion_applications (
  id TEXT PRIMARY KEY,
  method TEXT NOT NULL,
  principal TEXT NOT NULL,
  application_key TEXT NOT NULL CHECK (application_key != ''),
  human_id TEXT NOT NULL REFERENCES humans(id),
  binding_id TEXT NOT NULL,
  key_thumbprint TEXT NOT NULL,
  audience TEXT NOT NULL CHECK (audience != ''),
  requests TEXT NOT NULL CHECK (json_valid(requests) AND json_type(requests) = 'array' AND json_array_length(requests) > 0),
  policies TEXT NOT NULL CHECK (json_valid(policies) AND json_type(policies) = 'array' AND json_array_length(policies) = json_array_length(requests)),
  intent TEXT,
  received_at INTEGER NOT NULL CHECK (received_at >= 0),
  expires_at INTEGER NOT NULL CHECK (expires_at > received_at),
  UNIQUE (method, principal, application_key)
) STRICT, WITHOUT ROWID;
-- IGNORE inserts nothing: the earlier row stays, and the store reads back what is recorded.
CREATE TRIGGER assertion_application_insert BEFORE INSERT ON assertion_applications
WHEN EXISTS (SELECT 1 FROM assertion_applications WHERE id = NEW.id
    OR (method = NEW.method AND principal = NEW.principal AND application_key = NEW.application_key))
  OR NOT EXISTS (SELECT 1 FROM current_registrations
    WHERE method = NEW.method AND binding_id = NEW.binding_id AND principal = NEW.principal AND delegator = NEW.human_id
      AND key_thumbprint = NEW.key_thumbprint AND active AND valid_until > NEW.received_at)
  -- The store matched the immutable content; only what can change since is checked again.
  OR EXISTS (SELECT 1 FROM json_each(NEW.policies) a WHERE a.type != 'null' AND NOT EXISTS (
    SELECT 1 FROM assertion_policies p WHERE p.id = a.value AND p.human_id = NEW.human_id
      AND p.created_at <= NEW.received_at AND (p.expires_at IS NULL OR p.expires_at > NEW.received_at)
      AND NOT EXISTS (SELECT 1 FROM assertion_policy_withdrawals w WHERE w.policy_id = p.id))) BEGIN
  SELECT RAISE(IGNORE);
END;
CREATE TRIGGER assertion_application_audit AFTER INSERT ON assertion_applications BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'assertion_application_received', NEW.received_at);
END;
CREATE TRIGGER assertion_application_no_update BEFORE UPDATE ON assertion_applications BEGIN
  SELECT RAISE(ABORT, 'assertion basis: immutable');
END;
CREATE TRIGGER assertion_application_no_delete BEFORE DELETE ON assertion_applications BEGIN
  SELECT RAISE(ABORT, 'assertion basis: immutable');
END;

-- The delegator's one decision on one application. The application row is immutable and names
-- the adopted policies, so its id alone fixes what was reviewed. An application resting only on
-- Permits awaits no decision.
CREATE TABLE assertion_decisions (
  application_id TEXT PRIMARY KEY REFERENCES assertion_applications(id),
  outcome TEXT NOT NULL CHECK (outcome IN ('approved', 'rejected')),
  human_session_id TEXT NOT NULL REFERENCES human_sessions(id),
  decided_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE assertion_approval_withdrawals (
  application_id TEXT PRIMARY KEY REFERENCES assertion_decisions(application_id),
  human_session_id TEXT NOT NULL REFERENCES human_sessions(id),
  withdrawn_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TRIGGER assertion_decision_insert BEFORE INSERT ON assertion_decisions BEGIN
  SELECT RAISE(ABORT, 'assertion basis: forbidden actor') WHERE NOT EXISTS (
    SELECT 1 FROM assertion_applications a JOIN human_sessions h ON h.human_id = a.human_id
    WHERE a.id = NEW.application_id AND h.id = NEW.human_session_id
      AND h.kind = 'console' AND h.revoked_at IS NULL AND h.expires_at > NEW.decided_at);
  SELECT RAISE(ABORT, 'assertion basis: already decided') WHERE EXISTS (
    SELECT 1 FROM assertion_decisions WHERE application_id = NEW.application_id);
  SELECT RAISE(ABORT, 'assertion basis: not awaiting a decision') WHERE NOT EXISTS (
    SELECT 1 FROM assertion_applications a, json_each(a.policies) e JOIN assertion_policies p ON p.id = e.value
    WHERE a.id = NEW.application_id AND a.expires_at > NEW.decided_at AND p.rule = 'ApprovalRequest');
  -- Approval needs everything it would rest on. Whether a part could be approved is undecided,
  -- so an application with any unsupported Permission is refused for now.
  SELECT RAISE(ABORT, 'assertion basis: basis changed') WHERE NEW.outcome = 'approved' AND (
    NOT EXISTS (SELECT 1 FROM assertion_applications a JOIN current_registrations r
      ON r.method = a.method AND r.binding_id = a.binding_id AND r.principal = a.principal
        AND r.delegator = a.human_id AND r.key_thumbprint = a.key_thumbprint
      WHERE a.id = NEW.application_id AND r.active AND r.valid_until > NEW.decided_at)
    OR EXISTS (SELECT 1 FROM assertion_applications a, json_each(a.policies) e
      WHERE a.id = NEW.application_id AND NOT EXISTS (SELECT 1 FROM assertion_policies p
        WHERE p.id = e.value AND (p.expires_at IS NULL OR p.expires_at > NEW.decided_at)
          AND NOT EXISTS (SELECT 1 FROM assertion_policy_withdrawals w WHERE w.policy_id = p.id))));
END;
CREATE TRIGGER assertion_decision_audit AFTER INSERT ON assertion_decisions BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at)
    VALUES (NEW.application_id, 'assertion_application_' || NEW.outcome, NEW.decided_at);
END;
CREATE TRIGGER assertion_decision_no_update BEFORE UPDATE ON assertion_decisions BEGIN
  SELECT RAISE(ABORT, 'assertion basis: immutable');
END;
CREATE TRIGGER assertion_decision_no_delete BEFORE DELETE ON assertion_decisions BEGIN
  SELECT RAISE(ABORT, 'assertion basis: immutable');
END;
CREATE TRIGGER assertion_approval_withdrawal_insert BEFORE INSERT ON assertion_approval_withdrawals BEGIN
  SELECT RAISE(ABORT, 'assertion basis: forbidden actor') WHERE NOT EXISTS (
    SELECT 1 FROM assertion_applications a JOIN human_sessions h ON h.human_id = a.human_id
    WHERE a.id = NEW.application_id AND h.id = NEW.human_session_id
      AND h.kind = 'console' AND h.revoked_at IS NULL AND h.expires_at > NEW.withdrawn_at);
  SELECT RAISE(ABORT, 'assertion basis: not approved') WHERE NOT EXISTS (
    SELECT 1 FROM assertion_decisions WHERE application_id = NEW.application_id AND outcome = 'approved');
  SELECT RAISE(ABORT, 'assertion basis: already withdrawn') WHERE EXISTS (
    SELECT 1 FROM assertion_approval_withdrawals WHERE application_id = NEW.application_id);
END;
CREATE TRIGGER assertion_approval_withdrawal_audit AFTER INSERT ON assertion_approval_withdrawals BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.application_id, 'assertion_approval_withdrawn', NEW.withdrawn_at);
END;
CREATE TRIGGER assertion_approval_withdrawal_no_update BEFORE UPDATE ON assertion_approval_withdrawals BEGIN
  SELECT RAISE(ABORT, 'assertion basis: immutable');
END;
CREATE TRIGGER assertion_approval_withdrawal_no_delete BEFORE DELETE ON assertion_approval_withdrawals BEGIN
  SELECT RAISE(ABORT, 'assertion basis: immutable');
END;
