-- Keep the old decisions, policy records and established delegations for audit only.
-- A prior application's identifier stays taken, even if a new policy has the same ID.
CREATE TABLE archived_basis (
  kind TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY(kind, id)
) STRICT, WITHOUT ROWID;
INSERT INTO archived_basis SELECT 'application', id FROM assertion_applications;
INSERT INTO archived_basis SELECT 'policy', id FROM delegation_policies;
INSERT INTO archived_basis SELECT 'proposal', id FROM delegation_proposals WHERE accepted_at IS NULL;
CREATE TRIGGER archived_basis_closed BEFORE INSERT ON archived_basis BEGIN
  SELECT RAISE(ABORT, 'assertion basis: immutable');
END;
CREATE TRIGGER archived_basis_no_delete BEFORE DELETE ON archived_basis BEGIN
  SELECT RAISE(ABORT, 'assertion basis: immutable');
END;
CREATE TRIGGER archived_basis_no_update BEFORE UPDATE ON archived_basis BEGIN
  SELECT RAISE(ABORT, 'assertion basis: immutable');
END;
CREATE VIEW managed_applications AS SELECT * FROM assertion_applications a
WHERE NOT EXISTS (SELECT 1 FROM archived_basis WHERE kind = 'application' AND id = a.id);

DROP TRIGGER assertion_policy_insert;
DROP TRIGGER assertion_policy_audit;
DROP TRIGGER assertion_policy_withdrawal_insert;
DROP TRIGGER assertion_policy_withdrawal_audit;
CREATE TRIGGER assertion_policy_closed BEFORE INSERT ON assertion_policies BEGIN
  SELECT RAISE(ABORT, 'assertion basis: immutable');
END;
CREATE TRIGGER assertion_policy_withdrawal_closed BEFORE INSERT ON assertion_policy_withdrawals BEGIN
  SELECT RAISE(ABORT, 'assertion basis: immutable');
END;

-- Do not turn an existing permission into a new authorization. REPLACE must not
-- bypass the immutability of either the policy or the set it references.
CREATE TRIGGER delegation_policy_once BEFORE INSERT ON delegation_policies
WHEN EXISTS (SELECT 1 FROM delegation_policies WHERE id = NEW.id) BEGIN
  SELECT RAISE(ABORT, 'delegation policy is immutable');
END;
CREATE TRIGGER permission_set_once BEFORE INSERT ON permission_sets
WHEN EXISTS (SELECT 1 FROM permission_sets WHERE id = NEW.id) BEGIN
  SELECT RAISE(ABORT, 'permission set is immutable');
END;
CREATE VIEW active_delegation_policies AS
SELECT p.*, s.permissions FROM delegation_policies p
JOIN permission_sets s ON s.id = p.permission_set_id AND s.human_id = p.human_id
WHERE p.revoked_at IS NULL AND s.retired_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM archived_basis WHERE kind = 'policy' AND id = p.id);

-- A policy retained solely for audit no longer prevents retiring the set.
DROP TRIGGER permission_set_immutable;
CREATE TRIGGER permission_set_immutable BEFORE UPDATE ON permission_sets BEGIN
  SELECT RAISE(ABORT, 'permission set is immutable') WHERE
    NEW.id IS NOT OLD.id OR NEW.human_id IS NOT OLD.human_id OR NEW.name IS NOT OLD.name
    OR NEW.description IS NOT OLD.description OR NEW.permissions IS NOT OLD.permissions
    OR NEW.created_at IS NOT OLD.created_at OR OLD.retired_at IS NOT NULL OR NEW.retired_at IS NULL;
  SELECT RAISE(ABORT, 'delegation: set still referenced') WHERE EXISTS (
    SELECT 1 FROM active_delegation_policies p WHERE p.permission_set_id = OLD.id
      AND (p.expires_at IS NULL OR p.expires_at > NEW.retired_at)
  );
END;

DROP TRIGGER assertion_application_insert;
CREATE TRIGGER assertion_application_insert BEFORE INSERT ON assertion_applications
WHEN EXISTS (SELECT 1 FROM assertion_applications WHERE id = NEW.id
    OR (method = NEW.method AND principal = NEW.principal AND application_key = NEW.application_key))
  OR NOT EXISTS (SELECT 1 FROM current_registrations
    WHERE method = NEW.method AND binding_id = NEW.binding_id AND principal = NEW.principal AND delegator = NEW.human_id
      AND key_thumbprint = NEW.key_thumbprint AND active AND valid_until > NEW.received_at)
  OR EXISTS (SELECT 1 FROM json_each(NEW.policies) a WHERE a.type != 'null' AND NOT EXISTS (
    SELECT 1 FROM active_delegation_policies p WHERE p.id = a.value AND p.human_id = NEW.human_id
      AND p.created_at <= NEW.received_at AND (p.expires_at IS NULL OR p.expires_at > NEW.received_at))) BEGIN
  SELECT RAISE(IGNORE);
END;

CREATE VIEW reviewable_applications AS SELECT * FROM managed_applications a
WHERE NOT EXISTS (SELECT 1 FROM json_each(a.policies) WHERE type = 'null')
  AND EXISTS (SELECT 1 FROM json_each(a.policies) e JOIN delegation_policies p ON p.id = e.value WHERE p.rule = 'ApprovalRequest');
DROP TRIGGER assertion_decision_insert;
CREATE TRIGGER assertion_decision_insert BEFORE INSERT ON assertion_decisions BEGIN
  SELECT RAISE(ABORT, 'assertion basis: forbidden actor') WHERE NOT EXISTS (
    SELECT 1 FROM managed_applications a JOIN human_sessions h ON h.human_id = a.human_id
    WHERE a.id = NEW.application_id AND h.id = NEW.human_session_id
      AND h.kind = 'console' AND h.revoked_at IS NULL AND h.expires_at > NEW.decided_at);
  SELECT RAISE(ABORT, 'assertion basis: already decided') WHERE EXISTS (
    SELECT 1 FROM assertion_decisions WHERE application_id = NEW.application_id);
  SELECT RAISE(ABORT, 'assertion basis: not awaiting a decision') WHERE NOT EXISTS (
    SELECT 1 FROM reviewable_applications WHERE id = NEW.application_id AND expires_at > NEW.decided_at);
  SELECT RAISE(ABORT, 'assertion basis: basis changed') WHERE NEW.outcome = 'approved' AND (
    NOT EXISTS (SELECT 1 FROM managed_applications a JOIN current_registrations r
      ON r.method = a.method AND r.binding_id = a.binding_id AND r.principal = a.principal
        AND r.delegator = a.human_id AND r.key_thumbprint = a.key_thumbprint
      WHERE a.id = NEW.application_id AND r.active AND r.valid_until > NEW.decided_at)
    OR EXISTS (SELECT 1 FROM managed_applications a, json_each(a.policies) e
      WHERE a.id = NEW.application_id AND NOT EXISTS (SELECT 1 FROM active_delegation_policies p
        WHERE p.id = e.value AND p.human_id = a.human_id AND (p.expires_at IS NULL OR p.expires_at > NEW.decided_at))));
END;

-- The old foreign key cannot be retargeted in place. Responses are disposable,
-- not audit records, and must never be repeated under the new authority.
DROP VIEW current_delegations;
DROP TABLE assertion_responses;
DROP TRIGGER assertion_delegation_once;
DROP TRIGGER assertion_delegation_insert;
ALTER TABLE assertion_delegations RENAME TO archived_assertion_delegations;
CREATE TRIGGER archived_delegation_closed BEFORE INSERT ON archived_assertion_delegations BEGIN
  SELECT RAISE(ABORT, 'assertion basis: immutable');
END;
CREATE TABLE assertion_delegations (
  id TEXT PRIMARY KEY,
  application_id TEXT NOT NULL REFERENCES assertion_applications(id),
  request_index INTEGER NOT NULL CHECK (request_index >= 0),
  policy_id TEXT NOT NULL REFERENCES delegation_policies(id),
  approval_id TEXT REFERENCES assertion_decisions(application_id) CHECK (approval_id = application_id),
  issuer TEXT NOT NULL CHECK (issuer != ''),
  delegator TEXT NOT NULL CHECK (json_valid(delegator)),
  delegatee TEXT NOT NULL CHECK (json_valid(delegatee)),
  issued_at INTEGER NOT NULL CHECK (issued_at >= 0),
  expires_at INTEGER NOT NULL CHECK (expires_at > issued_at),
  UNIQUE (application_id, request_index)
) STRICT, WITHOUT ROWID;
CREATE TABLE assertion_responses (
  delegation_id TEXT PRIMARY KEY REFERENCES assertion_delegations(id),
  assertion TEXT NOT NULL CHECK (assertion != ''),
  expires_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE INDEX assertion_responses_expiry ON assertion_responses(expires_at);

CREATE VIEW current_delegations AS
SELECT d.id, min(r.valid_until, coalesce(p.expires_at, r.valid_until)) AS valid_until
FROM assertion_delegations d
JOIN managed_applications a ON a.id = d.application_id
JOIN current_registrations r ON r.method = a.method AND r.binding_id = a.binding_id AND r.principal = a.principal
  AND r.delegator = a.human_id AND r.key_thumbprint = a.key_thumbprint AND r.active
JOIN active_delegation_policies p ON p.human_id = a.human_id AND p.id = d.policy_id
  AND p.id = json_extract(a.policies, '$[' || d.request_index || ']')
WHERE CASE p.rule WHEN 'Permit' THEN d.approval_id IS NULL ELSE d.approval_id IS NOT NULL
    AND EXISTS (SELECT 1 FROM assertion_decisions c WHERE c.application_id = d.approval_id AND c.outcome = 'approved')
    AND NOT EXISTS (SELECT 1 FROM assertion_approval_withdrawals w WHERE w.application_id = d.approval_id) END;

CREATE TRIGGER assertion_delegation_once BEFORE INSERT ON assertion_delegations
WHEN EXISTS (SELECT 1 FROM archived_assertion_delegations WHERE id = NEW.id)
  OR EXISTS (SELECT 1 FROM assertion_delegations WHERE id = NEW.id
    OR (application_id = NEW.application_id AND request_index = NEW.request_index)) BEGIN
  SELECT RAISE(IGNORE);
END;
CREATE TRIGGER assertion_delegation_insert AFTER INSERT ON assertion_delegations BEGIN
  SELECT RAISE(ABORT, 'assertion basis: basis changed') WHERE NOT EXISTS (
    SELECT 1 FROM current_delegations WHERE id = NEW.id AND valid_until >= NEW.expires_at)
    OR NOT EXISTS (SELECT 1 FROM managed_applications WHERE id = NEW.application_id AND expires_at > NEW.issued_at);
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'assertion_delegation_established', NEW.issued_at);
END;
CREATE TRIGGER managed_delegation_no_update BEFORE UPDATE ON assertion_delegations BEGIN
  SELECT RAISE(ABORT, 'assertion basis: immutable');
END;
CREATE TRIGGER managed_delegation_no_delete BEFORE DELETE ON assertion_delegations BEGIN
  SELECT RAISE(ABORT, 'assertion basis: immutable');
END;
CREATE TRIGGER assertion_response_once BEFORE INSERT ON assertion_responses
WHEN EXISTS (SELECT 1 FROM assertion_responses WHERE delegation_id = NEW.delegation_id) BEGIN
  SELECT RAISE(ABORT, 'assertion basis: immutable');
END;
CREATE TRIGGER assertion_response_no_update BEFORE UPDATE ON assertion_responses BEGIN
  SELECT RAISE(ABORT, 'assertion basis: immutable');
END;

-- The previous Worker must not accept applications, claim or deliver via a Grant
-- between D1 migration and Worker activation (or on rollback). Preserve audit reads.
ALTER TABLE permission_requests RENAME TO archived_requests;
ALTER TABLE issuances RENAME TO archived_issuances;
CREATE VIEW permission_requests AS SELECT * FROM archived_requests;
CREATE VIEW issuances AS SELECT * FROM archived_issuances;

-- Reject old Policy writes during the same interval. Do not invent a Grant limit
-- in a Human action. Only the historical NOT NULL column still needs a value.
DROP TRIGGER delegation_action_validate;
DROP TRIGGER delegation_action_apply;
CREATE TRIGGER delegation_action_validate BEFORE INSERT ON delegation_actions BEGIN
  SELECT RAISE(ABORT, 'delegation: forbidden actor') WHERE NOT EXISTS (
    SELECT 1 FROM human_sessions WHERE id = NEW.human_session_id AND human_id = NEW.human_id
      AND kind = 'console' AND revoked_at IS NULL AND expires_at > NEW.created_at
  );
  SELECT RAISE(ABORT, 'delegation: proposal conflict') WHERE NEW.proposal_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM delegation_proposals p JOIN workload_sessions w ON w.id = p.session_id
    JOIN human_sessions h ON h.id = w.human_session_id
    WHERE p.id = NEW.proposal_id AND p.human_id = NEW.human_id AND p.accepted_at IS NULL
      AND NOT EXISTS (SELECT 1 FROM archived_basis WHERE kind = 'proposal' AND id = p.id)
      AND p.change = NEW.change AND p.created_at <= NEW.created_at AND p.expires_at > NEW.created_at
      AND h.human_id = NEW.human_id AND h.kind = 'cli' AND h.revoked_at IS NULL AND w.revoked_at IS NULL
      AND min(h.expires_at, w.expires_at) > NEW.created_at
  );
  SELECT RAISE(ABORT, 'delegation: invalid change') WHERE
    json_extract(NEW.change, '$.kind') IS NULL OR json_extract(NEW.change, '$.kind') NOT IN
      ('set_create', 'set_retire', 'policy_create', 'policy_revoke');
  SELECT RAISE(ABORT, 'delegation: invalid change') WHERE json_extract(NEW.change, '$.kind') IN ('set_create', 'policy_create') AND (
    json_type(NEW.change, '$.name') IS NOT 'text' OR length(trim(json_extract(NEW.change, '$.name'))) NOT BETWEEN 1 AND 100
    OR json_type(NEW.change, '$.description') IS NOT 'text' OR length(json_extract(NEW.change, '$.description')) > 500
  );
  SELECT RAISE(ABORT, 'delegation: invalid change') WHERE json_extract(NEW.change, '$.kind') = 'set_create' AND (
    json_type(NEW.change, '$.permissions') IS NOT 'array'
    OR json_array_length(NEW.change, '$.permissions') NOT BETWEEN 1 AND 256
    OR EXISTS (SELECT 1 FROM json_each(NEW.change, '$.permissions') p WHERE p.type != 'object'
      OR json_extract(p.value, '$.provider') IS NOT 'github'
      OR json_type(p.value, '$.resource') IS NOT 'text' OR json_extract(p.value, '$.resource') NOT GLOB 'github:*:*'
      OR json_type(p.value, '$.operation') IS NOT 'text' OR json_extract(p.value, '$.operation') NOT GLOB 'github:*:*')
    OR (SELECT count(*) FROM json_each(NEW.change, '$.permissions')) !=
       (SELECT count(*) FROM (SELECT json_extract(value, '$.resource'), json_extract(value, '$.operation')
          FROM json_each(NEW.change, '$.permissions') GROUP BY 1, 2))
  );
  SELECT RAISE(ABORT, 'delegation: target conflict') WHERE json_extract(NEW.change, '$.kind') = 'set_retire' AND NOT EXISTS (
    SELECT 1 FROM permission_sets WHERE id = json_extract(NEW.change, '$.id') AND human_id = NEW.human_id AND retired_at IS NULL
  );
  SELECT RAISE(ABORT, 'delegation: target conflict') WHERE json_extract(NEW.change, '$.kind') = 'policy_revoke' AND NOT EXISTS (
    SELECT 1 FROM delegation_policies WHERE id = json_extract(NEW.change, '$.id') AND human_id = NEW.human_id AND revoked_at IS NULL
  );
  SELECT RAISE(ABORT, 'delegation: target conflict') WHERE json_extract(NEW.change, '$.kind') = 'policy_create' AND NOT EXISTS (
    SELECT 1 FROM permission_sets WHERE id = json_extract(NEW.change, '$.permissionSetId') AND human_id = NEW.human_id AND retired_at IS NULL
  );
  SELECT RAISE(ABORT, 'delegation: invalid change') WHERE json_extract(NEW.change, '$.kind') = 'policy_create' AND (
    json_extract(NEW.change, '$.rule') IS NULL OR json_extract(NEW.change, '$.rule') NOT IN ('Permit', 'ApprovalRequest')
    OR json_type(NEW.change, '$.maxGrantDuration') IS NOT NULL
    OR json_type(NEW.change, '$.expiresAt') NOT IN ('null', 'integer') OR json_type(NEW.change, '$.expiresAt') IS NULL
    OR (json_type(NEW.change, '$.expiresAt') = 'integer' AND json_extract(NEW.change, '$.expiresAt') <= NEW.created_at)
    OR json_type(NEW.change, '$.condition') IS NOT 'object'
    OR json_extract(NEW.change, '$.condition.kind') IS NULL OR json_extract(NEW.change, '$.condition.kind') NOT IN ('cli', 'cli-session')
    OR (json_extract(NEW.change, '$.condition.kind') = 'cli-session' AND NOT EXISTS (
      SELECT 1 FROM workload_sessions w JOIN human_sessions h ON h.id = w.human_session_id
      WHERE w.id = json_extract(NEW.change, '$.condition.sessionId') AND h.human_id = NEW.human_id AND h.kind = 'cli'
        AND w.revoked_at IS NULL AND h.revoked_at IS NULL AND min(w.expires_at, h.expires_at) > NEW.created_at))
  );
END;
CREATE TRIGGER delegation_action_apply AFTER INSERT ON delegation_actions BEGIN
  INSERT INTO permission_sets (id, human_id, name, description, permissions, created_at)
    SELECT NEW.id, NEW.human_id, json_extract(NEW.change, '$.name'), json_extract(NEW.change, '$.description'),
      json_extract(NEW.change, '$.permissions'), NEW.created_at WHERE json_extract(NEW.change, '$.kind') = 'set_create';
  INSERT INTO delegation_policies (id, human_id, name, description, condition, permission_set_id, rule, expires_at, max_grant_duration, created_at)
    SELECT NEW.id, NEW.human_id, json_extract(NEW.change, '$.name'), json_extract(NEW.change, '$.description'),
      json_extract(NEW.change, '$.condition'), json_extract(NEW.change, '$.permissionSetId'), json_extract(NEW.change, '$.rule'),
      json_extract(NEW.change, '$.expiresAt'), 1, NEW.created_at
    WHERE json_extract(NEW.change, '$.kind') = 'policy_create';
  UPDATE permission_sets SET retired_at = NEW.created_at
    WHERE id = json_extract(NEW.change, '$.id') AND json_extract(NEW.change, '$.kind') = 'set_retire';
  INSERT INTO revocations (target_kind, target_id, human_id, authority_reference, human_session_id, revoked_at)
    SELECT 'policy', json_extract(NEW.change, '$.id'), NEW.human_id, 'delegation-action:' || NEW.id, NEW.human_session_id, NEW.created_at
    WHERE json_extract(NEW.change, '$.kind') = 'policy_revoke';
  UPDATE delegation_proposals SET accepted_at = NEW.created_at WHERE id = NEW.proposal_id;
  INSERT INTO audit_events (entity_id, event, occurred_at)
    VALUES (NEW.id, 'delegation_' || json_extract(NEW.change, '$.kind'), NEW.created_at);
END;
