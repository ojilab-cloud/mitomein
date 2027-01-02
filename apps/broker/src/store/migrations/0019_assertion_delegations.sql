-- Delegations the DA has established, one per Permission of an application, and the responses it
-- may still repeat. Additive only; the MVP never reads these tables. No key or Credential is kept.

-- The permanent record. What was entrusted is the entry of requests at request_index.
CREATE TABLE assertion_delegations (
  id TEXT PRIMARY KEY,
  application_id TEXT NOT NULL REFERENCES assertion_applications(id),
  request_index INTEGER NOT NULL CHECK (request_index >= 0),
  policy_id TEXT NOT NULL REFERENCES assertion_policies(id),
  -- Set exactly when the policy asks for an approval, which is always that of this application.
  approval_id TEXT REFERENCES assertion_decisions(application_id) CHECK (approval_id = application_id),
  issuer TEXT NOT NULL CHECK (issuer != ''),
  delegator TEXT NOT NULL CHECK (json_valid(delegator)),
  delegatee TEXT NOT NULL CHECK (json_valid(delegatee)),
  issued_at INTEGER NOT NULL CHECK (issued_at >= 0),
  expires_at INTEGER NOT NULL CHECK (expires_at > issued_at),
  UNIQUE (application_id, request_index)
) STRICT, WITHOUT ROWID;

-- Signed assertions, kept only to repeat a lost response. Not an audit record: losing a row
-- only means that nothing is returned, never that another assertion is issued.
CREATE TABLE assertion_responses (
  delegation_id TEXT PRIMARY KEY REFERENCES assertion_delegations(id),
  assertion TEXT NOT NULL CHECK (assertion != ''),
  expires_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE INDEX assertion_responses_expiry ON assertion_responses(expires_at);

-- Delegations whose own basis still stands, until valid_until. Issuing and repeating share this.
CREATE VIEW current_delegations AS
SELECT d.id, min(r.valid_until, coalesce(p.expires_at, r.valid_until)) AS valid_until
FROM assertion_delegations d
JOIN assertion_applications a ON a.id = d.application_id
JOIN current_registrations r ON r.method = a.method AND r.binding_id = a.binding_id AND r.principal = a.principal
  AND r.delegator = a.human_id AND r.key_thumbprint = a.key_thumbprint AND r.active
JOIN assertion_policies p ON p.id = d.policy_id AND p.id = json_extract(a.policies, '$[' || d.request_index || ']')
WHERE NOT EXISTS (SELECT 1 FROM assertion_policy_withdrawals w WHERE w.policy_id = p.id)
  AND CASE p.rule WHEN 'Permit' THEN d.approval_id IS NULL ELSE d.approval_id IS NOT NULL
    AND EXISTS (SELECT 1 FROM assertion_decisions c WHERE c.application_id = d.approval_id AND c.outcome = 'approved')
    AND NOT EXISTS (SELECT 1 FROM assertion_approval_withdrawals w WHERE w.application_id = d.approval_id) END;

-- IGNORE keeps the delegation already established for the same Permission of the application.
CREATE TRIGGER assertion_delegation_once BEFORE INSERT ON assertion_delegations
WHEN EXISTS (SELECT 1 FROM assertion_delegations WHERE id = NEW.id
  OR (application_id = NEW.application_id AND request_index = NEW.request_index)) BEGIN
  SELECT RAISE(IGNORE);
END;
CREATE TRIGGER assertion_delegation_insert AFTER INSERT ON assertion_delegations BEGIN
  SELECT RAISE(ABORT, 'assertion basis: basis changed') WHERE NOT EXISTS (
    SELECT 1 FROM current_delegations WHERE id = NEW.id AND valid_until >= NEW.expires_at)
    OR NOT EXISTS (SELECT 1 FROM assertion_applications WHERE id = NEW.application_id AND expires_at > NEW.issued_at);
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'assertion_delegation_established', NEW.issued_at);
END;
CREATE TRIGGER assertion_delegation_no_update BEFORE UPDATE ON assertion_delegations BEGIN
  SELECT RAISE(ABORT, 'assertion basis: immutable');
END;
CREATE TRIGGER assertion_delegation_no_delete BEFORE DELETE ON assertion_delegations BEGIN
  SELECT RAISE(ABORT, 'assertion basis: immutable');
END;
CREATE TRIGGER assertion_response_once BEFORE INSERT ON assertion_responses
WHEN EXISTS (SELECT 1 FROM assertion_responses WHERE delegation_id = NEW.delegation_id) BEGIN
  SELECT RAISE(ABORT, 'assertion basis: immutable');
END;
CREATE TRIGGER assertion_response_no_update BEFORE UPDATE ON assertion_responses BEGIN
  SELECT RAISE(ABORT, 'assertion basis: immutable');
END;
