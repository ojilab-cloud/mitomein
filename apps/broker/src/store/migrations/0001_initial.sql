PRAGMA foreign_keys = ON;

CREATE TABLE humans (
  id TEXT PRIMARY KEY,
  issuer TEXT NOT NULL,
  subject TEXT NOT NULL,
  UNIQUE (issuer, subject)
) STRICT;

-- Authority provisioning is deliberately not exposed by the store API.
CREATE TABLE delegation_permissions (
  id TEXT PRIMARY KEY,
  human_id TEXT NOT NULL REFERENCES humans(id),
  version INTEGER NOT NULL CHECK (version > 0),
  scope TEXT NOT NULL,
  authority_reference TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER
) STRICT;
CREATE TABLE policy_versions (
  id TEXT PRIMARY KEY,
  policy_id TEXT NOT NULL,
  version INTEGER NOT NULL CHECK (version > 0),
  content TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  UNIQUE (policy_id, version)
) STRICT;
CREATE TABLE policy_approvals (
  id TEXT PRIMARY KEY,
  policy_version_id TEXT NOT NULL REFERENCES policy_versions(id),
  human_id TEXT NOT NULL REFERENCES humans(id),
  authority_reference TEXT NOT NULL,
  approved_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  UNIQUE (id, policy_version_id)
) STRICT;
CREATE TABLE cli_logins (
  id TEXT PRIMARY KEY,
  key_thumbprint TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER
) STRICT;
CREATE TABLE human_sessions (
  id TEXT PRIMARY KEY,
  human_id TEXT NOT NULL REFERENCES humans(id),
  kind TEXT NOT NULL CHECK (kind IN ('cli', 'console')),
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER
) STRICT;
CREATE TABLE workload_sessions (
  id TEXT PRIMARY KEY,
  human_session_id TEXT NOT NULL REFERENCES human_sessions(id),
  public_key TEXT NOT NULL,
  key_thumbprint TEXT NOT NULL UNIQUE,
  signature_algorithm TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER
) STRICT;
CREATE TABLE used_nonces (
  session_id TEXT NOT NULL REFERENCES workload_sessions(id),
  nonce TEXT NOT NULL,
  retain_until INTEGER NOT NULL,
  PRIMARY KEY (session_id, nonce)
) STRICT;
CREATE TABLE permission_requests (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL REFERENCES workload_sessions(id),
  content_hash TEXT NOT NULL,
  content TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  approval_expires_at INTEGER NOT NULL,
  grant_expires_at INTEGER NOT NULL,
  max_issuances INTEGER NOT NULL CHECK (max_issuances > 0),
  state TEXT NOT NULL DEFAULT 'pending'
    CHECK (state IN ('pending', 'approved', 'rejected', 'expired', 'cancelled')),
  resolved_at INTEGER,
  approver_session_id TEXT REFERENCES human_sessions(id),
  CHECK (approval_expires_at > created_at),
  CHECK (grant_expires_at > created_at)
) STRICT;
CREATE TABLE decisions (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL UNIQUE REFERENCES permission_requests(id),
  delegation_permission_id TEXT REFERENCES delegation_permissions(id),
  -- The immutable snapshot also lets CHECK enforce a nonempty positive basis.
  policies TEXT NOT NULL CHECK (json_valid(policies) AND json_type(policies) = 'array'),
  reason TEXT NOT NULL CHECK (length(reason) > 0),
  status TEXT NOT NULL CHECK (status IN ('evaluated', 'failed')),
  outcome TEXT CHECK (outcome IN ('permit', 'require_approval', 'deny')),
  evaluated_at INTEGER NOT NULL,
  CHECK ((status = 'failed' AND outcome IS NULL) OR
         (status = 'evaluated' AND outcome IS NOT NULL)),
  CHECK (outcome NOT IN ('permit', 'require_approval') OR
    (delegation_permission_id IS NOT NULL AND json_array_length(policies) > 0))
) STRICT;
CREATE TABLE decision_policies (
  decision_id TEXT NOT NULL REFERENCES decisions(id),
  policy_version_id TEXT NOT NULL REFERENCES policy_versions(id),
  policy_approval_id TEXT NOT NULL REFERENCES policy_approvals(id),
  PRIMARY KEY (decision_id, policy_version_id, policy_approval_id),
  FOREIGN KEY (policy_approval_id, policy_version_id) REFERENCES policy_approvals(id, policy_version_id)
) STRICT;
-- Materialize all references in the same statement as their immutable Decision.
CREATE TRIGGER decision_policy_references AFTER INSERT ON decisions BEGIN
  INSERT INTO decision_policies (decision_id, policy_version_id, policy_approval_id)
    SELECT NEW.id, json_extract(value, '$.policyVersionId'), json_extract(value, '$.policyApprovalId')
    FROM json_each(NEW.policies);
END;
CREATE TABLE request_approvals (
  request_id TEXT PRIMARY KEY REFERENCES permission_requests(id),
  human_session_id TEXT NOT NULL REFERENCES human_sessions(id),
  approved_at INTEGER NOT NULL,
  revoked_at INTEGER
) STRICT;
CREATE TABLE grants (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL UNIQUE REFERENCES permission_requests(id),
  decision_id TEXT NOT NULL UNIQUE REFERENCES decisions(id),
  expires_at INTEGER NOT NULL,
  max_issuances INTEGER NOT NULL CHECK (max_issuances > 0),
  claim_count INTEGER NOT NULL DEFAULT 0 CHECK (claim_count >= 0 AND claim_count <= max_issuances),
  revoked_at INTEGER
) STRICT;
CREATE TABLE issuances (
  id TEXT PRIMARY KEY,
  grant_id TEXT NOT NULL REFERENCES grants(id),
  acquisition_id TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('claimed', 'issued', 'unknown', 'delivered', 'failed')),
  claimed_at INTEGER NOT NULL,
  provider_expires_at INTEGER,
  delivered_at INTEGER,
  revocation_state TEXT NOT NULL DEFAULT 'not_requested'
    CHECK (revocation_state IN ('not_requested', 'requested', 'confirmed', 'failed', 'unknown')),
  UNIQUE (grant_id, acquisition_id)
) STRICT;
CREATE TABLE audit_events (
  id INTEGER PRIMARY KEY,
  entity_id TEXT NOT NULL,
  event TEXT NOT NULL,
  occurred_at INTEGER NOT NULL
) STRICT;
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_events BEGIN
  SELECT RAISE(ABORT, 'audit is append only');
END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_events BEGIN
  SELECT RAISE(ABORT, 'audit is append only');
END;
CREATE TRIGGER request_content_immutable BEFORE UPDATE ON permission_requests
WHEN NEW.id IS NOT OLD.id OR NEW.session_id IS NOT OLD.session_id
  OR NEW.content_hash IS NOT OLD.content_hash OR NEW.content IS NOT OLD.content
  OR NEW.created_at IS NOT OLD.created_at OR NEW.approval_expires_at IS NOT OLD.approval_expires_at
  OR NEW.grant_expires_at IS NOT OLD.grant_expires_at OR NEW.max_issuances IS NOT OLD.max_issuances
  OR OLD.state != 'pending'
BEGIN SELECT RAISE(ABORT, 'request is immutable'); END;
CREATE TRIGGER decision_immutable BEFORE UPDATE ON decisions BEGIN
  SELECT RAISE(ABORT, 'decision is immutable');
END;

-- No wall clock in this view: each atomic operation supplies its own trusted time.
CREATE VIEW live_request_basis AS
SELECT r.id AS request_id, d.id AS decision_id, d.outcome, h.human_id,
  min(h.expires_at, w.expires_at, dp.expires_at,
    (SELECT min(min(p.expires_at, pa.expires_at)) FROM decision_policies ref
      JOIN policy_versions p ON p.id = ref.policy_version_id
      JOIN policy_approvals pa ON pa.id = ref.policy_approval_id
      WHERE ref.decision_id = d.id)) AS valid_until
FROM permission_requests r
JOIN workload_sessions w ON w.id = r.session_id AND w.revoked_at IS NULL
JOIN human_sessions h ON h.id = w.human_session_id AND h.kind = 'cli' AND h.revoked_at IS NULL
JOIN decisions d ON d.request_id = r.id AND d.status = 'evaluated'
  AND d.outcome IN ('permit', 'require_approval')
JOIN delegation_permissions dp ON dp.id = d.delegation_permission_id
  AND dp.human_id = h.human_id AND dp.revoked_at IS NULL
WHERE EXISTS (SELECT 1 FROM decision_policies ref WHERE ref.decision_id = d.id)
  AND NOT EXISTS (
    SELECT 1 FROM decision_policies ref
    JOIN policy_versions p ON p.id = ref.policy_version_id
    JOIN policy_approvals pa ON pa.id = ref.policy_approval_id
    WHERE ref.decision_id = d.id AND
      (p.revoked_at IS NOT NULL OR pa.revoked_at IS NOT NULL OR pa.policy_version_id != p.id)
  );

-- Updating the request, recording approval, and creating its single Grant are one statement.
CREATE TRIGGER request_approved AFTER UPDATE OF state ON permission_requests
WHEN NEW.state = 'approved'
BEGIN
  INSERT INTO request_approvals (request_id, human_session_id, approved_at)
    SELECT NEW.id, NEW.approver_session_id, NEW.resolved_at
    FROM decisions WHERE request_id = NEW.id AND outcome = 'require_approval';
  INSERT INTO grants (id, request_id, decision_id, expires_at, max_issuances)
    SELECT NEW.id, NEW.id, id, NEW.grant_expires_at,
      CASE WHEN outcome = 'require_approval' THEN 1 ELSE NEW.max_issuances END
    FROM decisions WHERE request_id = NEW.id;
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'approved', NEW.resolved_at);
END;
CREATE VIEW live_grant_basis AS
SELECT g.id AS grant_id, r.session_id,
  min(g.expires_at, b.valid_until) AS valid_until
FROM grants g
JOIN permission_requests r ON r.id = g.request_id AND r.state = 'approved'
JOIN live_request_basis b ON b.request_id = r.id AND b.decision_id = g.decision_id
WHERE g.revoked_at IS NULL AND
  (b.outcome = 'permit' OR (b.outcome = 'require_approval' AND EXISTS (
    SELECT 1 FROM request_approvals a WHERE a.request_id = r.id AND a.revoked_at IS NULL
  )));

-- The insert either reserves the counter and records the claim together, or rolls back both.
CREATE TRIGGER issuance_claim BEFORE INSERT ON issuances BEGIN
  SELECT CASE WHEN NEW.state != 'claimed' THEN RAISE(ABORT, 'must claim first') END;
  UPDATE grants SET claim_count = claim_count + 1
    WHERE id = NEW.grant_id AND claim_count < max_issuances;
  SELECT CASE WHEN changes() != 1 THEN RAISE(ABORT, 'claim limit') END;
END;
CREATE TRIGGER issuance_audit AFTER INSERT ON issuances BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'claimed', NEW.claimed_at);
END;
