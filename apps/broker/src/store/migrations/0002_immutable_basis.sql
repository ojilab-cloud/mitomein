-- Changes to authorization scope create a new version; old grants cannot be renewed in place.
CREATE TRIGGER decision_no_delete BEFORE DELETE ON decisions BEGIN
  SELECT RAISE(ABORT, 'decision is immutable');
END;
CREATE TRIGGER decision_policy_insert BEFORE INSERT ON decision_policies
WHEN NOT EXISTS (
  SELECT 1 FROM decisions d, json_each(d.policies) ref
  WHERE d.id = NEW.decision_id
    AND json_extract(ref.value, '$.policyVersionId') = NEW.policy_version_id
    AND json_extract(ref.value, '$.policyApprovalId') = NEW.policy_approval_id
) BEGIN SELECT RAISE(ABORT, 'decision policy is immutable'); END;
CREATE TRIGGER decision_policy_no_update BEFORE UPDATE ON decision_policies BEGIN
  SELECT RAISE(ABORT, 'decision policy is immutable');
END;
CREATE TRIGGER decision_policy_no_delete BEFORE DELETE ON decision_policies BEGIN
  SELECT RAISE(ABORT, 'decision policy is immutable');
END;
CREATE TRIGGER delegation_version_immutable BEFORE UPDATE ON delegation_permissions
WHEN NEW.id IS NOT OLD.id OR NEW.human_id IS NOT OLD.human_id OR NEW.version IS NOT OLD.version
  OR NEW.scope IS NOT OLD.scope OR NEW.authority_reference IS NOT OLD.authority_reference
  OR NEW.expires_at IS NOT OLD.expires_at OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS NOT OLD.revoked_at)
BEGIN SELECT RAISE(ABORT, 'delegation version is immutable'); END;
CREATE TRIGGER policy_version_immutable BEFORE UPDATE ON policy_versions
WHEN NEW.id IS NOT OLD.id OR NEW.policy_id IS NOT OLD.policy_id OR NEW.version IS NOT OLD.version
  OR NEW.content IS NOT OLD.content OR NEW.expires_at IS NOT OLD.expires_at
  OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS NOT OLD.revoked_at)
BEGIN SELECT RAISE(ABORT, 'policy version is immutable'); END;
CREATE TRIGGER policy_approval_immutable BEFORE UPDATE ON policy_approvals
WHEN NEW.id IS NOT OLD.id OR NEW.policy_version_id IS NOT OLD.policy_version_id
  OR NEW.human_id IS NOT OLD.human_id OR NEW.authority_reference IS NOT OLD.authority_reference
  OR NEW.approved_at IS NOT OLD.approved_at OR NEW.expires_at IS NOT OLD.expires_at
  OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS NOT OLD.revoked_at)
BEGIN SELECT RAISE(ABORT, 'policy approval is immutable'); END;
CREATE TRIGGER grant_immutable BEFORE UPDATE ON grants
WHEN NEW.id IS NOT OLD.id OR NEW.request_id IS NOT OLD.request_id OR NEW.decision_id IS NOT OLD.decision_id
  OR NEW.expires_at IS NOT OLD.expires_at OR NEW.max_issuances IS NOT OLD.max_issuances
  OR NEW.claim_count < OLD.claim_count OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS NOT OLD.revoked_at)
BEGIN SELECT RAISE(ABORT, 'grant bounds are immutable'); END;
CREATE TRIGGER request_approval_immutable BEFORE UPDATE ON request_approvals
WHEN NEW.request_id IS NOT OLD.request_id OR NEW.human_session_id IS NOT OLD.human_session_id
  OR NEW.approved_at IS NOT OLD.approved_at OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS NOT OLD.revoked_at)
BEGIN SELECT RAISE(ABORT, 'request approval is immutable'); END;
CREATE TRIGGER human_session_immutable BEFORE UPDATE ON human_sessions
WHEN NEW.id IS NOT OLD.id OR NEW.human_id IS NOT OLD.human_id OR NEW.kind IS NOT OLD.kind
  OR NEW.expires_at > OLD.expires_at OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS NOT OLD.revoked_at)
BEGIN SELECT RAISE(ABORT, 'session cannot be rebound or renewed'); END;
CREATE TRIGGER workload_session_immutable BEFORE UPDATE ON workload_sessions
WHEN NEW.id IS NOT OLD.id OR NEW.human_session_id IS NOT OLD.human_session_id
  OR NEW.public_key IS NOT OLD.public_key OR NEW.key_thumbprint IS NOT OLD.key_thumbprint
  OR NEW.signature_algorithm IS NOT OLD.signature_algorithm OR NEW.expires_at > OLD.expires_at
  OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS NOT OLD.revoked_at)
BEGIN SELECT RAISE(ABORT, 'session cannot be rebound or renewed'); END;

CREATE TRIGGER request_terminal_audit AFTER UPDATE OF state ON permission_requests
WHEN NEW.state IN ('rejected', 'expired', 'cancelled') BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, NEW.state, NEW.resolved_at);
END;
CREATE TRIGGER delivery_audit AFTER UPDATE OF state ON issuances
WHEN NEW.state = 'delivered' BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'delivered', NEW.delivered_at);
END;
CREATE TRIGGER grant_revoke_audit AFTER UPDATE OF revoked_at ON grants
WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'grant_revoked', NEW.revoked_at);
END;
CREATE TRIGGER delegation_revoke_audit AFTER UPDATE OF revoked_at ON delegation_permissions
WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'delegation_revoked', NEW.revoked_at);
END;
CREATE TRIGGER policy_revoke_audit AFTER UPDATE OF revoked_at ON policy_versions
WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'policy_revoked', NEW.revoked_at);
END;
CREATE TRIGGER policy_approval_revoke_audit AFTER UPDATE OF revoked_at ON policy_approvals
WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'policy_approval_revoked', NEW.revoked_at);
END;
CREATE TRIGGER request_approval_revoke_audit AFTER UPDATE OF revoked_at ON request_approvals
WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.request_id, 'request_approval_revoked', NEW.revoked_at);
END;
CREATE TRIGGER human_session_revoke_audit AFTER UPDATE OF revoked_at ON human_sessions
WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'human_session_revoked', NEW.revoked_at);
END;
CREATE TRIGGER workload_session_revoke_audit AFTER UPDATE OF revoked_at ON workload_sessions
WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'workload_session_revoked', NEW.revoked_at);
END;
