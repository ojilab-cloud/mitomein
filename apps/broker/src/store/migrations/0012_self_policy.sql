-- Retire legacy authority at deployment; old grants must not survive the ownership change.
UPDATE delegation_permissions SET revoked_at = unixepoch() WHERE revoked_at IS NULL;
UPDATE policy_approvals SET revoked_at = unixepoch() WHERE revoked_at IS NULL;

-- Compatibility actor_administrator_id is the Human ID, not an administrator basis.
CREATE TABLE self_policy_actions (
  id TEXT PRIMARY KEY CHECK (length(id) = 43 AND id NOT GLOB '*[^A-Za-z0-9_-]*'),
  kind TEXT NOT NULL CHECK (kind IN ('policy_version_create', 'policy_approve', 'policy_revoke')),
  actor_human_id TEXT NOT NULL REFERENCES humans(id),
  actor_administrator_id TEXT NOT NULL CHECK (actor_administrator_id = actor_human_id),
  actor_session_id TEXT NOT NULL REFERENCES human_sessions(id),
  target_human_id TEXT NOT NULL REFERENCES humans(id) CHECK (target_human_id = actor_human_id),
  target_id TEXT NOT NULL CHECK (length(target_id) > 0),
  replaces_id TEXT,
  payload TEXT NOT NULL CHECK (json_valid(payload) AND json_type(payload) = 'object'),
  expires_at INTEGER,
  occurred_at INTEGER NOT NULL
) STRICT;
CREATE INDEX self_policy_actions_recent ON self_policy_actions(occurred_at DESC, id);
CREATE TRIGGER self_policy_action_no_update BEFORE UPDATE ON self_policy_actions BEGIN
  SELECT RAISE(ABORT, 'self policy action is append only');
END;
CREATE TRIGGER self_policy_action_no_delete BEFORE DELETE ON self_policy_actions BEGIN
  SELECT RAISE(ABORT, 'self policy action is append only');
END;
CREATE TRIGGER self_policy_action_validate BEFORE INSERT ON self_policy_actions BEGIN
  SELECT RAISE(ABORT, 'authority actor forbidden') WHERE (SELECT count(*) FROM humans) <> 1
    OR NOT EXISTS (SELECT 1 FROM humans h JOIN human_sessions s ON s.human_id = h.id
      WHERE h.id = NEW.actor_human_id AND s.id = NEW.actor_session_id AND s.kind = 'console'
        AND s.revoked_at IS NULL AND s.expires_at > NEW.occurred_at);
  SELECT RAISE(ABORT, 'unexpected authority action fields') WHERE
    (NEW.kind <> 'policy_approve' AND NEW.replaces_id IS NOT NULL)
    OR (NEW.kind = 'policy_revoke' AND NEW.expires_at IS NOT NULL)
    OR (NEW.kind <> 'policy_version_create' AND NEW.payload <> '{}');
  SELECT RAISE(ABORT, 'authority expiry required') WHERE NEW.kind <> 'policy_revoke'
    AND (NEW.expires_at IS NULL OR NEW.expires_at <= NEW.occurred_at);
  SELECT RAISE(ABORT, 'policy content invalid') WHERE NEW.kind = 'policy_version_create' AND (
    json_extract(NEW.payload, '$.delegator') IS NOT NEW.target_human_id
    OR json_extract(NEW.payload, '$.principalSet.kind') IS NOT 'delegator-cli-workloads'
    OR json_type(NEW.payload, '$.principalSet') IS NOT 'object'
    OR EXISTS (SELECT 1 FROM json_each(NEW.payload, '$.principalSet') WHERE key <> 'kind')
    OR json_type(NEW.payload, '$.validFrom') IS NOT 'integer'
    OR json_extract(NEW.payload, '$.validFrom') < 0
    OR json_extract(NEW.payload, '$.validFrom') >= NEW.expires_at
    OR json_type(NEW.payload, '$.maxGrantDuration') IS NOT 'integer'
    OR json_extract(NEW.payload, '$.maxGrantDuration') <= 0
    OR json_type(NEW.payload, '$.rules') IS NOT 'array'
    OR EXISTS (SELECT 1 FROM json_each(NEW.payload) WHERE key NOT IN
      ('delegator', 'principalSet', 'validFrom', 'maxGrantDuration', 'rules'))
    OR EXISTS (SELECT 1 FROM json_each(NEW.payload, '$.rules') r WHERE r.type <> 'object'
      OR json_type(r.value, '$.resource') IS NOT 'text' OR length(json_extract(r.value, '$.resource')) = 0
      OR json_type(r.value, '$.operation') IS NOT 'text' OR length(json_extract(r.value, '$.operation')) = 0
      OR json_extract(r.value, '$.effect') IS NULL
      OR json_extract(r.value, '$.effect') NOT IN ('Permit', 'Deny', 'RequireApproval')
      OR EXISTS (SELECT 1 FROM json_each(r.value) WHERE key NOT IN ('resource', 'operation', 'effect')))
  );
  SELECT RAISE(ABORT, 'policy target conflict') WHERE NEW.kind IN ('policy_approve', 'policy_revoke') AND NOT EXISTS (
    SELECT 1 FROM policy_versions p WHERE p.id = NEW.target_id AND p.revoked_at IS NULL
      AND p.policy_id = 'human:' || NEW.target_human_id
      AND json_extract(p.content, '$.delegator') = NEW.target_human_id
      AND (NEW.kind = 'policy_revoke' OR (p.expires_at > NEW.occurred_at AND p.expires_at = NEW.expires_at
        AND NOT EXISTS (SELECT 1 FROM policy_approvals WHERE policy_version_id = p.id)))
  );
  SELECT RAISE(ABORT, 'policy replacement conflict') WHERE NEW.kind = 'policy_approve' AND (
    (SELECT count(*) FROM policy_versions p JOIN policy_approvals a ON a.policy_version_id = p.id
      WHERE p.policy_id = 'human:' || NEW.target_human_id AND p.revoked_at IS NULL
        AND p.expires_at > NEW.occurred_at AND a.revoked_at IS NULL
        AND a.approved_at <= NEW.occurred_at AND a.expires_at > NEW.occurred_at) > 1
    OR NEW.replaces_id IS NOT (SELECT p.id FROM policy_versions p JOIN policy_approvals a ON a.policy_version_id = p.id
      WHERE p.policy_id = 'human:' || NEW.target_human_id AND p.revoked_at IS NULL
        AND p.expires_at > NEW.occurred_at AND a.revoked_at IS NULL
        AND a.approved_at <= NEW.occurred_at AND a.expires_at > NEW.occurred_at)
  );
END;

CREATE TRIGGER self_policy_action_apply AFTER INSERT ON self_policy_actions BEGIN
  INSERT INTO revocations (target_kind, target_id, human_id, authority_reference, human_session_id, revoked_at)
    SELECT 'policy', CASE WHEN NEW.kind = 'policy_approve' THEN NEW.replaces_id ELSE NEW.target_id END,
      NEW.actor_human_id, 'self-policy-action:' || NEW.id, NEW.actor_session_id, NEW.occurred_at
    WHERE NEW.kind = 'policy_revoke' OR (NEW.kind = 'policy_approve' AND NEW.replaces_id IS NOT NULL);
  INSERT INTO revocations (target_kind, target_id, human_id, authority_reference, human_session_id, revoked_at)
    SELECT 'policy_approval', a.id, NEW.actor_human_id, 'self-policy-action:' || NEW.id,
      NEW.actor_session_id, NEW.occurred_at FROM policy_approvals a
    WHERE a.revoked_at IS NULL AND a.policy_version_id =
      CASE WHEN NEW.kind = 'policy_approve' THEN NEW.replaces_id ELSE NEW.target_id END
      AND NEW.kind IN ('policy_approve', 'policy_revoke');
  INSERT INTO revocations (target_kind, target_id, human_id, authority_reference, human_session_id, revoked_at)
    SELECT 'delegation', d.id, NEW.actor_human_id, 'self-policy-action:' || NEW.id,
      NEW.actor_session_id, NEW.occurred_at FROM delegation_permissions d
    WHERE d.human_id = NEW.target_human_id AND d.revoked_at IS NULL
      AND (NEW.kind = 'policy_approve' OR (NEW.kind = 'policy_revoke'
        AND d.authority_reference = 'self-policy:' || NEW.target_id));
  INSERT INTO policy_versions (id, policy_id, version, content, expires_at)
    SELECT NEW.target_id, 'human:' || NEW.target_human_id,
      coalesce((SELECT max(version) FROM policy_versions WHERE policy_id = 'human:' || NEW.target_human_id), 0) + 1,
      NEW.payload, NEW.expires_at WHERE NEW.kind = 'policy_version_create';
  INSERT INTO delegation_permissions (id, human_id, version, scope, authority_reference, expires_at)
    SELECT 'self-policy:' || p.id, NEW.target_human_id,
      coalesce((SELECT max(version) FROM delegation_permissions WHERE human_id = NEW.target_human_id), 0) + 1,
      json_object('capabilities', json((SELECT json_group_array(json_object(
        'resource', json_extract(r.value, '$.resource'), 'operation', json_extract(r.value, '$.operation')))
        FROM json_each(p.content, '$.rules') r WHERE json_extract(r.value, '$.effect') IN ('Permit', 'RequireApproval')))),
      'self-policy:' || p.id, NEW.expires_at FROM policy_versions p
    WHERE NEW.kind = 'policy_approve' AND p.id = NEW.target_id;
  INSERT INTO policy_approvals (id, policy_version_id, human_id, authority_reference, approved_at, expires_at)
    SELECT NEW.id, NEW.target_id, NEW.actor_human_id, 'self-policy:' || NEW.target_id,
      NEW.occurred_at, NEW.expires_at WHERE NEW.kind = 'policy_approve';
  INSERT INTO audit_events (entity_id, event, occurred_at)
    VALUES (NEW.target_id, 'self_' || NEW.kind, NEW.occurred_at);
END;
