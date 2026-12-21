-- Explicit deployment-wide authority. No Human or session is automatically enrolled.
CREATE TABLE administrators (
  id TEXT PRIMARY KEY CHECK (length(id) = 43 AND id NOT GLOB '*[^A-Za-z0-9_-]*'),
  human_id TEXT NOT NULL REFERENCES humans(id),
  granted_by_action_id TEXT REFERENCES authority_actions(id),
  authority_reference TEXT NOT NULL CHECK (length(authority_reference) > 0),
  granted_at INTEGER NOT NULL,
  revoked_at INTEGER,
  revoked_by_action_id TEXT REFERENCES authority_actions(id),
  CHECK ((revoked_at IS NULL) = (revoked_by_action_id IS NULL)),
  CHECK (revoked_at IS NULL OR revoked_at >= granted_at)
) STRICT;
CREATE UNIQUE INDEX administrators_live_human ON administrators(human_id) WHERE revoked_at IS NULL;

-- IDs for newly created basis rows are target_id; approvals use the action ID.
-- payload is the delegation scope or Policy content, and {} for other operations.
CREATE TABLE authority_actions (
  id TEXT PRIMARY KEY CHECK (length(id) = 43 AND id NOT GLOB '*[^A-Za-z0-9_-]*'),
  kind TEXT NOT NULL CHECK (kind IN ('delegation_set', 'delegation_revoke', 'policy_version_create',
    'policy_approve', 'policy_revoke', 'administrator_grant', 'administrator_revoke')),
  actor_human_id TEXT NOT NULL REFERENCES humans(id),
  actor_administrator_id TEXT NOT NULL REFERENCES administrators(id),
  actor_session_id TEXT NOT NULL REFERENCES human_sessions(id),
  target_human_id TEXT NOT NULL REFERENCES humans(id),
  target_id TEXT NOT NULL CHECK (length(target_id) > 0),
  replaces_id TEXT,
  payload TEXT NOT NULL CHECK (json_valid(payload) AND json_type(payload) = 'object'),
  expires_at INTEGER,
  occurred_at INTEGER NOT NULL
) STRICT;
CREATE INDEX authority_actions_recent ON authority_actions(occurred_at DESC, id);
CREATE TRIGGER authority_action_no_update BEFORE UPDATE ON authority_actions BEGIN
  SELECT RAISE(ABORT, 'authority action is append only');
END;
CREATE TRIGGER authority_action_no_delete BEFORE DELETE ON authority_actions BEGIN
  SELECT RAISE(ABORT, 'authority action is append only');
END;
CREATE TRIGGER administrator_insert_basis BEFORE INSERT ON administrators BEGIN
  SELECT RAISE(ABORT, 'invalid administrator bootstrap') WHERE NEW.granted_by_action_id IS NULL AND (
    EXISTS (SELECT 1 FROM administrators WHERE revoked_at IS NULL)
    OR NEW.authority_reference NOT GLOB 'bootstrap:?*' OR NEW.revoked_at IS NOT NULL
  );
  SELECT RAISE(ABORT, 'administrator grant action mismatch') WHERE NEW.granted_by_action_id IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM authority_actions a WHERE a.id = NEW.granted_by_action_id
      AND a.kind = 'administrator_grant' AND a.target_id = NEW.id AND a.target_human_id = NEW.human_id
      AND NEW.authority_reference = 'authority-action:' || a.id AND NEW.granted_at = a.occurred_at
      AND NEW.revoked_at IS NULL);
END;
CREATE TRIGGER administrator_immutable BEFORE UPDATE ON administrators BEGIN
  SELECT RAISE(ABORT, 'administrator is immutable') WHERE NEW.id IS NOT OLD.id
    OR NEW.human_id IS NOT OLD.human_id OR NEW.granted_by_action_id IS NOT OLD.granted_by_action_id
    OR NEW.authority_reference IS NOT OLD.authority_reference OR NEW.granted_at IS NOT OLD.granted_at
    OR OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL
    OR NOT EXISTS (SELECT 1 FROM authority_actions a WHERE a.id = NEW.revoked_by_action_id
      AND a.kind = 'administrator_revoke' AND a.target_id = OLD.id
      AND a.target_human_id = OLD.human_id AND a.occurred_at = NEW.revoked_at);
END;
CREATE TRIGGER administrator_no_delete BEFORE DELETE ON administrators BEGIN
  SELECT RAISE(ABORT, 'administrator is immutable');
END;

CREATE TRIGGER authority_action_validate BEFORE INSERT ON authority_actions BEGIN
  SELECT RAISE(ABORT, 'authority actor forbidden') WHERE NOT EXISTS (
    SELECT 1 FROM administrators a JOIN human_sessions s ON s.human_id = a.human_id
    WHERE a.id = NEW.actor_administrator_id AND a.human_id = NEW.actor_human_id
      AND a.revoked_at IS NULL AND a.granted_at <= NEW.occurred_at
      AND s.id = NEW.actor_session_id AND s.kind = 'console'
      AND s.revoked_at IS NULL AND s.expires_at > NEW.occurred_at
  );
  SELECT RAISE(ABORT, 'unexpected authority action fields') WHERE
    (NEW.kind NOT IN ('delegation_set', 'policy_approve') AND NEW.replaces_id IS NOT NULL)
    OR (NEW.kind NOT IN ('delegation_set', 'policy_version_create', 'policy_approve') AND NEW.expires_at IS NOT NULL)
    OR (NEW.kind NOT IN ('delegation_set', 'policy_version_create') AND NEW.payload <> '{}');
  SELECT RAISE(ABORT, 'authority expiry required') WHERE
    NEW.kind IN ('delegation_set', 'policy_version_create', 'policy_approve')
    AND (NEW.expires_at IS NULL OR NEW.expires_at <= NEW.occurred_at);
  SELECT RAISE(ABORT, 'delegation scope invalid') WHERE NEW.kind = 'delegation_set' AND (
    json_type(NEW.payload, '$.capabilities') IS NOT 'array'
    OR EXISTS (SELECT 1 FROM json_each(NEW.payload) WHERE key <> 'capabilities')
    OR EXISTS (SELECT 1 FROM json_each(NEW.payload, '$.capabilities') c WHERE c.type <> 'object'
      OR json_type(c.value, '$.resource') IS NOT 'text' OR length(json_extract(c.value, '$.resource')) = 0
      OR json_type(c.value, '$.operation') IS NOT 'text' OR length(json_extract(c.value, '$.operation')) = 0
      OR EXISTS (SELECT 1 FROM json_each(c.value) WHERE key NOT IN ('resource', 'operation')))
  );
  SELECT RAISE(ABORT, 'delegation replacement conflict') WHERE NEW.kind = 'delegation_set' AND (
    (SELECT count(*) FROM delegation_permissions WHERE human_id = NEW.target_human_id
      AND revoked_at IS NULL AND expires_at > NEW.occurred_at) > 1
    OR NEW.replaces_id IS NOT (SELECT id FROM delegation_permissions WHERE human_id = NEW.target_human_id
      AND revoked_at IS NULL AND expires_at > NEW.occurred_at)
  );
  SELECT RAISE(ABORT, 'delegation target conflict') WHERE NEW.kind = 'delegation_revoke' AND NOT EXISTS (
    SELECT 1 FROM delegation_permissions WHERE id = NEW.target_id AND human_id = NEW.target_human_id
      AND revoked_at IS NULL
  );
  SELECT RAISE(ABORT, 'policy content invalid') WHERE NEW.kind = 'policy_version_create' AND (
    json_extract(NEW.payload, '$.delegator') IS NOT NEW.target_human_id
    OR json_extract(NEW.payload, '$.principalSet.kind') IS NOT 'delegator-cli-workloads'
    OR json_type(NEW.payload, '$.principalSet') IS NOT 'object'
    OR EXISTS (SELECT 1 FROM json_each(NEW.payload, '$.principalSet') WHERE key <> 'kind')
    OR json_type(NEW.payload, '$.validFrom') IS NOT 'integer'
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
      AND json_extract(p.content, '$.delegator') = NEW.target_human_id
      AND (NEW.kind = 'policy_revoke' OR (p.expires_at > NEW.occurred_at AND p.expires_at = NEW.expires_at
        AND NOT EXISTS (SELECT 1 FROM policy_approvals WHERE policy_version_id = p.id)))
  );
  SELECT RAISE(ABORT, 'policy replacement conflict') WHERE NEW.kind = 'policy_approve' AND (
    (SELECT count(*) FROM policy_versions p WHERE p.policy_id =
      (SELECT policy_id FROM policy_versions WHERE id = NEW.target_id)
      AND p.revoked_at IS NULL AND p.expires_at > NEW.occurred_at AND EXISTS (
        SELECT 1 FROM policy_approvals a WHERE a.policy_version_id = p.id AND a.revoked_at IS NULL
          AND a.approved_at <= NEW.occurred_at AND a.expires_at > NEW.occurred_at)) > 1
    OR NEW.replaces_id IS NOT (SELECT p.id FROM policy_versions p WHERE p.policy_id =
      (SELECT policy_id FROM policy_versions WHERE id = NEW.target_id)
      AND p.revoked_at IS NULL AND p.expires_at > NEW.occurred_at AND EXISTS (
        SELECT 1 FROM policy_approvals a WHERE a.policy_version_id = p.id AND a.revoked_at IS NULL
          AND a.approved_at <= NEW.occurred_at AND a.expires_at > NEW.occurred_at))
  );
  SELECT RAISE(ABORT, 'policy exceeds delegation authority') WHERE NEW.kind = 'policy_approve' AND (
    (SELECT count(*) FROM delegation_permissions WHERE human_id = NEW.target_human_id
      AND revoked_at IS NULL AND expires_at > NEW.occurred_at) <> 1
    OR EXISTS (SELECT 1 FROM policy_versions p, json_each(p.content, '$.rules') r
      WHERE p.id = NEW.target_id AND json_extract(r.value, '$.effect') IN ('Permit', 'RequireApproval')
      AND NOT EXISTS (SELECT 1 FROM delegation_permissions d, json_each(d.scope, '$.capabilities') c
        WHERE d.human_id = NEW.target_human_id AND d.revoked_at IS NULL AND d.expires_at > NEW.occurred_at
          AND json_extract(c.value, '$.resource') = json_extract(r.value, '$.resource')
          AND json_extract(c.value, '$.operation') = json_extract(r.value, '$.operation')))
  );
  SELECT RAISE(ABORT, 'administrator target conflict') WHERE NEW.kind = 'administrator_grant' AND EXISTS (
    SELECT 1 FROM administrators WHERE human_id = NEW.target_human_id AND revoked_at IS NULL
  );
  SELECT RAISE(ABORT, 'administrator target conflict') WHERE NEW.kind = 'administrator_revoke' AND (
    NOT EXISTS (SELECT 1 FROM administrators WHERE id = NEW.target_id
      AND human_id = NEW.target_human_id AND revoked_at IS NULL)
    OR (SELECT count(*) FROM administrators WHERE revoked_at IS NULL) <= 1
  );
END;

CREATE TRIGGER authority_action_apply AFTER INSERT ON authority_actions BEGIN
  INSERT INTO revocations (target_kind, target_id, human_id, authority_reference, human_session_id, revoked_at)
    SELECT CASE WHEN NEW.kind IN ('delegation_set', 'delegation_revoke') THEN 'delegation' ELSE 'policy' END,
      CASE WHEN NEW.kind IN ('delegation_set', 'policy_approve') THEN NEW.replaces_id ELSE NEW.target_id END,
      NEW.actor_human_id, 'administrator:' || NEW.actor_administrator_id, NEW.actor_session_id, NEW.occurred_at
    WHERE NEW.kind IN ('delegation_revoke', 'policy_revoke')
      OR (NEW.kind IN ('delegation_set', 'policy_approve') AND NEW.replaces_id IS NOT NULL);
  INSERT INTO delegation_permissions (id, human_id, version, scope, authority_reference, expires_at)
    SELECT NEW.target_id, NEW.target_human_id,
      coalesce((SELECT max(version) FROM delegation_permissions WHERE human_id = NEW.target_human_id), 0) + 1,
      NEW.payload, 'administrator:' || NEW.actor_administrator_id, NEW.expires_at WHERE NEW.kind = 'delegation_set';
  INSERT INTO policy_versions (id, policy_id, version, content, expires_at)
    SELECT NEW.target_id, 'human:' || NEW.target_human_id,
      coalesce((SELECT max(version) FROM policy_versions WHERE policy_id = 'human:' || NEW.target_human_id), 0) + 1,
      NEW.payload, NEW.expires_at WHERE NEW.kind = 'policy_version_create';
  INSERT INTO policy_approvals (id, policy_version_id, human_id, authority_reference, approved_at, expires_at)
    SELECT NEW.id, NEW.target_id, NEW.actor_human_id, 'administrator:' || NEW.actor_administrator_id,
      NEW.occurred_at, NEW.expires_at WHERE NEW.kind = 'policy_approve';
  INSERT INTO administrators (id, human_id, granted_by_action_id, authority_reference, granted_at)
    SELECT NEW.target_id, NEW.target_human_id, NEW.id, 'authority-action:' || NEW.id, NEW.occurred_at
    WHERE NEW.kind = 'administrator_grant';
  UPDATE administrators SET revoked_at = NEW.occurred_at, revoked_by_action_id = NEW.id
    WHERE NEW.kind = 'administrator_revoke' AND id = NEW.target_id;
  SELECT RAISE(ABORT, 'ambiguous delegation authority') WHERE (
    SELECT count(*) FROM delegation_permissions WHERE human_id = NEW.target_human_id
      AND revoked_at IS NULL AND expires_at > NEW.occurred_at) > 1;
  SELECT RAISE(ABORT, 'ambiguous approved policy') WHERE EXISTS (
    SELECT p.policy_id FROM policy_versions p JOIN policy_approvals a ON a.policy_version_id = p.id
    WHERE p.policy_id = (SELECT policy_id FROM policy_versions WHERE id = NEW.target_id)
      AND p.revoked_at IS NULL AND p.expires_at > NEW.occurred_at AND a.revoked_at IS NULL
      AND a.approved_at <= NEW.occurred_at AND a.expires_at > NEW.occurred_at
    GROUP BY p.policy_id HAVING count(*) > 1
  );
  INSERT INTO audit_events (entity_id, event, occurred_at)
    VALUES (NEW.target_id, 'authority_' || NEW.kind, NEW.occurred_at);
END;
