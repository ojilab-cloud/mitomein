-- Permission sets are templates, not delegation or approval records. An empty final version is a tombstone.
CREATE TABLE permission_sets (
  provider TEXT NOT NULL CHECK (provider = 'github'),
  name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 63 AND name GLOB '[a-z]*' AND name NOT GLOB '*[^a-z0-9-]*'),
  version INTEGER NOT NULL CHECK (version > 0),
  permissions TEXT NOT NULL CHECK (json_valid(permissions) AND json_type(permissions) = 'array'),
  actor_session_id TEXT REFERENCES human_sessions(id),
  created_at INTEGER NOT NULL,
  PRIMARY KEY(provider, name, version)
) STRICT;
INSERT INTO permission_sets VALUES
  ('github', 'repository-reader', 1, '["metadata:read","contents:read"]', NULL, 0),
  ('github', 'repository-writer', 1, '["metadata:read","contents:write"]', NULL, 0),
  ('github', 'pull-request-manager', 1, '["metadata:read","contents:read","pull_requests:read","pull_requests:write"]', NULL, 0),
  ('github', 'issue-manager', 1, '["metadata:read","issues:read","issues:write"]', NULL, 0),
  ('github', 'actions-operator', 1, '["metadata:read","actions:read","actions:write","checks:read","statuses:read"]', NULL, 0),
  ('github', 'workflow-editor', 1, '["workflows:write"]', NULL, 0),
  ('github', 'developer', 1, '["metadata:read","contents:read","contents:write","pull_requests:read","pull_requests:write","issues:read","issues:write","actions:read","actions:write","checks:read","statuses:read"]', NULL, 0);
CREATE TRIGGER permission_set_no_update BEFORE UPDATE ON permission_sets BEGIN
  SELECT RAISE(ABORT, 'immutable permission set');
END;
CREATE TRIGGER permission_set_no_delete BEFORE DELETE ON permission_sets BEGIN
  SELECT RAISE(ABORT, 'immutable permission set');
END;
CREATE TRIGGER permission_set_create BEFORE INSERT ON permission_sets BEGIN
  SELECT RAISE(ABORT, 'authority actor forbidden') WHERE (SELECT count(*) FROM humans) <> 1
    OR NOT EXISTS (SELECT 1 FROM human_sessions WHERE id = NEW.actor_session_id AND kind = 'console'
      AND revoked_at IS NULL AND expires_at > NEW.created_at);
  SELECT RAISE(ABORT, 'preset conflict') WHERE NEW.version <> 1 + coalesce((SELECT max(version) FROM permission_sets
    WHERE provider = NEW.provider AND name = NEW.name), 0)
    OR EXISTS (SELECT 1 FROM permission_sets WHERE provider = NEW.provider AND name = NEW.name
      AND (actor_session_id IS NULL OR json_array_length(permissions) = 0));
END;
CREATE TABLE permission_set_proposals (
  human_id TEXT NOT NULL REFERENCES humans(id),
  name TEXT NOT NULL,
  payload TEXT NOT NULL CHECK (json_valid(payload)),
  expires_at INTEGER NOT NULL,
  PRIMARY KEY(human_id, name)
) STRICT;
CREATE TRIGGER permission_set_applied AFTER INSERT ON permission_sets BEGIN
  DELETE FROM permission_set_proposals WHERE name = NEW.name;
END;

-- Preserve the self-policy guards from 0012 and admit only references whose operations are present in the frozen rules.
DROP TRIGGER self_policy_action_validate;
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
      ('delegator', 'principalSet', 'validFrom', 'maxGrantDuration', 'rules', 'presetBindings'))
    OR EXISTS (SELECT 1 FROM json_each(NEW.payload, '$.rules') r WHERE r.type <> 'object'
      OR json_type(r.value, '$.resource') IS NOT 'text' OR length(json_extract(r.value, '$.resource')) = 0
      OR json_type(r.value, '$.operation') IS NOT 'text' OR length(json_extract(r.value, '$.operation')) = 0
      OR json_extract(r.value, '$.effect') IS NULL
      OR json_extract(r.value, '$.effect') NOT IN ('Permit', 'Deny', 'RequireApproval')
      OR EXISTS (SELECT 1 FROM json_each(r.value) WHERE key NOT IN ('resource', 'operation', 'effect')))
  );
  SELECT RAISE(ABORT, 'invalid preset binding') WHERE json_type(NEW.payload, '$.presetBindings') <> 'array'
    OR EXISTS (SELECT 1 FROM json_each(NEW.payload, '$.presetBindings') b WHERE NOT EXISTS (
      SELECT 1 FROM permission_sets p WHERE p.provider = json_extract(b.value, '$.provider')
        AND p.name = json_extract(b.value, '$.name') AND p.version = json_extract(b.value, '$.version')
        AND json_array_length(p.permissions) > 0 AND NOT EXISTS (
          SELECT 1 FROM json_each(p.permissions) op WHERE NOT EXISTS (
            SELECT 1 FROM json_each(NEW.payload, '$.rules') r
            WHERE json_extract(r.value, '$.resource') = json_extract(b.value, '$.resource')
              AND json_extract(r.value, '$.effect') = json_extract(b.value, '$.effect')
              AND json_extract(r.value, '$.operation') = p.provider || ':' || op.value))));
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
