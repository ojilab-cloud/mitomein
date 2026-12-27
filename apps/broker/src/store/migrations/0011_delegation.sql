-- Console mutations are an append-only, atomic record of explicit Human decisions.
CREATE TABLE delegation_proposals (
  id TEXT PRIMARY KEY,
  human_id TEXT NOT NULL REFERENCES humans(id),
  session_id TEXT NOT NULL REFERENCES workload_sessions(id),
  change TEXT NOT NULL CHECK (json_valid(change) AND json_type(change) = 'object'),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL CHECK (expires_at > created_at AND expires_at <= created_at + 900),
  accepted_at INTEGER
) STRICT;
CREATE TABLE delegation_actions (
  id TEXT PRIMARY KEY,
  human_id TEXT NOT NULL REFERENCES humans(id),
  human_session_id TEXT NOT NULL REFERENCES human_sessions(id),
  proposal_id TEXT UNIQUE REFERENCES delegation_proposals(id),
  change TEXT NOT NULL CHECK (json_valid(change) AND json_type(change) = 'object'),
  created_at INTEGER NOT NULL
) STRICT;
CREATE TRIGGER delegation_action_no_update BEFORE UPDATE ON delegation_actions BEGIN
  SELECT RAISE(ABORT, 'delegation action is append only');
END;
CREATE TRIGGER delegation_action_no_delete BEFORE DELETE ON delegation_actions BEGIN
  SELECT RAISE(ABORT, 'delegation action is append only');
END;
CREATE TRIGGER proposal_insert_basis BEFORE INSERT ON delegation_proposals BEGIN
  SELECT RAISE(ABORT, 'delegation: forbidden proposal') WHERE NEW.accepted_at IS NOT NULL OR NOT EXISTS (
    SELECT 1 FROM workload_sessions w JOIN human_sessions h ON h.id = w.human_session_id
    WHERE w.id = NEW.session_id AND h.human_id = NEW.human_id AND h.kind = 'cli'
      AND w.revoked_at IS NULL AND h.revoked_at IS NULL
      AND min(w.expires_at, h.expires_at) > NEW.created_at
  );
END;
CREATE TRIGGER proposal_immutable BEFORE UPDATE ON delegation_proposals BEGIN
  SELECT RAISE(ABORT, 'proposal is immutable') WHERE
    NEW.id IS NOT OLD.id OR NEW.human_id IS NOT OLD.human_id OR NEW.session_id IS NOT OLD.session_id
    OR NEW.change IS NOT OLD.change OR NEW.created_at IS NOT OLD.created_at OR NEW.expires_at IS NOT OLD.expires_at
    OR OLD.accepted_at IS NOT NULL OR NEW.accepted_at IS NULL
    OR NOT EXISTS (SELECT 1 FROM delegation_actions a WHERE a.proposal_id = OLD.id AND a.created_at = NEW.accepted_at);
END;
CREATE TRIGGER proposal_no_delete BEFORE DELETE ON delegation_proposals BEGIN
  SELECT RAISE(ABORT, 'proposal is immutable');
END;
CREATE TRIGGER permission_set_immutable BEFORE UPDATE ON permission_sets BEGIN
  SELECT RAISE(ABORT, 'permission set is immutable') WHERE
    NEW.id IS NOT OLD.id OR NEW.human_id IS NOT OLD.human_id OR NEW.name IS NOT OLD.name
    OR NEW.description IS NOT OLD.description OR NEW.permissions IS NOT OLD.permissions
    OR NEW.created_at IS NOT OLD.created_at OR OLD.retired_at IS NOT NULL OR NEW.retired_at IS NULL;
  SELECT RAISE(ABORT, 'delegation: set still referenced') WHERE EXISTS (
    SELECT 1 FROM delegation_policies p WHERE p.permission_set_id = OLD.id AND p.revoked_at IS NULL
      AND (p.expires_at IS NULL OR p.expires_at > NEW.retired_at)
  );
END;
CREATE TRIGGER permission_set_no_delete BEFORE DELETE ON permission_sets BEGIN
  SELECT RAISE(ABORT, 'permission set is immutable');
END;
CREATE TRIGGER delegation_policy_immutable BEFORE UPDATE ON delegation_policies
WHEN NEW.id IS NOT OLD.id OR NEW.human_id IS NOT OLD.human_id OR NEW.name IS NOT OLD.name
  OR NEW.description IS NOT OLD.description OR NEW.condition IS NOT OLD.condition
  OR NEW.permission_set_id IS NOT OLD.permission_set_id OR NEW.rule IS NOT OLD.rule
  OR NEW.expires_at IS NOT OLD.expires_at OR NEW.max_grant_duration IS NOT OLD.max_grant_duration
  OR NEW.created_at IS NOT OLD.created_at OR OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL
BEGIN SELECT RAISE(ABORT, 'delegation policy is immutable'); END;
CREATE TRIGGER delegation_policy_no_delete BEFORE DELETE ON delegation_policies BEGIN
  SELECT RAISE(ABORT, 'delegation policy is immutable');
END;
CREATE TRIGGER delegation_action_validate BEFORE INSERT ON delegation_actions BEGIN
  SELECT RAISE(ABORT, 'delegation: forbidden actor') WHERE NOT EXISTS (
    SELECT 1 FROM human_sessions WHERE id = NEW.human_session_id AND human_id = NEW.human_id
      AND kind = 'console' AND revoked_at IS NULL AND expires_at > NEW.created_at
  );
  SELECT RAISE(ABORT, 'delegation: proposal conflict') WHERE NEW.proposal_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM delegation_proposals p JOIN workload_sessions w ON w.id = p.session_id
    JOIN human_sessions h ON h.id = w.human_session_id
    WHERE p.id = NEW.proposal_id AND p.human_id = NEW.human_id AND p.accepted_at IS NULL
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
    OR json_type(NEW.change, '$.maxGrantDuration') IS NOT 'integer' OR json_extract(NEW.change, '$.maxGrantDuration') NOT BETWEEN 1 AND 3600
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
      json_extract(NEW.change, '$.expiresAt'), json_extract(NEW.change, '$.maxGrantDuration'), NEW.created_at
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
