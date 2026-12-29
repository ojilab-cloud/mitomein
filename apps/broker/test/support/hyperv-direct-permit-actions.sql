-- Isolated #190 trial, applied over hyperv-direct-schema.sql; not a product migration.
-- A row records who decided what and when. The permit already fixes the target and
-- period, and the Session fixes the Human, so neither is copied here. No live
-- permission is derived from this table.
CREATE TABLE hyperv_direct_permit_actions (
  id TEXT PRIMARY KEY CHECK (length(id) > 0),
  -- Deferred: a confirmation precedes its permit, and cannot commit without it.
  -- workerd reports that failure as an internal error, so it only backs up direct SQL.
  permit_id TEXT NOT NULL REFERENCES hyperv_direct_permits(id) DEFERRABLE INITIALLY DEFERRED,
  human_session_id TEXT NOT NULL REFERENCES human_sessions(id),
  kind TEXT NOT NULL CHECK (kind IN ('confirm', 'withdraw')),
  occurred_at INTEGER NOT NULL CHECK (occurred_at >= 0),
  confirmation_version TEXT NOT NULL,
  UNIQUE (permit_id, kind),
  CHECK ((kind = 'confirm' AND confirmation_version = 'explicit-direct-read-permit-v1')
    OR (kind = 'withdraw' AND confirmation_version = 'explicit-direct-permit-withdrawal-v1'))
) STRICT, WITHOUT ROWID;
CREATE TRIGGER hyperv_direct_permit_action_insert BEFORE INSERT ON hyperv_direct_permit_actions BEGIN
  -- Also refuses REPLACE, which would otherwise erase the earlier record.
  SELECT RAISE(ABORT, 'direct permit action: target conflict') WHERE EXISTS (
    SELECT 1 FROM hyperv_direct_permit_actions WHERE id = NEW.id OR (permit_id = NEW.permit_id AND kind = NEW.kind));
  SELECT RAISE(ABORT, 'direct permit action: forbidden actor') WHERE (SELECT count(*) FROM humans) != 1 OR NOT EXISTS (
    SELECT 1 FROM human_sessions WHERE id = NEW.human_session_id AND kind = 'console'
      AND revoked_at IS NULL AND expires_at > NEW.occurred_at);
  SELECT RAISE(ABORT, 'direct permit action: target conflict') WHERE NEW.kind = 'confirm' AND EXISTS (
    SELECT 1 FROM hyperv_direct_permits WHERE id = NEW.permit_id);
  -- Registration, link and period are deliberately not required to withdraw.
  SELECT RAISE(ABORT, 'direct permit action: target conflict') WHERE NEW.kind = 'withdraw' AND NOT EXISTS (
    SELECT 1 FROM hyperv_direct_permits p JOIN human_sessions s ON s.human_id = p.human_id
    WHERE p.id = NEW.permit_id AND s.id = NEW.human_session_id AND p.revoked_at IS NULL);
END;
CREATE TRIGGER hyperv_direct_permit_action_apply AFTER INSERT ON hyperv_direct_permit_actions BEGIN
  UPDATE hyperv_direct_permits SET revoked_at = NEW.occurred_at WHERE id = NEW.permit_id AND NEW.kind = 'withdraw';
  INSERT INTO audit_events (entity_id, event, occurred_at)
    VALUES (NEW.id, 'hyperv_direct_permit_' || NEW.kind, NEW.occurred_at);
END;
CREATE TRIGGER hyperv_direct_permit_action_update BEFORE UPDATE ON hyperv_direct_permit_actions BEGIN
  SELECT RAISE(ABORT, 'direct permit action is immutable');
END;
CREATE TRIGGER hyperv_direct_permit_action_delete BEFORE DELETE ON hyperv_direct_permit_actions BEGIN
  SELECT RAISE(ABORT, 'direct permit action is immutable');
END;
-- A permit exists only with its recorded confirmation. That action cannot commit
-- alone, so its actor check and these checks belong to the same transaction.
CREATE TRIGGER hyperv_direct_permit_confirmed BEFORE INSERT ON hyperv_direct_permits BEGIN
  SELECT RAISE(ABORT, 'direct permit action: missing confirmation') WHERE NEW.revoked_at IS NOT NULL OR NOT EXISTS (
    SELECT 1 FROM hyperv_direct_permit_actions a JOIN human_sessions s ON s.id = a.human_session_id
    WHERE a.id = NEW.authority_reference AND a.permit_id = NEW.id AND a.kind = 'confirm'
      AND a.occurred_at = NEW.valid_from AND s.human_id = NEW.human_id);
  SELECT RAISE(ABORT, 'direct permit action: target conflict') WHERE NOT EXISTS (
    SELECT 1 FROM hyperv_guests g JOIN hyperv_hosts h ON h.id = g.host_id
    WHERE g.id = NEW.guest_id AND h.id = NEW.host_id AND h.human_id = NEW.human_id
      AND g.revoked_at IS NULL AND h.revoked_at IS NULL
      AND g.created_at <= NEW.valid_from AND h.created_at <= NEW.valid_from);
  SELECT RAISE(ABORT, 'direct permit action: target conflict') WHERE NOT EXISTS (
    SELECT 1 FROM github_installation_bindings b JOIN github_accounts a ON a.human_id = b.bound_by
    WHERE b.installation_id = NEW.installation_id AND b.organization_id = NEW.organization_id
      AND b.bound_by = NEW.human_id AND b.unbound_at IS NULL AND b.bound_at <= NEW.valid_from
      AND a.linked_github_user_id = a.expected_github_user_id AND a.linked_at <= NEW.valid_from);
END;
CREATE TRIGGER hyperv_direct_permit_withdrawn BEFORE UPDATE ON hyperv_direct_permits BEGIN
  SELECT RAISE(ABORT, 'direct permit action: missing withdrawal') WHERE NOT EXISTS (
    SELECT 1 FROM hyperv_direct_permit_actions a WHERE a.permit_id = OLD.id AND a.kind = 'withdraw'
      AND a.occurred_at = NEW.revoked_at);
END;
