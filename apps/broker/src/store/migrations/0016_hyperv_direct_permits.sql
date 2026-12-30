-- The Human's explicit read permission for one registered guest and one repository.
-- A permit alone issues nothing, and connecting issuance later must not adopt permits
-- confirmed before it: that needs a new confirmation version. The scope is fixed by
-- the confirmation version, so there is no column that could widen it.
CREATE TABLE hyperv_direct_permits (
  id TEXT PRIMARY KEY CHECK (length(id) > 0),
  human_id TEXT NOT NULL REFERENCES humans(id),
  host_id TEXT NOT NULL REFERENCES hyperv_hosts(id),
  guest_id TEXT NOT NULL REFERENCES hyperv_guests(id),
  organization_id INTEGER NOT NULL CHECK (organization_id > 0),
  installation_id INTEGER NOT NULL CHECK (installation_id > 0),
  repository_id INTEGER NOT NULL CHECK (repository_id > 0),
  -- The GitHub link as confirmed. Unlink rows are immutable and undeletable (0010),
  -- so their count tells a relink of the same user from the confirmed link.
  binding_id TEXT NOT NULL REFERENCES github_installation_bindings(id),
  github_user_id INTEGER NOT NULL CHECK (github_user_id > 0),
  unlink_count INTEGER NOT NULL CHECK (unlink_count >= 0),
  valid_from INTEGER NOT NULL CHECK (valid_from >= 0),
  valid_until INTEGER NOT NULL CHECK (valid_until > valid_from AND valid_until - valid_from <= 3600),
  max_ttl INTEGER NOT NULL CHECK (max_ttl BETWEEN 1 AND 3600),
  authority_reference TEXT NOT NULL CHECK (length(authority_reference) > 0),
  revoked_at INTEGER CHECK (revoked_at >= 0)
) STRICT, WITHOUT ROWID;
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
CREATE TRIGGER hyperv_direct_permit_insert BEFORE INSERT ON hyperv_direct_permits BEGIN
  SELECT RAISE(ABORT, 'direct permit action: target conflict') WHERE EXISTS (
    SELECT 1 FROM hyperv_direct_permits WHERE id = NEW.id);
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
    WHERE b.id = NEW.binding_id AND b.installation_id = NEW.installation_id AND b.organization_id = NEW.organization_id
      AND b.bound_by = NEW.human_id AND b.unbound_at IS NULL AND b.bound_at <= NEW.valid_from
      AND a.linked_github_user_id = NEW.github_user_id AND a.linked_at <= NEW.valid_from)
    OR NEW.unlink_count IS NOT (SELECT count(*) FROM github_identity_unlinks WHERE human_id = NEW.human_id);
END;
CREATE TRIGGER hyperv_direct_permit_update BEFORE UPDATE ON hyperv_direct_permits BEGIN
  SELECT RAISE(ABORT, 'direct permit is immutable except withdrawal') WHERE
    NEW.id IS NOT OLD.id OR NEW.human_id IS NOT OLD.human_id OR NEW.host_id IS NOT OLD.host_id
    OR NEW.guest_id IS NOT OLD.guest_id OR NEW.organization_id IS NOT OLD.organization_id
    OR NEW.installation_id IS NOT OLD.installation_id OR NEW.repository_id IS NOT OLD.repository_id
    OR NEW.binding_id IS NOT OLD.binding_id OR NEW.github_user_id IS NOT OLD.github_user_id
    OR NEW.unlink_count IS NOT OLD.unlink_count
    OR NEW.valid_from IS NOT OLD.valid_from OR NEW.valid_until IS NOT OLD.valid_until
    OR NEW.max_ttl IS NOT OLD.max_ttl OR NEW.authority_reference IS NOT OLD.authority_reference
    OR OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL;
  SELECT RAISE(ABORT, 'direct permit action: missing withdrawal') WHERE NOT EXISTS (
    SELECT 1 FROM hyperv_direct_permit_actions a WHERE a.permit_id = OLD.id AND a.kind = 'withdraw'
      AND a.occurred_at = NEW.revoked_at);
END;
CREATE TRIGGER hyperv_direct_permit_delete BEFORE DELETE ON hyperv_direct_permits BEGIN
  SELECT RAISE(ABORT, 'direct permit cannot be deleted');
END;
-- Permits whose registrations and confirmed link still hold, whatever their period.
-- Leaving this view is final: removal, unbinding, unlinking and withdrawal cannot be
-- undone, so linking the same user or organization again does not bring one back.
CREATE VIEW hyperv_direct_live AS
SELECT p.* FROM hyperv_direct_permits p
JOIN hyperv_guests g ON g.id = p.guest_id AND g.host_id = p.host_id AND g.revoked_at IS NULL
JOIN hyperv_hosts h ON h.id = p.host_id AND h.human_id = p.human_id AND h.revoked_at IS NULL
JOIN github_installation_bindings b ON b.id = p.binding_id AND b.installation_id = p.installation_id
  AND b.organization_id = p.organization_id AND b.bound_by = p.human_id AND b.unbound_at IS NULL
JOIN github_accounts a ON a.human_id = p.human_id AND a.linked_github_user_id = p.github_user_id
WHERE p.revoked_at IS NULL AND (SELECT count(*) FROM humans) = 1
  AND p.unlink_count = (SELECT count(*) FROM github_identity_unlinks u WHERE u.human_id = p.human_id);
