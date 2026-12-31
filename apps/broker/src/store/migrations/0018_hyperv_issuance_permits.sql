-- The Human's explicit consent to issue IATs under a permit: a private repository,
-- handing the token to the guest, and up to an hour of validity after withdrawal.
-- 0016 permits were confirmed without it, so they stay unusable for issuance. Both
-- kinds share the permit table, its live view and its withdrawal.
CREATE TABLE hyperv_direct_issuance_confirmations (
  id TEXT PRIMARY KEY CHECK (length(id) > 0),
  -- Deferred: the confirmation precedes its permit, and cannot commit without it.
  permit_id TEXT NOT NULL UNIQUE REFERENCES hyperv_direct_permits(id) DEFERRABLE INITIALLY DEFERRED,
  human_session_id TEXT NOT NULL REFERENCES human_sessions(id),
  occurred_at INTEGER NOT NULL CHECK (occurred_at >= 0),
  confirmation_version TEXT NOT NULL CHECK (confirmation_version = 'explicit-direct-iat-issuance-v2'),
  -- Attempts, not delivered tokens: one that failed or has an unknown result is used up.
  -- No default, so that a limit the Human did not state cannot be recorded.
  max_issuances INTEGER NOT NULL CHECK (max_issuances = 1)
) STRICT, WITHOUT ROWID;
CREATE TRIGGER hyperv_direct_issuance_confirmation_insert BEFORE INSERT ON hyperv_direct_issuance_confirmations BEGIN
  SELECT RAISE(ABORT, 'direct permit action: forbidden actor') WHERE (SELECT count(*) FROM humans) != 1 OR NOT EXISTS (
    SELECT 1 FROM human_sessions WHERE id = NEW.human_session_id AND kind = 'console'
      AND revoked_at IS NULL AND expires_at > NEW.occurred_at);
  -- An existing permit cannot be promoted. Also refuses REPLACE.
  SELECT RAISE(ABORT, 'direct permit action: target conflict') WHERE
    EXISTS (SELECT 1 FROM hyperv_direct_permits WHERE id = NEW.permit_id)
    OR EXISTS (SELECT 1 FROM hyperv_direct_issuance_confirmations WHERE id = NEW.id OR permit_id = NEW.permit_id);
END;
CREATE TRIGGER hyperv_direct_issuance_confirmation_audit AFTER INSERT ON hyperv_direct_issuance_confirmations BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at)
    VALUES (NEW.id, 'hyperv_direct_issuance_permit_confirm', NEW.occurred_at);
END;
CREATE TRIGGER hyperv_direct_issuance_confirmation_update BEFORE UPDATE ON hyperv_direct_issuance_confirmations BEGIN
  SELECT RAISE(ABORT, 'direct permit action is immutable');
END;
CREATE TRIGGER hyperv_direct_issuance_confirmation_delete BEFORE DELETE ON hyperv_direct_issuance_confirmations BEGIN
  SELECT RAISE(ABORT, 'direct permit action is immutable');
END;
-- Same as 0016 except that the one confirmation may be of either kind. Two of them
-- would leave open what the Human agreed to.
DROP TRIGGER hyperv_direct_permit_insert;
CREATE TRIGGER hyperv_direct_permit_insert BEFORE INSERT ON hyperv_direct_permits BEGIN
  SELECT RAISE(ABORT, 'direct permit action: target conflict') WHERE EXISTS (
    SELECT 1 FROM hyperv_direct_permits WHERE id = NEW.id);
  SELECT RAISE(ABORT, 'direct permit action: missing confirmation') WHERE NEW.revoked_at IS NOT NULL
    OR (SELECT count(*) FROM hyperv_direct_permit_actions WHERE permit_id = NEW.id)
      + (SELECT count(*) FROM hyperv_direct_issuance_confirmations WHERE permit_id = NEW.id) != 1
    OR NOT EXISTS (
      SELECT 1 FROM (
        SELECT id, permit_id, human_session_id, occurred_at FROM hyperv_direct_permit_actions WHERE kind = 'confirm'
        UNION ALL SELECT id, permit_id, human_session_id, occurred_at FROM hyperv_direct_issuance_confirmations
      ) a JOIN human_sessions s ON s.id = a.human_session_id
      WHERE a.id = NEW.authority_reference AND a.permit_id = NEW.id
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
-- The only permits an issuer may use. Like hyperv_direct_live, it ignores the period.
-- Nor does it show that the repository is still private: visibility was checked at
-- confirmation only, so an issuer must ask GitHub again right before it issues.
-- Attempts are not recorded here: the issuance ledger must enforce max_issuances.
CREATE VIEW hyperv_direct_issuable AS
SELECT l.*, c.max_issuances FROM hyperv_direct_live l
JOIN hyperv_direct_issuance_confirmations c ON c.permit_id = l.id AND c.id = l.authority_reference;
