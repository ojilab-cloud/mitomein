-- Provider values are never persisted, including hashes (H8 remains undecided).
ALTER TABLE issuances ADD COLUMN provider_result_at INTEGER;
ALTER TABLE issuances ADD COLUMN withheld_reason TEXT
  CHECK (withheld_reason IN ('scope-mismatch', 'expiry-out-of-range', 'basis-changed'));
ALTER TABLE issuances ADD COLUMN withheld_at INTEGER;
ALTER TABLE issuances ADD COLUMN revocation_actor TEXT CHECK (revocation_actor IN ('broker', 'recipient'));
ALTER TABLE issuances ADD COLUMN revocation_updated_at INTEGER;

CREATE TRIGGER issuance_tracking_insert BEFORE INSERT ON issuances
WHEN NEW.provider_expires_at IS NOT NULL OR NEW.provider_result_at IS NOT NULL
  OR NEW.delivered_at IS NOT NULL OR NEW.withheld_reason IS NOT NULL OR NEW.withheld_at IS NOT NULL
  OR NEW.revocation_state != 'not_requested' OR NEW.revocation_actor IS NOT NULL
  OR NEW.revocation_updated_at IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'must claim without results'); END;
CREATE TRIGGER issuance_no_delete BEFORE DELETE ON issuances
BEGIN SELECT RAISE(ABORT, 'issuance is immutable'); END;
CREATE TRIGGER issuance_identity_immutable BEFORE UPDATE ON issuances
WHEN NEW.id IS NOT OLD.id OR NEW.grant_id IS NOT OLD.grant_id
  OR NEW.acquisition_id IS NOT OLD.acquisition_id OR NEW.claimed_at IS NOT OLD.claimed_at
  OR (OLD.provider_expires_at IS NOT NULL AND NEW.provider_expires_at IS NOT OLD.provider_expires_at)
  OR (OLD.provider_result_at IS NOT NULL AND NEW.provider_result_at IS NOT OLD.provider_result_at)
  OR (OLD.withheld_reason IS NOT NULL AND NEW.withheld_reason IS NOT OLD.withheld_reason)
  OR (OLD.withheld_at IS NOT NULL AND NEW.withheld_at IS NOT OLD.withheld_at)
  OR (OLD.delivered_at IS NOT NULL AND NEW.delivered_at IS NOT OLD.delivered_at)
BEGIN SELECT RAISE(ABORT, 'issuance is immutable'); END;
CREATE TRIGGER issuance_state_transition BEFORE UPDATE OF state ON issuances
WHEN NOT ((OLD.state = 'claimed' AND NEW.state IN ('issued', 'unknown', 'failed'))
  OR (OLD.state = 'issued' AND NEW.state = 'delivered'
    AND OLD.withheld_reason IS NULL AND NEW.withheld_reason IS NULL
    AND OLD.revocation_state = 'not_requested' AND NEW.revocation_state = 'not_requested'))
BEGIN SELECT RAISE(ABORT, 'invalid issuance transition'); END;
CREATE TRIGGER issuance_result_fields BEFORE UPDATE ON issuances
WHEN (NEW.provider_result_at IS NOT OLD.provider_result_at AND NOT (
    OLD.state = 'claimed' AND NEW.state IN ('issued', 'unknown', 'failed') AND NEW.provider_result_at IS NOT NULL))
  OR (NEW.provider_expires_at IS NOT OLD.provider_expires_at AND NOT (
    OLD.state = 'claimed' AND NEW.state = 'issued' AND NEW.provider_expires_at IS NOT NULL))
  OR (OLD.state = 'claimed' AND NEW.state IN ('issued', 'unknown', 'failed') AND (
    NEW.provider_result_at IS NULL OR (NEW.state = 'issued' AND NEW.provider_expires_at IS NULL)
    OR (NEW.state != 'issued' AND NEW.provider_expires_at IS NOT NULL)))
  OR (NEW.delivered_at IS NOT OLD.delivered_at AND NOT (
    OLD.state = 'issued' AND NEW.state = 'delivered' AND NEW.delivered_at IS NOT NULL))
  OR (NEW.state = 'delivered' AND NEW.delivered_at IS NULL)
BEGIN SELECT RAISE(ABORT, 'invalid issuance result fields'); END;
CREATE TRIGGER issuance_withhold BEFORE UPDATE ON issuances
WHEN (NEW.withheld_reason IS NOT OLD.withheld_reason OR NEW.withheld_at IS NOT OLD.withheld_at)
  AND NOT (OLD.state = 'issued' AND NEW.state = 'issued' AND OLD.withheld_reason IS NULL
    AND OLD.withheld_at IS NULL AND NEW.withheld_reason IS NOT NULL AND NEW.withheld_at IS NOT NULL)
BEGIN SELECT RAISE(ABORT, 'invalid withholding'); END;
CREATE TRIGGER issuance_revocation_transition BEFORE UPDATE OF revocation_state ON issuances
WHEN NOT (OLD.state IN ('issued', 'delivered') AND NEW.state = OLD.state AND (
    (OLD.revocation_state IN ('not_requested', 'failed', 'unknown') AND NEW.revocation_state = 'requested')
    OR (OLD.revocation_state = 'requested' AND NEW.revocation_state IN ('confirmed', 'failed', 'unknown')))
  AND NEW.revocation_actor IS NOT NULL AND NEW.revocation_updated_at IS NOT NULL
  AND (NEW.revocation_actor = 'broker' OR OLD.state = 'delivered'))
BEGIN SELECT RAISE(ABORT, 'invalid revocation transition'); END;
CREATE TRIGGER issuance_revocation_fields BEFORE UPDATE ON issuances
WHEN (NEW.revocation_actor IS NOT OLD.revocation_actor OR NEW.revocation_updated_at IS NOT OLD.revocation_updated_at)
  AND NEW.revocation_state = OLD.revocation_state
BEGIN SELECT RAISE(ABORT, 'invalid revocation fields'); END;

CREATE TRIGGER provider_result_audit AFTER UPDATE OF state ON issuances
WHEN OLD.state = 'claimed' AND NEW.state IN ('issued', 'unknown', 'failed') BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at)
    VALUES (NEW.id, CASE NEW.state WHEN 'issued' THEN 'issued'
      WHEN 'unknown' THEN 'issuance_unknown' ELSE 'issuance_failed' END, NEW.provider_result_at);
END;
CREATE TRIGGER withheld_audit AFTER UPDATE OF withheld_reason ON issuances
WHEN OLD.withheld_reason IS NULL AND NEW.withheld_reason IS NOT NULL BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'withheld', NEW.withheld_at);
END;
CREATE TRIGGER revocation_result_audit AFTER UPDATE OF revocation_state ON issuances BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at)
    VALUES (NEW.id, 'revocation_' || NEW.revocation_state, NEW.revocation_updated_at);
END;
