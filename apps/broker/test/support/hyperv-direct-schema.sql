-- Isolated #128 issuance trial only; deliberately not a product migration.
-- Permits come from migration 0016 and the ledger from 0019, but the trial issues only
-- on the marks below, and the product ledger never reads them.
-- Permits created as fixtures of this trial. A product confirmation leaves no row, and
-- a row must precede its permit in one transaction: no existing permit can be adopted,
-- and the deferred key refuses an ID reserved for a later one.
CREATE TABLE hyperv_direct_trial_permits (
  permit_id TEXT PRIMARY KEY REFERENCES hyperv_direct_permits(id) DEFERRABLE INITIALLY DEFERRED
) STRICT, WITHOUT ROWID;
CREATE TRIGGER hyperv_direct_trial_permit_insert BEFORE INSERT ON hyperv_direct_trial_permits BEGIN
  SELECT RAISE(ABORT, 'existing permit cannot become a trial basis') WHERE EXISTS (
    SELECT 1 FROM hyperv_direct_permits WHERE id = NEW.permit_id);
END;
CREATE TRIGGER hyperv_direct_trial_permit_update BEFORE UPDATE ON hyperv_direct_trial_permits BEGIN
  SELECT RAISE(ABORT, 'existing permit cannot become a trial basis');
END;
-- The trial repeats issuance under one permit, so it has no limit of its own and must
-- drop the product's, which refuses any permit without consent to issue.
CREATE VIEW hyperv_direct_trial_live AS
SELECT l.*, 1000000 AS max_issuances FROM hyperv_direct_live l JOIN hyperv_direct_trial_permits t ON t.permit_id = l.id;
DROP TRIGGER hyperv_direct_claim_limit;
