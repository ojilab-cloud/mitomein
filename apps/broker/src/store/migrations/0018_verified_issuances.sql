-- Issuances by a verifier of Delegation Assertions. Additive only, and separate from the MVP
-- grants and issuances. No credential, proof, signature or assertion is stored.
--
-- One row per presentation that may start issuing. The presentation is copied, not referenced:
-- its replay record is deleted after it expires, and this row must stay. rprv and integration
-- are opaque here, so this schema cannot tell whether the integration is still valid. Only
-- VerifiedIssuanceStore may write, because it checks that in the same statement.
CREATE TABLE verified_issuances (
  id TEXT PRIMARY KEY CHECK (id != ''),
  audience TEXT NOT NULL,
  presenter_key_thumbprint TEXT NOT NULL,
  nonce TEXT NOT NULL,
  delegator_issuer TEXT NOT NULL,
  delegator_subject TEXT NOT NULL,
  delegatee_issuer TEXT NOT NULL,
  delegatee_subject TEXT NOT NULL,
  rprv TEXT NOT NULL,
  integration TEXT NOT NULL CHECK (integration != ''),
  -- Each effective permission with the Delegation relied on and whether approval was required.
  grounds TEXT NOT NULL CHECK (json_valid(grounds) AND json_type(grounds) = 'array' AND json_array_length(grounds) > 0),
  -- The latest Provider expiry to accept.
  not_after INTEGER NOT NULL,
  claimed_at INTEGER NOT NULL CHECK (claimed_at >= 0 AND claimed_at < not_after),
  UNIQUE (audience, presenter_key_thumbprint, nonce)
) STRICT, WITHOUT ROWID;

-- What became of it, at most once per step. A claim without a result may have issued.
CREATE TABLE verified_issuance_events (
  issuance_id TEXT NOT NULL REFERENCES verified_issuances(id),
  step TEXT NOT NULL,
  outcome TEXT NOT NULL,
  occurred_at INTEGER NOT NULL CHECK (occurred_at >= 0),
  provider_expires_at INTEGER,
  PRIMARY KEY (issuance_id, step),
  -- Delivering and withholding are the same step, so they exclude each other.
  CHECK (CASE step WHEN 'result' THEN outcome IN ('issued', 'unknown', 'failed')
    WHEN 'handover' THEN outcome IN ('delivered', 'scope-mismatch', 'expiry-out-of-range', 'basis-changed')
    WHEN 'revocation_request' THEN outcome = 'requested'
    WHEN 'revocation_result' THEN outcome IN ('confirmed', 'unknown', 'failed') ELSE 0 END),
  CHECK ((outcome = 'issued') = (provider_expires_at IS NOT NULL))
) STRICT, WITHOUT ROWID;

-- IGNORE inserts nothing. Checking for an existing row also stops REPLACE, which would
-- delete it without firing the DELETE triggers.
CREATE TRIGGER verified_issuance_insert BEFORE INSERT ON verified_issuances
WHEN EXISTS (SELECT 1 FROM verified_issuances WHERE id = NEW.id
    OR (audience = NEW.audience AND presenter_key_thumbprint = NEW.presenter_key_thumbprint AND nonce = NEW.nonce))
  OR NOT EXISTS (SELECT 1 FROM presentation_replays WHERE audience = NEW.audience
    AND presenter_key_thumbprint = NEW.presenter_key_thumbprint AND nonce = NEW.nonce) BEGIN
  SELECT RAISE(IGNORE);
END;
CREATE TRIGGER verified_issuance_event_insert BEFORE INSERT ON verified_issuance_events
WHEN EXISTS (SELECT 1 FROM verified_issuance_events WHERE issuance_id = NEW.issuance_id AND step = NEW.step)
  OR (NEW.step IN ('handover', 'revocation_request') AND NOT EXISTS (
    SELECT 1 FROM verified_issuance_events WHERE issuance_id = NEW.issuance_id AND step = 'result' AND outcome = 'issued'))
  OR (NEW.step = 'revocation_result' AND NOT EXISTS (
    SELECT 1 FROM verified_issuance_events WHERE issuance_id = NEW.issuance_id AND step = 'revocation_request'))
  OR (NEW.outcome = 'delivered' AND (
    EXISTS (SELECT 1 FROM verified_issuance_events WHERE issuance_id = NEW.issuance_id AND step = 'revocation_request')
    OR NOT EXISTS (SELECT 1 FROM verified_issuance_events e JOIN verified_issuances i ON i.id = e.issuance_id
      WHERE e.issuance_id = NEW.issuance_id AND e.step = 'result'
        AND e.provider_expires_at > NEW.occurred_at AND e.provider_expires_at <= i.not_after))) BEGIN
  SELECT RAISE(IGNORE);
END;
CREATE TRIGGER verified_issuance_no_update BEFORE UPDATE ON verified_issuances BEGIN
  SELECT RAISE(ABORT, 'verified issuance: immutable');
END;
CREATE TRIGGER verified_issuance_no_delete BEFORE DELETE ON verified_issuances BEGIN
  SELECT RAISE(ABORT, 'verified issuance: immutable');
END;
CREATE TRIGGER verified_issuance_event_no_update BEFORE UPDATE ON verified_issuance_events BEGIN
  SELECT RAISE(ABORT, 'verified issuance: immutable');
END;
CREATE TRIGGER verified_issuance_event_no_delete BEFORE DELETE ON verified_issuance_events BEGIN
  SELECT RAISE(ABORT, 'verified issuance: immutable');
END;
