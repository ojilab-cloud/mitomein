-- Presentations that a verifier accepted against replay and then refused before issuing started.
-- Additive only. No credential, proof, signature, assertion or error text is stored.
--
-- The presentation is copied, not referenced, because its replay record is deleted after it
-- expires, which may be before the refusal. Each Delegation is named by its DA and ID, which
-- lead to the DA's own records.
CREATE TABLE presentation_refusals (
  audience TEXT NOT NULL,
  presenter_key_thumbprint TEXT NOT NULL,
  nonce TEXT NOT NULL,
  proof_expires_at INTEGER NOT NULL,
  delegator_issuer TEXT NOT NULL,
  delegator_subject TEXT NOT NULL,
  delegatee_issuer TEXT NOT NULL,
  delegatee_subject TEXT NOT NULL,
  requested TEXT NOT NULL CHECK (json_valid(requested) AND json_type(requested) = 'array' AND json_array_length(requested) > 0),
  -- The Delegation, Permission and times of each verified assertion.
  delegations TEXT NOT NULL CHECK (json_valid(delegations) AND json_type(delegations) = 'array' AND json_array_length(delegations) > 0),
  -- Only 'not-authorized' and 'claim-refused' are decisions. The others could not be evaluated.
  reason TEXT NOT NULL CHECK (reason IN ('not-authorized', 'claim-refused', 'rules-unavailable', 'evaluation-failed', 'claim-failed')),
  -- What the Provider's rules and the confirmed approvals said, where they were obtained.
  evidence TEXT CHECK (json_valid(evidence) AND json_type(evidence) = 'object'),
  integration TEXT,
  refused_at INTEGER NOT NULL CHECK (refused_at >= 0),
  PRIMARY KEY (audience, presenter_key_thumbprint, nonce),
  CHECK (evidence IS NOT NULL OR reason IN ('rules-unavailable', 'evaluation-failed')),
  CHECK ((integration IS NOT NULL) = (reason IN ('claim-refused', 'claim-failed')))
) STRICT, WITHOUT ROWID;

-- IGNORE inserts nothing. A claim that exists may have issued, so it is never called a refusal.
CREATE TRIGGER presentation_refusal_insert BEFORE INSERT ON presentation_refusals
WHEN EXISTS (SELECT 1 FROM presentation_refusals WHERE audience = NEW.audience
    AND presenter_key_thumbprint = NEW.presenter_key_thumbprint AND nonce = NEW.nonce)
  OR EXISTS (SELECT 1 FROM verified_issuances WHERE audience = NEW.audience
    AND presenter_key_thumbprint = NEW.presenter_key_thumbprint AND nonce = NEW.nonce) BEGIN
  SELECT RAISE(IGNORE);
END;
-- And once refused, a presentation never starts issuing.
CREATE TRIGGER verified_issuance_not_refused BEFORE INSERT ON verified_issuances
WHEN EXISTS (SELECT 1 FROM presentation_refusals WHERE audience = NEW.audience
    AND presenter_key_thumbprint = NEW.presenter_key_thumbprint AND nonce = NEW.nonce) BEGIN
  SELECT RAISE(IGNORE);
END;
CREATE TRIGGER presentation_refusal_no_update BEFORE UPDATE ON presentation_refusals BEGIN
  SELECT RAISE(ABORT, 'presentation refusal: immutable');
END;
CREATE TRIGGER presentation_refusal_no_delete BEFORE DELETE ON presentation_refusals BEGIN
  SELECT RAISE(ABORT, 'presentation refusal: immutable');
END;
