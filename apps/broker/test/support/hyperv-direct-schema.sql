-- Isolated #128 issuance trial only; deliberately not a product migration.
-- Permits themselves come from migration 0016, but none of them is a basis by itself.
-- Issuing also needs the registrations of migration 0017.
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
CREATE VIEW hyperv_direct_trial_live AS
SELECT l.* FROM hyperv_direct_live l JOIN hyperv_direct_trial_permits t ON t.permit_id = l.id;
-- The link columns repeat the immutable permit so that claim and delivery compare
-- one recorded basis.
CREATE TABLE hyperv_direct_challenges (
  challenge TEXT PRIMARY KEY CHECK (length(challenge) = 43),
  permit_id TEXT NOT NULL REFERENCES hyperv_direct_permits(id),
  binding_id TEXT NOT NULL REFERENCES github_installation_bindings(id),
  github_user_id INTEGER NOT NULL,
  unlink_count INTEGER NOT NULL,
  issued_at INTEGER NOT NULL CHECK (issued_at >= 0),
  expires_at INTEGER NOT NULL CHECK (expires_at > issued_at AND expires_at <= issued_at + 60),
  request_nonce TEXT NOT NULL CHECK (length(request_nonce) = 43),
  request_until INTEGER NOT NULL CHECK (request_until > issued_at)
) STRICT, WITHOUT ROWID;
-- Nonces outlive the challenge: a claim or its expiry must not free a signature
-- that is still acceptable. accepted_at never goes back, and only nonces expired
-- by then are removed, so a rolled-back clock cannot accept a removed one again.
CREATE TABLE hyperv_direct_challenge_clocks (
  permit_id TEXT PRIMARY KEY REFERENCES hyperv_direct_permits(id),
  accepted_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE hyperv_direct_challenge_nonces (
  permit_id TEXT NOT NULL REFERENCES hyperv_direct_permits(id),
  nonce_hash TEXT NOT NULL,
  accept_until INTEGER NOT NULL,
  PRIMARY KEY (permit_id, nonce_hash)
) STRICT, WITHOUT ROWID;
CREATE TRIGGER hyperv_direct_challenge_insert BEFORE INSERT ON hyperv_direct_challenges BEGIN
  SELECT RAISE(ABORT, 'direct challenge cannot be replaced') WHERE EXISTS (
    SELECT 1 FROM hyperv_direct_challenges WHERE challenge = NEW.challenge);
  SELECT RAISE(ABORT, 'direct challenge request cannot be reused') WHERE EXISTS (
    SELECT 1 FROM hyperv_direct_challenge_nonces WHERE permit_id = NEW.permit_id AND nonce_hash = NEW.request_nonce)
    OR EXISTS (SELECT 1 FROM hyperv_direct_challenge_clocks WHERE permit_id = NEW.permit_id AND accepted_at > NEW.issued_at);
END;
CREATE TRIGGER hyperv_direct_challenge_accept AFTER INSERT ON hyperv_direct_challenges BEGIN
  INSERT INTO hyperv_direct_challenge_clocks SELECT NEW.permit_id, NEW.issued_at WHERE NOT EXISTS (
    SELECT 1 FROM hyperv_direct_challenge_clocks WHERE permit_id = NEW.permit_id);
  UPDATE hyperv_direct_challenge_clocks SET accepted_at = NEW.issued_at WHERE permit_id = NEW.permit_id;
  INSERT INTO hyperv_direct_challenge_nonces VALUES (NEW.permit_id, NEW.request_nonce, NEW.request_until);
  DELETE FROM hyperv_direct_challenge_nonces WHERE permit_id = NEW.permit_id AND accept_until <= NEW.issued_at;
END;
-- REPLACE can bypass both UPDATE and DELETE guards in SQLite.
CREATE TRIGGER hyperv_direct_challenge_clock_insert BEFORE INSERT ON hyperv_direct_challenge_clocks BEGIN
  SELECT RAISE(ABORT, 'direct challenge clock cannot be replaced') WHERE EXISTS (
    SELECT 1 FROM hyperv_direct_challenge_clocks WHERE permit_id = NEW.permit_id);
END;
CREATE TRIGGER hyperv_direct_challenge_nonce_insert BEFORE INSERT ON hyperv_direct_challenge_nonces BEGIN
  SELECT RAISE(ABORT, 'direct challenge nonce cannot be replaced') WHERE EXISTS (
    SELECT 1 FROM hyperv_direct_challenge_nonces WHERE permit_id = NEW.permit_id AND nonce_hash = NEW.nonce_hash);
END;
CREATE TRIGGER hyperv_direct_challenge_clock_update BEFORE UPDATE ON hyperv_direct_challenge_clocks BEGIN
  SELECT RAISE(ABORT, 'direct challenge clock cannot go back') WHERE
    NEW.permit_id IS NOT OLD.permit_id OR (NEW.accepted_at >= OLD.accepted_at) IS NOT TRUE;
END;
CREATE TRIGGER hyperv_direct_challenge_clock_delete BEFORE DELETE ON hyperv_direct_challenge_clocks BEGIN
  SELECT RAISE(ABORT, 'direct challenge clock cannot be deleted');
END;
CREATE TRIGGER hyperv_direct_challenge_nonce_update BEFORE UPDATE ON hyperv_direct_challenge_nonces BEGIN
  SELECT RAISE(ABORT, 'direct challenge nonce is immutable');
END;
CREATE TRIGGER hyperv_direct_challenge_nonce_delete BEFORE DELETE ON hyperv_direct_challenge_nonces BEGIN
  SELECT RAISE(ABORT, 'direct challenge nonce is still acceptable') WHERE NOT EXISTS (
    SELECT 1 FROM hyperv_direct_challenge_clocks WHERE permit_id = OLD.permit_id AND accepted_at >= OLD.accept_until);
END;
CREATE TRIGGER hyperv_direct_challenge_update BEFORE UPDATE ON hyperv_direct_challenges BEGIN
  SELECT RAISE(ABORT, 'direct challenge cannot be rebound or extended');
END;
CREATE TABLE hyperv_direct_issuances (
  id TEXT PRIMARY KEY,
  permit_id TEXT NOT NULL REFERENCES hyperv_direct_permits(id),
  request_id TEXT NOT NULL,
  request_digest TEXT NOT NULL,
  challenge TEXT NOT NULL UNIQUE,
  binding_id TEXT NOT NULL REFERENCES github_installation_bindings(id),
  github_user_id INTEGER NOT NULL,
  unlink_count INTEGER NOT NULL,
  -- Fixed at claim: delivery must find this very registration still current.
  uv_registration_id TEXT NOT NULL REFERENCES webauthn_registrations(id),
  valid_until INTEGER NOT NULL,
  claimed_at INTEGER NOT NULL CHECK (claimed_at < valid_until),
  state TEXT NOT NULL CHECK (state IN ('claimed', 'issued', 'unknown', 'failed', 'delivered')),
  expires_at INTEGER,
  result_at INTEGER,
  delivered_at INTEGER,
  withheld_reason TEXT,
  revocation TEXT NOT NULL DEFAULT 'not_requested' CHECK (revocation IN ('not_requested', 'requested', 'confirmed', 'failed', 'unknown')),
  UNIQUE (permit_id, request_id)
) STRICT, WITHOUT ROWID;
CREATE TRIGGER hyperv_direct_claim_replace BEFORE INSERT ON hyperv_direct_issuances BEGIN
  SELECT RAISE(ABORT, 'direct claim cannot be replaced') WHERE EXISTS (
    SELECT 1 FROM hyperv_direct_issuances WHERE id = NEW.id OR challenge = NEW.challenge
      OR (permit_id = NEW.permit_id AND request_id = NEW.request_id));
  SELECT RAISE(ABORT, 'direct claim must start without results') WHERE NEW.state IS NOT 'claimed'
    OR NEW.expires_at IS NOT NULL OR NEW.result_at IS NOT NULL OR NEW.delivered_at IS NOT NULL
    OR NEW.withheld_reason IS NOT NULL OR NEW.revocation IS NOT 'not_requested';
END;
-- Retention only: UNIQUE(challenge) on the claim remains the one-time guarantee.
CREATE TRIGGER hyperv_direct_claim_challenge AFTER INSERT ON hyperv_direct_issuances BEGIN
  DELETE FROM hyperv_direct_challenges WHERE challenge = NEW.challenge;
END;
-- NOT NULL is enforced after these triggers, and OR REPLACE then substitutes the
-- column default. Allowed changes are therefore tested with IS NOT TRUE, not NOT,
-- so that a NULL is refused instead of leaving the condition undecided.
CREATE TRIGGER hyperv_direct_claim_update BEFORE UPDATE ON hyperv_direct_issuances BEGIN
  SELECT RAISE(ABORT, 'direct claim cannot be released or rebound') WHERE
    NEW.id IS NOT OLD.id OR NEW.permit_id IS NOT OLD.permit_id OR NEW.request_id IS NOT OLD.request_id
    OR NEW.request_digest IS NOT OLD.request_digest OR NEW.challenge IS NOT OLD.challenge
    OR NEW.binding_id IS NOT OLD.binding_id OR NEW.github_user_id IS NOT OLD.github_user_id
    OR NEW.unlink_count IS NOT OLD.unlink_count OR NEW.uv_registration_id IS NOT OLD.uv_registration_id
    OR NEW.valid_until IS NOT OLD.valid_until OR NEW.claimed_at IS NOT OLD.claimed_at
    OR (NEW.state IS NOT OLD.state AND ((OLD.state = 'claimed' AND NEW.state IN ('issued', 'unknown', 'failed'))
      OR (OLD.state = 'issued' AND NEW.state = 'delivered')) IS NOT TRUE);
END;
-- These guards order recorded facts; they are not proof of the provider's state.
CREATE TRIGGER hyperv_direct_claim_result BEFORE UPDATE ON hyperv_direct_issuances BEGIN
  SELECT RAISE(ABORT, 'direct result is recorded once') WHERE
    ((NEW.result_at IS NOT OLD.result_at OR NEW.expires_at IS NOT OLD.expires_at)
      AND (OLD.state = 'claimed' AND NEW.state IN ('issued', 'unknown', 'failed')) IS NOT TRUE)
    OR (OLD.state = 'claimed' AND NEW.state IN ('issued', 'unknown', 'failed')
      AND (NEW.result_at IS NULL OR (NEW.state = 'issued') IS NOT (NEW.expires_at IS NOT NULL)));
  -- Revocation is recorded only after an IAT was received. 'unknown' or 'failed'
  -- would contradict that and close the row before the revocation result is saved.
  SELECT RAISE(ABORT, 'direct result contradicts recorded revocation') WHERE OLD.state = 'claimed'
    AND NEW.state IN ('unknown', 'failed') AND OLD.revocation IS NOT 'not_requested';
END;
CREATE TRIGGER hyperv_direct_claim_delivery BEFORE UPDATE ON hyperv_direct_issuances BEGIN
  SELECT RAISE(ABORT, 'direct delivery is not permitted') WHERE
    (NEW.delivered_at IS NOT OLD.delivered_at AND (OLD.state = 'issued' AND NEW.state = 'delivered') IS NOT TRUE)
    OR (OLD.state = 'issued' AND NEW.state = 'delivered' AND (NEW.delivered_at IS NULL
      OR OLD.withheld_reason IS NOT NULL OR NEW.withheld_reason IS NOT NULL
      OR OLD.revocation IS NOT 'not_requested' OR NEW.revocation IS NOT 'not_requested'));
END;
CREATE TRIGGER hyperv_direct_claim_withhold BEFORE UPDATE ON hyperv_direct_issuances BEGIN
  SELECT RAISE(ABORT, 'direct withholding is recorded once') WHERE NEW.withheld_reason IS NOT OLD.withheld_reason
    AND (OLD.withheld_reason IS NULL AND OLD.state = 'issued' AND NEW.state = 'issued') IS NOT TRUE;
END;
-- A claimed row can be revoked: the issuer may hold an IAT whose result was not
-- saved. A result is also accepted without 'requested', whose own write may fail.
-- Each issuance attempts revocation once, so every recorded result is final.
CREATE TRIGGER hyperv_direct_claim_revocation BEFORE UPDATE ON hyperv_direct_issuances BEGIN
  SELECT RAISE(ABORT, 'direct revocation cannot go back') WHERE NEW.revocation IS NOT OLD.revocation
    AND (NEW.state = OLD.state AND OLD.state IN ('claimed', 'issued', 'delivered')
      AND ((OLD.revocation = 'not_requested' AND NEW.revocation IS NOT NULL)
        OR (OLD.revocation = 'requested' AND NEW.revocation IN ('confirmed', 'failed', 'unknown')))) IS NOT TRUE;
END;
CREATE TRIGGER hyperv_direct_claim_delete BEFORE DELETE ON hyperv_direct_issuances BEGIN
  SELECT RAISE(ABORT, 'direct claim cannot be deleted');
END;
