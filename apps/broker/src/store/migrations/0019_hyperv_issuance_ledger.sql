-- The ledger of IATs handed to a guest. It decides nothing by itself: the statements
-- that write it must read hyperv_direct_issuable (0018), never the 0016 view alone.
-- No token, key, signature or raw nonce is stored.
--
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
  id TEXT PRIMARY KEY CHECK (length(id) = 43),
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
  -- 'cancelled': the attempt is used, but no IAT was requested for the guest.
  state TEXT NOT NULL CHECK (state IN ('claimed', 'cancelled', 'issued', 'unknown', 'failed', 'delivered')),
  -- The GitHub check after the claim uses a read-only IAT that the guest never gets.
  -- NULL: the check did not end, so one may remain and none was requested for the guest.
  -- 'failed' and 'unknown': one may remain valid for up to an hour. Only 'confirmed'
  -- allows a request for the guest; anything else ends in 'cancelled'.
  probe_revocation TEXT CHECK (probe_revocation IN ('not_issued', 'confirmed', 'failed', 'unknown')),
  checked_at INTEGER,
  expires_at INTEGER,
  result_at INTEGER,
  delivered_at INTEGER,
  withheld_reason TEXT CHECK (withheld_reason IN ('scope-mismatch', 'expiry-out-of-range', 'environment-changed', 'basis-changed')),
  withheld_at INTEGER,
  -- What the Broker itself asked GitHub and was answered. The guest's own report is
  -- hyperv_direct_revocation_claims and never changes this.
  revocation TEXT NOT NULL DEFAULT 'not_requested' CHECK (revocation IN ('not_requested', 'requested', 'confirmed', 'failed', 'unknown')),
  revocation_updated_at INTEGER,
  UNIQUE (permit_id, request_id),
  CHECK ((probe_revocation IS NULL) = (checked_at IS NULL)),
  CHECK ((withheld_reason IS NULL) = (withheld_at IS NULL)),
  CHECK ((revocation = 'not_requested') = (revocation_updated_at IS NULL))
) STRICT, WITHOUT ROWID;
CREATE TRIGGER hyperv_direct_claim_replace BEFORE INSERT ON hyperv_direct_issuances BEGIN
  SELECT RAISE(ABORT, 'direct claim cannot be replaced') WHERE EXISTS (
    SELECT 1 FROM hyperv_direct_issuances WHERE id = NEW.id OR challenge = NEW.challenge
      OR (permit_id = NEW.permit_id AND request_id = NEW.request_id));
  SELECT RAISE(ABORT, 'direct claim must start without results') WHERE NEW.state IS NOT 'claimed'
    OR NEW.expires_at IS NOT NULL OR NEW.result_at IS NOT NULL OR NEW.delivered_at IS NOT NULL
    OR NEW.probe_revocation IS NOT NULL OR NEW.checked_at IS NOT NULL
    OR NEW.withheld_reason IS NOT NULL OR NEW.withheld_at IS NOT NULL
    OR NEW.revocation IS NOT 'not_requested' OR NEW.revocation_updated_at IS NOT NULL;
END;
-- The Human agreed to this many attempts. Every claim counts, whatever became of it,
-- even if the GitHub check failed and no IAT was requested; claims are never deleted.
-- Without a live issuance permit the limit is zero, so this also refuses 0016 permits.
CREATE TRIGGER hyperv_direct_claim_limit BEFORE INSERT ON hyperv_direct_issuances BEGIN
  SELECT RAISE(ABORT, 'direct claim limit reached') WHERE
    (SELECT count(*) FROM hyperv_direct_issuances WHERE permit_id = NEW.permit_id)
      >= coalesce((SELECT max_issuances FROM hyperv_direct_issuable WHERE id = NEW.permit_id), 0);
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
    OR (NEW.state IS NOT OLD.state AND ((OLD.state = 'claimed' AND NEW.state IN ('cancelled', 'issued', 'unknown', 'failed'))
      OR (OLD.state = 'issued' AND NEW.state = 'delivered')) IS NOT TRUE);
END;
-- The check is recorded once, before any result. Without it no IAT was requested for
-- the guest, so there is nothing to have been issued, refused or left unknown.
CREATE TRIGGER hyperv_direct_claim_check BEFORE UPDATE ON hyperv_direct_issuances BEGIN
  SELECT RAISE(ABORT, 'direct check is recorded once') WHERE
    (NEW.probe_revocation IS NOT OLD.probe_revocation OR NEW.checked_at IS NOT OLD.checked_at)
    AND (OLD.probe_revocation IS NULL AND OLD.state = 'claimed' AND (NEW.state = 'cancelled'
      OR (NEW.state = 'claimed' AND NEW.probe_revocation = 'confirmed'))) IS NOT TRUE;
  SELECT RAISE(ABORT, 'direct result needs a recorded check') WHERE NEW.state IS NOT OLD.state
    AND (NEW.probe_revocation IS NULL OR (NEW.state IS NOT 'cancelled' AND OLD.probe_revocation IS NULL));
END;
-- These guards order recorded facts; they are not proof of the provider's state.
CREATE TRIGGER hyperv_direct_claim_result BEFORE UPDATE ON hyperv_direct_issuances BEGIN
  SELECT RAISE(ABORT, 'direct result is recorded once') WHERE
    ((NEW.result_at IS NOT OLD.result_at OR NEW.expires_at IS NOT OLD.expires_at)
      AND (OLD.state = 'claimed' AND NEW.state IN ('cancelled', 'issued', 'unknown', 'failed')) IS NOT TRUE)
    OR (OLD.state = 'claimed' AND NEW.state IN ('cancelled', 'issued', 'unknown', 'failed')
      AND (NEW.result_at IS NULL OR (NEW.state = 'issued') IS NOT (NEW.expires_at IS NOT NULL)));
  -- Revocation is recorded only after an IAT was received. Any other result
  -- would contradict that and close the row before the revocation result is saved.
  SELECT RAISE(ABORT, 'direct result contradicts recorded revocation') WHERE OLD.state = 'claimed'
    AND NEW.state IN ('cancelled', 'unknown', 'failed') AND OLD.revocation IS NOT 'not_requested';
END;
CREATE TRIGGER hyperv_direct_claim_delivery BEFORE UPDATE ON hyperv_direct_issuances BEGIN
  SELECT RAISE(ABORT, 'direct delivery is not permitted') WHERE
    (NEW.delivered_at IS NOT OLD.delivered_at AND (OLD.state = 'issued' AND NEW.state = 'delivered') IS NOT TRUE)
    OR (OLD.state = 'issued' AND NEW.state = 'delivered' AND (NEW.delivered_at IS NULL
      OR OLD.withheld_reason IS NOT NULL OR NEW.withheld_reason IS NOT NULL
      OR OLD.revocation IS NOT 'not_requested' OR NEW.revocation IS NOT 'not_requested'));
END;
CREATE TRIGGER hyperv_direct_claim_withhold BEFORE UPDATE ON hyperv_direct_issuances BEGIN
  SELECT RAISE(ABORT, 'direct withholding is recorded once') WHERE
    (NEW.withheld_reason IS NOT OLD.withheld_reason OR NEW.withheld_at IS NOT OLD.withheld_at)
    AND (OLD.withheld_reason IS NULL AND OLD.state = 'issued' AND NEW.state = 'issued') IS NOT TRUE;
END;
-- A claimed row can be revoked: the issuer may hold an IAT whose result was not
-- saved. A result is also accepted without 'requested', whose own write may fail.
-- Each issuance attempts revocation once, so every recorded result is final.
CREATE TRIGGER hyperv_direct_claim_revocation BEFORE UPDATE ON hyperv_direct_issuances BEGIN
  SELECT RAISE(ABORT, 'direct revocation cannot go back') WHERE
    (NEW.revocation IS NOT OLD.revocation OR NEW.revocation_updated_at IS NOT OLD.revocation_updated_at)
    AND (NEW.state = OLD.state AND OLD.state IN ('claimed', 'issued', 'delivered')
      AND ((OLD.revocation = 'not_requested' AND NEW.revocation IS NOT NULL)
        OR (OLD.revocation = 'requested' AND NEW.revocation IN ('confirmed', 'failed', 'unknown')))) IS NOT TRUE;
END;
CREATE TRIGGER hyperv_direct_claim_delete BEFORE DELETE ON hyperv_direct_issuances BEGIN
  SELECT RAISE(ABORT, 'direct claim cannot be deleted');
END;
CREATE TRIGGER hyperv_direct_claim_audit AFTER INSERT ON hyperv_direct_issuances BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'hyperv_direct_claimed', NEW.claimed_at);
END;
-- One trigger for both, because one statement may record the check and cancel the
-- claim, and the order between triggers is undefined.
CREATE TRIGGER hyperv_direct_state_audit AFTER UPDATE ON hyperv_direct_issuances
WHEN NEW.state IS NOT OLD.state OR NEW.probe_revocation IS NOT OLD.probe_revocation BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at)
    SELECT NEW.id, 'hyperv_direct_probe_revocation_' || NEW.probe_revocation, NEW.checked_at
    WHERE NEW.probe_revocation IS NOT OLD.probe_revocation AND NEW.probe_revocation IS NOT 'not_issued';
  INSERT INTO audit_events (entity_id, event, occurred_at) SELECT NEW.id, 'hyperv_direct_' || NEW.state,
    CASE NEW.state WHEN 'delivered' THEN NEW.delivered_at ELSE NEW.result_at END WHERE NEW.state IS NOT OLD.state;
END;
CREATE TRIGGER hyperv_direct_withheld_audit AFTER UPDATE ON hyperv_direct_issuances
WHEN NEW.withheld_reason IS NOT OLD.withheld_reason BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'hyperv_direct_withheld', NEW.withheld_at);
END;
CREATE TRIGGER hyperv_direct_revocation_audit AFTER UPDATE ON hyperv_direct_issuances
WHEN NEW.revocation IS NOT OLD.revocation BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at)
    VALUES (NEW.id, 'hyperv_direct_revocation_' || NEW.revocation, NEW.revocation_updated_at);
END;

-- What the recipient says GitHub answered to its own revocation. The Broker did not
-- observe it, so nothing may read a claim as proof that the IAT stopped working.
CREATE TABLE hyperv_direct_revocation_claims (
  issuance_id TEXT PRIMARY KEY REFERENCES hyperv_direct_issuances(id),
  result TEXT NOT NULL CHECK (result IN ('confirmed', 'failed', 'unknown')),
  claimed_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
-- As for challenges, but per guest registration: a claim outlives its permit, and
-- its nonces are separate. Each row is one accepted signature.
CREATE TABLE hyperv_direct_revocation_clocks (
  guest_id TEXT PRIMARY KEY REFERENCES hyperv_guests(id),
  accepted_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE hyperv_direct_revocation_nonces (
  guest_id TEXT NOT NULL REFERENCES hyperv_guests(id),
  nonce_hash TEXT NOT NULL CHECK (length(nonce_hash) = 43),
  issuance_id TEXT NOT NULL REFERENCES hyperv_direct_issuances(id),
  result TEXT NOT NULL,
  accepted_at INTEGER NOT NULL CHECK (accepted_at >= 0),
  accept_until INTEGER NOT NULL CHECK (accept_until > accepted_at),
  PRIMARY KEY (guest_id, nonce_hash)
) STRICT, WITHOUT ROWID;
-- Deliveries whose recipient may still report. The permit may have ended, but the
-- registration it named must be current: the same key registered again is another.
CREATE VIEW hyperv_direct_reportable AS
SELECT i.id AS issuance_id, p.guest_id FROM hyperv_direct_issuances i
JOIN hyperv_direct_permits p ON p.id = i.permit_id
JOIN hyperv_direct_issuance_confirmations c ON c.permit_id = p.id AND c.id = p.authority_reference
JOIN hyperv_guests g ON g.id = p.guest_id AND g.host_id = p.host_id AND g.revoked_at IS NULL
JOIN hyperv_hosts h ON h.id = p.host_id AND h.human_id = p.human_id AND h.revoked_at IS NULL
WHERE i.state = 'delivered' AND (SELECT count(*) FROM humans) = 1;
CREATE TRIGGER hyperv_direct_revocation_nonce_insert BEFORE INSERT ON hyperv_direct_revocation_nonces BEGIN
  SELECT RAISE(ABORT, 'direct revocation claim cannot be replayed') WHERE EXISTS (
    SELECT 1 FROM hyperv_direct_revocation_nonces WHERE guest_id = NEW.guest_id AND nonce_hash = NEW.nonce_hash)
    OR EXISTS (SELECT 1 FROM hyperv_direct_revocation_clocks WHERE guest_id = NEW.guest_id AND accepted_at > NEW.accepted_at);
  SELECT RAISE(ABORT, 'direct revocation claim has no delivery') WHERE NOT EXISTS (
    SELECT 1 FROM hyperv_direct_reportable WHERE issuance_id = NEW.issuance_id AND guest_id = NEW.guest_id);
  SELECT RAISE(ABORT, 'direct revocation claim conflicts') WHERE EXISTS (
    SELECT 1 FROM hyperv_direct_revocation_claims WHERE issuance_id = NEW.issuance_id AND result IS NOT NEW.result);
END;
CREATE TRIGGER hyperv_direct_revocation_accept AFTER INSERT ON hyperv_direct_revocation_nonces BEGIN
  INSERT INTO hyperv_direct_revocation_claims SELECT NEW.issuance_id, NEW.result, NEW.accepted_at WHERE NOT EXISTS (
    SELECT 1 FROM hyperv_direct_revocation_claims WHERE issuance_id = NEW.issuance_id);
  INSERT INTO hyperv_direct_revocation_clocks SELECT NEW.guest_id, NEW.accepted_at WHERE NOT EXISTS (
    SELECT 1 FROM hyperv_direct_revocation_clocks WHERE guest_id = NEW.guest_id);
  UPDATE hyperv_direct_revocation_clocks SET accepted_at = NEW.accepted_at WHERE guest_id = NEW.guest_id;
  DELETE FROM hyperv_direct_revocation_nonces WHERE guest_id = NEW.guest_id AND accept_until <= NEW.accepted_at;
END;
CREATE TRIGGER hyperv_direct_revocation_nonce_update BEFORE UPDATE ON hyperv_direct_revocation_nonces BEGIN
  SELECT RAISE(ABORT, 'direct revocation nonce is immutable');
END;
CREATE TRIGGER hyperv_direct_revocation_nonce_delete BEFORE DELETE ON hyperv_direct_revocation_nonces BEGIN
  SELECT RAISE(ABORT, 'direct revocation nonce is still acceptable') WHERE NOT EXISTS (
    SELECT 1 FROM hyperv_direct_revocation_clocks WHERE guest_id = OLD.guest_id AND accepted_at >= OLD.accept_until);
END;
CREATE TRIGGER hyperv_direct_revocation_clock_insert BEFORE INSERT ON hyperv_direct_revocation_clocks BEGIN
  SELECT RAISE(ABORT, 'direct revocation clock cannot be replaced') WHERE EXISTS (
    SELECT 1 FROM hyperv_direct_revocation_clocks WHERE guest_id = NEW.guest_id);
END;
CREATE TRIGGER hyperv_direct_revocation_clock_update BEFORE UPDATE ON hyperv_direct_revocation_clocks BEGIN
  SELECT RAISE(ABORT, 'direct revocation clock cannot go back') WHERE
    NEW.guest_id IS NOT OLD.guest_id OR (NEW.accepted_at >= OLD.accepted_at) IS NOT TRUE;
END;
CREATE TRIGGER hyperv_direct_revocation_clock_delete BEFORE DELETE ON hyperv_direct_revocation_clocks BEGIN
  SELECT RAISE(ABORT, 'direct revocation clock cannot be deleted');
END;
-- Only an accepted signature creates a claim. Also refuses REPLACE.
CREATE TRIGGER hyperv_direct_revocation_claim_insert BEFORE INSERT ON hyperv_direct_revocation_claims BEGIN
  SELECT RAISE(ABORT, 'direct revocation claim is recorded once') WHERE EXISTS (
    SELECT 1 FROM hyperv_direct_revocation_claims WHERE issuance_id = NEW.issuance_id)
    OR NOT EXISTS (SELECT 1 FROM hyperv_direct_revocation_nonces WHERE issuance_id = NEW.issuance_id
      AND result = NEW.result AND accepted_at = NEW.claimed_at);
END;
CREATE TRIGGER hyperv_direct_revocation_claim_audit AFTER INSERT ON hyperv_direct_revocation_claims BEGIN
  INSERT INTO audit_events (entity_id, event, occurred_at)
    VALUES (NEW.issuance_id, 'hyperv_direct_guest_claimed_revocation_' || NEW.result, NEW.claimed_at);
END;
CREATE TRIGGER hyperv_direct_revocation_claim_update BEFORE UPDATE ON hyperv_direct_revocation_claims BEGIN
  SELECT RAISE(ABORT, 'direct revocation claim is immutable');
END;
CREATE TRIGGER hyperv_direct_revocation_claim_delete BEFORE DELETE ON hyperv_direct_revocation_claims BEGIN
  SELECT RAISE(ABORT, 'direct revocation claim is immutable');
END;
