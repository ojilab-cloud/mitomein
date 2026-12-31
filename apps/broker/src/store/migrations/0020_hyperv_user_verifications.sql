-- Normal UV for issuing to registered guests. A guest request that lacks UV ends as an
-- attempt; the Human then selects and confirms it in the Console, and the guest must
-- send another request. login_generation is the opaque value from the signed host
-- evidence: it says what the host saw when it signed, not that the login still exists.
--
-- The Human, host, guest and GitHub target follow from the immutable permit.
CREATE TABLE hyperv_uv_attempts (
  id TEXT PRIMARY KEY CHECK (length(id) = 43),
  permit_id TEXT NOT NULL REFERENCES hyperv_direct_permits(id),
  login_generation TEXT NOT NULL CHECK (length(login_generation) = 43),
  -- The guest's challenge, consumed by this row. Every deadline counts from its issue.
  origin_challenge TEXT NOT NULL UNIQUE CHECK (length(origin_challenge) = 43),
  origin_issued_at INTEGER NOT NULL CHECK (origin_issued_at >= 0),
  created_at INTEGER NOT NULL CHECK (created_at >= origin_issued_at AND created_at < expires_at),
  expires_at INTEGER NOT NULL CHECK (expires_at <= origin_issued_at + 600),
  -- The Human's registration when the guest asked. No other one can confirm this row.
  uv_registration_id TEXT NOT NULL REFERENCES webauthn_registrations(id),
  -- Set together when the Human selects this attempt; selecting again replaces them.
  human_session_id TEXT REFERENCES human_sessions(id),
  assertion_challenge TEXT CHECK (length(assertion_challenge) = 43),
  CHECK ((human_session_id IS NULL) = (assertion_challenge IS NULL))
) STRICT, WITHOUT ROWID;
CREATE INDEX hyperv_uv_attempt_expiry ON hyperv_uv_attempts(expires_at, id);
CREATE INDEX hyperv_uv_attempt_scope ON hyperv_uv_attempts(permit_id, login_generation, uv_registration_id);
CREATE TRIGGER hyperv_uv_attempt_insert BEFORE INSERT ON hyperv_uv_attempts BEGIN
  -- Also refuses REPLACE.
  SELECT RAISE(ABORT, 'hyperv uv: existing attempt') WHERE EXISTS (
    SELECT 1 FROM hyperv_uv_attempts WHERE id = NEW.id OR origin_challenge = NEW.origin_challenge);
  SELECT RAISE(ABORT, 'hyperv uv: attempt must start unselected') WHERE NEW.assertion_challenge IS NOT NULL;
  -- Repeated guest requests must neither fill the Human's list nor extend a deadline.
  SELECT RAISE(ABORT, 'hyperv uv: attempt already waiting') WHERE EXISTS (
    SELECT 1 FROM hyperv_uv_attempts WHERE permit_id = NEW.permit_id AND login_generation = NEW.login_generation
      AND uv_registration_id = NEW.uv_registration_id AND expires_at > NEW.created_at);
  SELECT RAISE(ABORT, 'hyperv uv: missing registration') WHERE NOT EXISTS (
    SELECT 1 FROM webauthn_current_registrations w JOIN hyperv_direct_permits p ON p.human_id = w.human_id
    WHERE w.id = NEW.uv_registration_id AND p.id = NEW.permit_id);
  SELECT RAISE(ABORT, 'hyperv uv: missing challenge') WHERE NOT EXISTS (
    SELECT 1 FROM hyperv_direct_challenges c JOIN hyperv_direct_issuable l ON l.id = c.permit_id
    WHERE c.challenge = NEW.origin_challenge AND c.permit_id = NEW.permit_id AND c.issued_at = NEW.origin_issued_at
      AND c.expires_at > NEW.created_at AND l.valid_until >= NEW.expires_at);
END;
-- The challenge can no longer be claimed. Its nonce stays, and no issuance is counted.
CREATE TRIGGER hyperv_uv_attempt_consume AFTER INSERT ON hyperv_uv_attempts BEGIN
  DELETE FROM hyperv_direct_challenges WHERE challenge = NEW.origin_challenge;
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'hyperv_uv_requested', NEW.created_at);
END;
CREATE TRIGGER hyperv_uv_attempt_update BEFORE UPDATE ON hyperv_uv_attempts BEGIN
  SELECT RAISE(ABORT, 'hyperv uv: attempt cannot be rebound or extended') WHERE
    NEW.id IS NOT OLD.id OR NEW.permit_id IS NOT OLD.permit_id OR NEW.login_generation IS NOT OLD.login_generation
    OR NEW.origin_challenge IS NOT OLD.origin_challenge OR NEW.origin_issued_at IS NOT OLD.origin_issued_at
    OR NEW.created_at IS NOT OLD.created_at OR NEW.expires_at IS NOT OLD.expires_at
    OR NEW.uv_registration_id IS NOT OLD.uv_registration_id OR NEW.assertion_challenge IS NULL;
END;

-- UV accepted for one Human, host and login, reusable by that host's permitted guests.
-- It is not permission: an issuance needs its own permit, request and host evidence.
CREATE TABLE hyperv_user_verifications (
  -- The attempt that was confirmed.
  id TEXT PRIMARY KEY CHECK (length(id) = 43),
  human_id TEXT NOT NULL REFERENCES humans(id),
  host_id TEXT NOT NULL REFERENCES hyperv_hosts(id),
  login_generation TEXT NOT NULL CHECK (length(login_generation) = 43),
  uv_registration_id TEXT NOT NULL REFERENCES webauthn_registrations(id),
  human_session_id TEXT NOT NULL REFERENCES human_sessions(id),
  -- When the original challenge was issued, so waiting for the Human extends nothing.
  started_at INTEGER NOT NULL CHECK (started_at >= 0),
  accepted_at INTEGER NOT NULL CHECK (accepted_at >= started_at AND accepted_at < valid_until),
  valid_until INTEGER NOT NULL CHECK (valid_until = started_at + 86400)
) STRICT, WITHOUT ROWID;
CREATE INDEX hyperv_user_verification_scope ON hyperv_user_verifications(human_id, host_id, login_generation);
CREATE INDEX hyperv_user_verification_expiry ON hyperv_user_verifications(valid_until, id);
CREATE TRIGGER hyperv_user_verification_insert BEFORE INSERT ON hyperv_user_verifications BEGIN
  SELECT RAISE(ABORT, 'hyperv uv: existing verification') WHERE EXISTS (
    SELECT 1 FROM hyperv_user_verifications WHERE id = NEW.id);
  -- A valid UV is never renewed. One whose key was removed is no longer valid.
  SELECT RAISE(ABORT, 'hyperv uv: login already verified') WHERE EXISTS (
    SELECT 1 FROM hyperv_user_verifications v JOIN webauthn_current_registrations w ON w.id = v.uv_registration_id
    WHERE v.human_id = NEW.human_id AND v.host_id = NEW.host_id AND v.login_generation = NEW.login_generation
      AND v.valid_until > NEW.accepted_at);
  SELECT RAISE(ABORT, 'hyperv uv: missing attempt') WHERE NOT EXISTS (
    SELECT 1 FROM hyperv_uv_attempts a JOIN hyperv_direct_permits p ON p.id = a.permit_id
    WHERE a.id = NEW.id AND p.human_id = NEW.human_id AND p.host_id = NEW.host_id
      AND a.login_generation = NEW.login_generation AND a.uv_registration_id = NEW.uv_registration_id
      AND a.human_session_id = NEW.human_session_id AND a.origin_issued_at = NEW.started_at
      AND a.created_at <= NEW.accepted_at AND a.expires_at > NEW.accepted_at);
END;
CREATE TRIGGER hyperv_user_verification_apply AFTER INSERT ON hyperv_user_verifications BEGIN
  -- One confirmation answers every attempt of the same login, and none can be used again.
  DELETE FROM hyperv_uv_attempts WHERE login_generation = NEW.login_generation AND permit_id IN (
    SELECT id FROM hyperv_direct_permits WHERE human_id = NEW.human_id AND host_id = NEW.host_id);
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'hyperv_uv_accepted', NEW.accepted_at);
END;
CREATE TRIGGER hyperv_user_verification_update BEFORE UPDATE ON hyperv_user_verifications BEGIN
  SELECT RAISE(ABORT, 'hyperv uv: verification is immutable');
END;
