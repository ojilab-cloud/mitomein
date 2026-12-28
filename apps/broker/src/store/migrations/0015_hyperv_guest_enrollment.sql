-- Registration confirmation is distinct from runtime proof and delegation.
CREATE TABLE hyperv_guest_challenges (
  challenge_hash TEXT PRIMARY KEY CHECK(length(challenge_hash) = 64),
  human_id TEXT NOT NULL REFERENCES humans(id),
  human_session_id TEXT NOT NULL REFERENCES human_sessions(id),
  host_id TEXT NOT NULL REFERENCES hyperv_hosts(id),
  target_digest TEXT NOT NULL CHECK(length(target_digest) = 64),
  issued_at INTEGER NOT NULL CHECK(issued_at >= 0),
  expires_at INTEGER NOT NULL CHECK(expires_at > issued_at AND expires_at <= issued_at + 300)
) STRICT, WITHOUT ROWID;
CREATE TABLE hyperv_guest_actions (
  id TEXT PRIMARY KEY,
  guest_id TEXT NOT NULL REFERENCES hyperv_guests(id),
  human_id TEXT NOT NULL REFERENCES humans(id),
  human_session_id TEXT NOT NULL REFERENCES human_sessions(id),
  kind TEXT NOT NULL CHECK(kind IN ('register', 'remove')),
  occurred_at INTEGER NOT NULL CHECK(occurred_at >= 0),
  challenge_hash TEXT UNIQUE CHECK(length(challenge_hash) = 64),
  target_digest TEXT CHECK(length(target_digest) = 64),
  pop_digest TEXT CHECK(length(pop_digest) = 64),
  observation_digest TEXT CHECK(length(observation_digest) = 64),
  checked_at INTEGER,
  valid_until INTEGER,
  confirmation_version TEXT NOT NULL,
  CHECK ((kind = 'register' AND challenge_hash IS NOT NULL AND target_digest IS NOT NULL
      AND pop_digest IS NOT NULL AND observation_digest IS NOT NULL
      AND checked_at IS NOT NULL AND checked_at >= 0 AND occurred_at >= checked_at
      AND valid_until IS NOT NULL AND valid_until > occurred_at
      AND confirmation_version = 'guest-fingerprint-pop-observation-v1')
    OR (kind = 'remove' AND challenge_hash IS NULL AND target_digest IS NULL
      AND pop_digest IS NULL AND observation_digest IS NULL
      AND checked_at IS NOT NULL AND checked_at >= 0 AND occurred_at >= checked_at
      AND valid_until IS NOT NULL AND valid_until > occurred_at
      AND confirmation_version = 'explicit-guest-removal-v1'))
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX hyperv_guest_receipt ON hyperv_guest_actions(guest_id, kind);
CREATE TRIGGER hyperv_guest_challenge_insert BEFORE INSERT ON hyperv_guest_challenges BEGIN
  SELECT RAISE(ABORT, 'hyperv: guest challenge conflict') WHERE EXISTS (
    SELECT 1 FROM hyperv_guest_challenges WHERE challenge_hash = NEW.challenge_hash)
    OR EXISTS (SELECT 1 FROM hyperv_guest_actions WHERE challenge_hash = NEW.challenge_hash);
  SELECT RAISE(ABORT, 'hyperv: guest forbidden actor') WHERE (SELECT count(*) FROM humans) != 1 OR NOT EXISTS (
    SELECT 1 FROM human_sessions WHERE id = NEW.human_session_id AND human_id = NEW.human_id
      AND kind = 'console' AND revoked_at IS NULL AND expires_at >= NEW.expires_at);
  SELECT RAISE(ABORT, 'hyperv: guest inactive parent') WHERE NOT EXISTS (
    SELECT 1 FROM hyperv_hosts WHERE id = NEW.host_id AND human_id = NEW.human_id
      AND revoked_at IS NULL AND created_at <= NEW.issued_at);
END;
CREATE TRIGGER hyperv_guest_challenge_immutable BEFORE UPDATE ON hyperv_guest_challenges BEGIN
  SELECT RAISE(ABORT, 'hyperv: immutable guest challenge');
END;
CREATE TRIGGER hyperv_guest_action_insert BEFORE INSERT ON hyperv_guest_actions BEGIN
  SELECT RAISE(ABORT, 'hyperv: guest action conflict') WHERE EXISTS (
    SELECT 1 FROM hyperv_guest_actions WHERE id = NEW.id
      OR (guest_id = NEW.guest_id AND kind = NEW.kind)
      OR (NEW.challenge_hash IS NOT NULL AND challenge_hash = NEW.challenge_hash));
  SELECT RAISE(ABORT, 'hyperv: guest forbidden actor') WHERE (SELECT count(*) FROM humans) != 1 OR NOT EXISTS (
    SELECT 1 FROM human_sessions WHERE id = NEW.human_session_id AND human_id = NEW.human_id
      AND kind = 'console' AND revoked_at IS NULL AND expires_at > NEW.occurred_at AND expires_at >= NEW.valid_until);
  SELECT RAISE(ABORT, 'hyperv: guest target conflict') WHERE NOT EXISTS (
    SELECT 1 FROM hyperv_guests g JOIN hyperv_hosts h ON h.id = g.host_id
    WHERE g.id = NEW.guest_id AND h.human_id = NEW.human_id AND g.revoked_at IS NULL
      AND g.created_at <= NEW.occurred_at
      AND (NEW.kind = 'remove' OR (g.created_at = NEW.occurred_at AND h.revoked_at IS NULL)));
  SELECT RAISE(ABORT, 'hyperv: guest challenge conflict') WHERE NEW.kind = 'register' AND NOT EXISTS (
    SELECT 1 FROM hyperv_guest_challenges c JOIN hyperv_guests g ON g.host_id = c.host_id
    WHERE g.id = NEW.guest_id AND c.challenge_hash = NEW.challenge_hash AND c.target_digest = NEW.target_digest
      AND c.human_id = NEW.human_id AND c.human_session_id = NEW.human_session_id
      AND c.issued_at <= NEW.checked_at AND c.expires_at >= NEW.valid_until
      AND c.issued_at <= NEW.occurred_at AND c.expires_at > NEW.occurred_at);
END;
CREATE TRIGGER hyperv_guest_action_apply AFTER INSERT ON hyperv_guest_actions BEGIN
  UPDATE hyperv_guests SET revoked_at = NEW.occurred_at WHERE id = NEW.guest_id AND NEW.kind = 'remove';
  -- Cancel failed duplicate packets and confirmations in other tabs on removal.
  DELETE FROM hyperv_guest_challenges WHERE challenge_hash = NEW.challenge_hash
    OR (NEW.kind = 'remove' AND human_id = NEW.human_id);
  INSERT INTO audit_events(entity_id, event, occurred_at)
    VALUES(NEW.id, 'hyperv_guest_' || NEW.kind, NEW.occurred_at);
END;
CREATE TRIGGER hyperv_guest_action_immutable BEFORE UPDATE ON hyperv_guest_actions BEGIN
  SELECT RAISE(ABORT, 'hyperv: immutable guest action');
END;
CREATE TRIGGER hyperv_guest_action_no_delete BEFORE DELETE ON hyperv_guest_actions BEGIN
  SELECT RAISE(ABORT, 'hyperv: immutable guest action');
END;
-- Do not rewrite the deployed 0014 host action trigger. Share its atomic removal.
CREATE TRIGGER hyperv_host_remove_guest_confirmations AFTER INSERT ON hyperv_registration_actions
WHEN NEW.kind = 'remove' BEGIN
  DELETE FROM hyperv_guest_challenges WHERE human_id = NEW.human_id;
END;
