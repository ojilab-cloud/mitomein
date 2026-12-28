-- Only challenge hashes are transient; confirmation receipts follow registration lifetime.
CREATE TABLE hyperv_registration_challenges (
  challenge_hash TEXT PRIMARY KEY CHECK(length(challenge_hash) = 64),
  human_id TEXT NOT NULL REFERENCES humans(id),
  human_session_id TEXT NOT NULL REFERENCES human_sessions(id),
  issued_at INTEGER NOT NULL CHECK(issued_at >= 0),
  expires_at INTEGER NOT NULL CHECK(expires_at > issued_at AND expires_at <= issued_at + 300)
) STRICT, WITHOUT ROWID;
CREATE TRIGGER hyperv_challenge_insert BEFORE INSERT ON hyperv_registration_challenges BEGIN
  SELECT RAISE(ABORT, 'hyperv: challenge conflict') WHERE EXISTS (
    SELECT 1 FROM hyperv_registration_challenges WHERE challenge_hash = NEW.challenge_hash);
  SELECT RAISE(ABORT, 'hyperv: forbidden actor') WHERE (SELECT count(*) FROM humans) != 1 OR NOT EXISTS (
    SELECT 1 FROM human_sessions WHERE id = NEW.human_session_id AND human_id = NEW.human_id
      AND kind = 'console' AND revoked_at IS NULL AND expires_at >= NEW.expires_at);
END;
CREATE TRIGGER hyperv_challenge_immutable BEFORE UPDATE ON hyperv_registration_challenges BEGIN
  SELECT RAISE(ABORT, 'hyperv: immutable challenge');
END;
CREATE TABLE hyperv_registration_actions (
  id TEXT PRIMARY KEY,
  host_id TEXT NOT NULL REFERENCES hyperv_hosts(id),
  human_id TEXT NOT NULL REFERENCES humans(id),
  human_session_id TEXT NOT NULL REFERENCES human_sessions(id),
  kind TEXT NOT NULL CHECK(kind IN ('register', 'remove')),
  occurred_at INTEGER NOT NULL CHECK(occurred_at >= 0),
  payload_digest TEXT CHECK(length(payload_digest) = 64),
  challenge_hash TEXT UNIQUE CHECK(length(challenge_hash) = 64),
  confirmation_version TEXT NOT NULL,
  CHECK ((kind = 'register' AND payload_digest IS NOT NULL AND challenge_hash IS NOT NULL
      AND confirmation_version = 'physical-tpm-fingerprint-v1')
    OR (kind = 'remove' AND payload_digest IS NULL AND challenge_hash IS NULL
      AND confirmation_version = 'explicit-host-removal-v1'))
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX hyperv_registration_receipt ON hyperv_registration_actions(host_id, kind);
CREATE TRIGGER hyperv_registration_action_insert BEFORE INSERT ON hyperv_registration_actions BEGIN
  -- REPLACE must not erase an earlier receipt, including a used challenge.
  SELECT RAISE(ABORT, 'hyperv: action conflict') WHERE EXISTS (
    SELECT 1 FROM hyperv_registration_actions WHERE id = NEW.id
      OR (host_id = NEW.host_id AND kind = NEW.kind)
      OR (NEW.challenge_hash IS NOT NULL AND challenge_hash = NEW.challenge_hash));
  SELECT RAISE(ABORT, 'hyperv: forbidden actor') WHERE (SELECT count(*) FROM humans) != 1 OR NOT EXISTS (
    SELECT 1 FROM human_sessions WHERE id = NEW.human_session_id AND human_id = NEW.human_id
      AND kind = 'console' AND revoked_at IS NULL AND expires_at > NEW.occurred_at);
  SELECT RAISE(ABORT, 'hyperv: target conflict') WHERE NOT EXISTS (
    SELECT 1 FROM hyperv_hosts WHERE id = NEW.host_id AND human_id = NEW.human_id
      AND revoked_at IS NULL AND created_at <= NEW.occurred_at
      AND (NEW.kind = 'remove' OR created_at = NEW.occurred_at));
  SELECT RAISE(ABORT, 'hyperv: challenge conflict') WHERE NEW.kind = 'register' AND NOT EXISTS (
    SELECT 1 FROM hyperv_registration_challenges WHERE challenge_hash = NEW.challenge_hash
      AND human_id = NEW.human_id AND human_session_id = NEW.human_session_id
      AND issued_at <= NEW.occurred_at AND expires_at > NEW.occurred_at);
END;
CREATE TRIGGER hyperv_registration_action_apply AFTER INSERT ON hyperv_registration_actions BEGIN
  UPDATE hyperv_hosts SET revoked_at = NEW.occurred_at WHERE id = NEW.host_id AND NEW.kind = 'remove';
  -- Removal also cancels outstanding confirmations, including a packet whose
  -- earlier registration failed because this key was already registered.
  DELETE FROM hyperv_registration_challenges WHERE challenge_hash = NEW.challenge_hash
    OR (NEW.kind = 'remove' AND human_id = NEW.human_id);
  INSERT INTO audit_events(entity_id, event, occurred_at)
    VALUES(NEW.id, 'hyperv_host_' || NEW.kind, NEW.occurred_at);
END;
CREATE TRIGGER hyperv_registration_action_immutable BEFORE UPDATE ON hyperv_registration_actions BEGIN
  SELECT RAISE(ABORT, 'hyperv: immutable action');
END;
CREATE TRIGGER hyperv_registration_action_no_delete BEFORE DELETE ON hyperv_registration_actions BEGIN
  SELECT RAISE(ABORT, 'hyperv: immutable action');
END;
