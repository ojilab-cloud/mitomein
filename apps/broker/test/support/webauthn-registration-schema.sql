-- Isolated #191 trial only; deliberately not a product migration.
-- One outstanding registration challenge per Console session. The Human follows
-- from the immutable session. Consumption deletes the row, so no used hash is kept.
CREATE TABLE webauthn_registration_challenges (
  human_session_id TEXT PRIMARY KEY REFERENCES human_sessions(id),
  challenge_hash TEXT NOT NULL CHECK (length(challenge_hash) = 64),
  issued_at INTEGER NOT NULL CHECK (issued_at >= 0),
  expires_at INTEGER NOT NULL CHECK (expires_at > issued_at AND expires_at <= issued_at + 300)
) STRICT, WITHOUT ROWID;
-- Removal erases the credential ID and key, which no later decision reads. The ID
-- and hash remain so that neither can be registered again, with who acted and when.
-- How long a product keeps them is undecided. SQL cannot check that the hash matches.
CREATE TABLE webauthn_registrations (
  id TEXT PRIMARY KEY,
  human_id TEXT NOT NULL REFERENCES humans(id),
  credential_hash TEXT NOT NULL UNIQUE CHECK (length(credential_hash) = 64),
  credential_id TEXT CHECK (length(credential_id) BETWEEN 2 AND 1364),
  public_key TEXT CHECK (length(public_key) = 87),
  created_at INTEGER NOT NULL CHECK (created_at >= 0),
  created_session_id TEXT NOT NULL REFERENCES human_sessions(id),
  revoked_at INTEGER CHECK (revoked_at >= created_at),
  revoked_session_id TEXT REFERENCES human_sessions(id),
  CHECK ((revoked_at IS NULL) = (revoked_session_id IS NULL)),
  CHECK ((revoked_at IS NULL) = (credential_id IS NOT NULL)),
  CHECK ((revoked_at IS NULL) = (public_key IS NOT NULL))
) STRICT, WITHOUT ROWID;
-- Otherwise removing one registration would leave its key usable through another.
CREATE UNIQUE INDEX webauthn_current_key ON webauthn_registrations(public_key) WHERE revoked_at IS NULL;
-- A statement that decides something from a registration joins this view itself;
-- an earlier read does not order that decision against removal.
CREATE VIEW webauthn_current_registrations AS
SELECT id, human_id, credential_id, public_key FROM webauthn_registrations
WHERE revoked_at IS NULL AND (SELECT count(*) FROM humans) = 1;
-- REPLACE can delete conflicting rows without firing DELETE triggers.
CREATE TRIGGER webauthn_registration_insert BEFORE INSERT ON webauthn_registrations BEGIN
  SELECT RAISE(ABORT, 'webauthn: existing registration') WHERE EXISTS (
    SELECT 1 FROM webauthn_registrations WHERE id = NEW.id OR credential_hash = NEW.credential_hash
      OR (public_key = NEW.public_key AND revoked_at IS NULL));
  SELECT RAISE(ABORT, 'webauthn: registration must start current') WHERE NEW.revoked_at IS NOT NULL;
END;
CREATE TRIGGER webauthn_registration_apply AFTER INSERT ON webauthn_registrations BEGIN
  DELETE FROM webauthn_registration_challenges WHERE human_session_id = NEW.created_session_id;
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'webauthn_registered', NEW.created_at);
END;
CREATE TRIGGER webauthn_registration_update BEFORE UPDATE ON webauthn_registrations BEGIN
  SELECT RAISE(ABORT, 'webauthn: only one removal is permitted') WHERE
    NEW.id IS NOT OLD.id OR NEW.human_id IS NOT OLD.human_id OR NEW.credential_hash IS NOT OLD.credential_hash
    OR NEW.credential_id IS NOT NULL OR NEW.public_key IS NOT NULL OR NEW.created_at IS NOT OLD.created_at
    OR NEW.created_session_id IS NOT OLD.created_session_id
    OR OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL;
END;
CREATE TRIGGER webauthn_registration_removed AFTER UPDATE ON webauthn_registrations BEGIN
  DELETE FROM webauthn_registration_challenges WHERE human_session_id IN (
    SELECT id FROM human_sessions WHERE human_id = NEW.human_id);
  INSERT INTO audit_events (entity_id, event, occurred_at) VALUES (NEW.id, 'webauthn_removed', NEW.revoked_at);
END;
CREATE TRIGGER webauthn_registration_delete BEFORE DELETE ON webauthn_registrations BEGIN
  SELECT RAISE(ABORT, 'webauthn: registration IDs cannot be reused');
END;
